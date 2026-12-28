import type { CallAttempt, Context, KeyPlace } from "../config.js";
import { json } from "../http.js";
import { isSessionCookie } from "../keySession.js";
import { encodeHeaderValue } from "./callerHeaders.js";
import { RELAYED_RESPONSE_HEADERS, isDroppedRequestHeader, isDroppedResponseHeader, isPlatformIdentityHeader, namedByConnection } from "./headers.js";
import { recordedUserAgent } from "./record.js";
import { answerBody, leavesApi, sendUpstream, targetFor, type Call } from "./relay.js";
import { apiSecurity, authorizationKey, cookiesOf, describeKey, findKey, type ApiSecurity, type KeyWay } from "./security.js";

const MAX_NAME_LENGTH = 80;

/** One place a key goes, as a caller is told of it. */
function placeToTell(place: KeyPlace): { in: string; name: string; format?: string } {
  if (place.in !== "header" || place.prefix === undefined) return { in: place.in, name: place.name };
  return { in: "header", name: place.name, format: `${place.prefix}<key>` };
}

/** The same place, in words. */
function placeInWords(place: KeyPlace): string {
  if (place.in === "query") return `in the "${place.name}" query parameter`;
  if (place.in === "cookie") return `in the "${place.name}" cookie`;
  return place.prefix === undefined ? `in the ${place.name} header` : `in the ${place.name} header as "${place.prefix}<key>"`;
}

/** A challenge for one place. A key outside `Authorization` has no scheme of its own in HTTP, so
 *  it is named under `ApiKey`, with where it goes. */
function challengeFor(place: KeyPlace, realm: string): string {
  const quoted = (value: string) => `"${encodeHeaderValue(value, '"\\')}"`;
  if (place.in === "header" && place.prefix !== undefined) return `${place.prefix.trim()} realm=${quoted(realm)}`;
  return `ApiKey realm=${quoted(realm)}, in=${quoted(place.in)}, name=${quoted(place.name)}`;
}

/** The answer to a call that needs a key and has none: what to ask the person for, where to put
 *  it, and where it will be sent. Every word of it is Valet's but the names the owner set. */
function keyRequired(ctx: Context, ways: KeyWay[], security: ApiSecurity): Response {
  // One line, and short: an agent reads this as an instruction, so the owner's text gets no room to be one.
  const name = ctx.name.replace(/[\x00-\x1f\x7f]+/g, " ").trim().slice(0, MAX_NAME_LENGTH);
  const host = new URL(ctx.upstream!.url).host;
  const where = ways[0]!.map(placeInWords).join(" and ");
  const response = json(401, {
    error: "api_key_required",
    error_description: `Ask the person you work for to give you their ${name} API key, then send this request again with it ${where}.`,
    // Any one inner list is enough, and everything in it is sent together.
    accepts: ways.map((way) => way.map(placeToTell)),
    ...(security.keysUrl ? { keys_url: security.keysUrl } : {}),
    // So the person can see whose hands their key is put in.
    forwarded_to: host,
  });
  const challenges = new Set(ways.flat().map((place) => challengeFor(place, host)));
  for (const challenge of challenges) response.headers.append("www-authenticate", challenge);
  return response;
}

/** The headers sent on with a passed-through call. The caller's key goes on where they put it. */
function headersFor(ctx: Context, request: Request, security: ApiSecurity): Headers {
  const headers = new Headers();
  const hop = namedByConnection(request);
  request.headers.forEach((value, name) => {
    if (hop.has(name) || ctx.isOwnerDroppedHeader(name) || isPlatformIdentityHeader(name)) return;
    // Cookies are chosen one by one, below.
    if (name === "cookie") return;
    if (name === "authorization") {
      headers.set(name, value);
      return;
    }
    // An API's own key header may be spelled with an underscore. What it could stand in for is still dropped.
    if (!isDroppedRequestHeader(security.headers.has(name) ? name.replaceAll("_", "-") : name)) headers.set(name, value);
  });
  // Only a cookie the API takes its key in. Anything else a browser holds for this host, Valet's
  // own session among it, is none of the API's business.
  const cookies = [...cookiesOf(request)].filter(([name]) => security.cookies.has(name) && !isSessionCookie(name));
  if (cookies.length > 0) headers.set("cookie", cookies.map(([name, value]) => `${name}=${value}`).join("; "));
  return headers;
}

/** An error from the network, as the owner may see it: its kind, and nothing it might carry. An
 *  error object can hold the request that failed, and that request holds the caller's key. */
function safeError(error: unknown): Error {
  // A name and a code, each only if it is one plain word: neither is ever a message.
  const words = new Set<string>();
  // The reason is often a few causes down: "fetch failed", then the socket's own error.
  for (let at: unknown = error, depth = 0; at instanceof Error && depth < 4; depth++) {
    for (const part of [at.name, (at as { code?: unknown }).code]) {
      if (typeof part === "string" && /^[\w.-]{1,64}$/.test(part)) words.add(part);
    }
    at = at instanceof AggregateError ? at.errors[0] : at.cause;
  }
  return new Error(`Valet: a passed-through call could not be sent to the API${words.size > 0 ? ` (${[...words].join(" ")})` : ""}.`);
}

/** A redirect to somewhere inside the API is given back as the same place behind Valet, so the
 *  caller's next call comes through here too. One to anywhere else is given back whole. */
function relayedLocation(ctx: Context, value: string, target: URL): string {
  if (!URL.canParse(value, target)) return value;
  const to = new URL(value, target);
  const base = new URL(ctx.upstream!.url);
  const basePath = base.pathname.replace(/\/$/, "");
  const inside = to.origin === base.origin && (to.pathname === basePath || to.pathname.startsWith(`${basePath}/`));
  return inside ? `${ctx.forwarder}${to.pathname.slice(basePath.length)}${to.search}${to.hash}` : to.href;
}

/** Asks the owner's `keyFingerprint` for a name for this key. A failure leaves the call unnamed. */
async function fingerprintOf(ctx: Context, key: string): Promise<string | undefined> {
  if (!ctx.keyFingerprint) return undefined;
  try {
    return await ctx.keyFingerprint(key);
  } catch (error) {
    // Valet's own message names what was wrong with the result. Anything else came from the
    // owner's function, which was holding the key, so only its kind is passed on.
    const ours = error instanceof Error && error.message.startsWith("Valet: ");
    ctx.onError(ours ? error : new Error(`Valet: keyFingerprint failed (${error instanceof Error ? error.name : typeof error}), so a call went without a fingerprint.`));
    return undefined;
  }
}

/** Asks the owner's `limitCall` whether this call may be sent. Null when it may. */
async function limited(ctx: Context, attempt: CallAttempt): Promise<Response | null> {
  if (!ctx.limitCall) return null;
  let seconds: unknown;
  try {
    seconds = (await ctx.limitCall(attempt))?.retryAfterSeconds;
  } catch (error) {
    // Let through, as Valet's own limits are when they cannot count: the API has its own defences.
    ctx.onError(error);
    return null;
  }
  if (seconds === undefined) return null;
  const wait = typeof seconds === "number" && Number.isFinite(seconds) ? Math.max(1, Math.ceil(seconds)) : 60;
  return json(429, { error: "rate_limited", error_description: "Too many calls. Try again later." }, { "retry-after": String(wait) });
}

/** A call under the mount with `upstream.passThrough`: no pass is asked for. The caller's own key
 *  for the API is sent on where they put it, to the one address the owner named, and kept nowhere. */
export async function passThrough(ctx: Context, request: Request, path: string, call: Call): Promise<Response> {
  const method = request.method.toUpperCase();
  const security = await apiSecurity(ctx);
  const { operation, ways } = security.requirementFor(method, path);
  const found = ways ? findKey(ways, request) : authorizationKey(request);
  // Known before anything can be refused, so the record of a refused call is as clean as any other.
  call.keyNames = security.names;
  if (found) call.secrets = found.map((part) => part.value);

  const target = targetFor(ctx, path, new URL(request.url).search);
  if (!target) return leavesApi();
  if (operation) call.operation = operation;
  // Only presence is checked. Whether the key is any good is the API's to say, in its own words.
  if (ways && !found) return keyRequired(ctx, ways, security);
  if (found) {
    const fingerprint = await fingerprintOf(ctx, found[0]!.value);
    call.key = { ...describeKey(found), ...(fingerprint === undefined ? {} : { fingerprint }) };
  }

  const headers = headersFor(ctx, request, security);
  headers.set("x-request-id", call.requestId);

  const ip = ctx.clientIp(request);
  const refusal = await limited(ctx, {
    requestId: call.requestId,
    method,
    path,
    ...(operation ? { operation } : {}),
    userAgent: recordedUserAgent(request, call),
    key: call.key,
    ...(ip ? { ip } : {}),
  });
  if (refusal) return refusal;

  const { response, refused } = await sendUpstream(ctx, call, request, target, headers, (error) => ctx.onError(safeError(error)));
  if (!response) return refused;
  ctx.emit({
    type: "call.forwarded",
    // There is no pass, so no subject of Valet's making. The masked key says which caller.
    subject: `key:${call.key?.masked ?? "none"}`,
    method,
    path,
    status: response.status,
    requestId: call.requestId,
    durationMs: call.upstreamMs!,
  });

  // Whatever the API says is passed back as it said it, a refusal of the key included: the
  // caller holds that key already, so nothing is taken out of the answer.
  const relayed = new Headers();
  response.headers.forEach((value, name) => {
    if (isDroppedResponseHeader(name)) return;
    relayed.set(name, name === "location" || name === "content-location" ? relayedLocation(ctx, value, target) : value);
  });
  for (const [name, value] of Object.entries(RELAYED_RESPONSE_HEADERS)) relayed.set(name, value);
  const answer = answerBody(ctx, response);
  if (answer.refused) return answer.refused;
  return new Response(answer.body, { status: response.status, headers: relayed });
}
