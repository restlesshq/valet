import type { CallAttempt, Context, KeyPlace } from "../config.js";
import { json } from "../http.js";
import { isSessionCookie } from "../keySession.js";
import { encodeHeaderValue } from "./callerHeaders.js";
import { LOOP_HEADER, RELAYED_RESPONSE_HEADERS, isDroppedRequestHeader, isDroppedResponseHeader, isPlatformIdentityHeader, namedByConnection } from "./headers.js";
import { isRecordableId, recordedPath, recordedUserAgent } from "./record.js";
import { isRedactable } from "./redact.js";
import { answerBody, leavesApi, sendUpstream, targetFor, type Call } from "./relay.js";
import { apiSecurity, authorizationKey, cookiesOf, describeKey, findKey, type ApiSecurity, type KeyWay } from "./security.js";
import { HOOK_SECONDS, within } from "./within.js";

const MAX_NAME_LENGTH = 40;
/** The longest a caller is ever told to wait, whatever the owner's limit says. */
const MAX_RETRY_SECONDS = 86_400;
/** How many parts of a key sent as several header values are looked for, beside the whole of it. */
const MAX_KEY_PARTS = 8;
/** The most values a call is searched for. Cleaning a record costs each of them, over all of it. */
const MAX_SECRETS = 32;
// To a browser showing a page, these are an order to put up its own sign-in box, under Valet's address.
const BROWSER_SCHEMES = new Set(["basic", "digest", "negotiate", "ntlm"]);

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
 *  it, and where it will be sent. An agent acts on the sentence, so no name of the API's is in it. */
function keyRequired(ctx: Context, ways: KeyWay[], security: ApiSecurity, page: boolean): Response {
  // In a field of its own, and only letters, digits and a few marks: a name, never an instruction.
  const name = ctx.name.replace(/[^\p{L}\p{N} .&'_-]+/gu, " ").replace(/ +/g, " ").trim().slice(0, MAX_NAME_LENGTH).trim();
  const host = new URL(ctx.upstream!.url).host;
  const where = ways[0]!.map(placeInWords).join(" and ");
  const response = json(401, {
    error: "api_key_required",
    error_description: `Ask the person you work for to give you their API key for this API, then send this request again with it ${where}.`,
    ...(name ? { api_name: name } : {}),
    // Any one inner list is enough, and everything in it is sent together.
    accepts: ways.map((way) => way.map(placeToTell)),
    ...(security.keysUrl ? { keys_url: security.keysUrl } : {}),
    // So the person can see whose hands their key is put in.
    forwarded_to: host,
  });
  const challenges = new Set(ways.flat().map((place) => challengeFor(place, host)));
  for (const challenge of challenges) {
    const scheme = challenge.slice(0, challenge.indexOf(" ")).toLowerCase();
    if (!(page && BROWSER_SCHEMES.has(scheme))) response.headers.append("www-authenticate", challenge);
  }
  return response;
}

/** True when a browser is opening the address as a page, and not a program calling it. */
function isPage(request: Request): boolean {
  return request.headers.get("sec-fetch-mode")?.trim().toLowerCase() === "navigate";
}

/** What a call carries in `Authorization`, and in each header and query parameter the document
 *  names for a key. */
function declaredValues(request: Request, security: ApiSecurity): string[] {
  const values = authorizationKey(request)?.map((part) => part.value) ?? [];
  request.headers.forEach((value, name) => {
    if (security.names.has(name) && name !== "authorization") values.push(value);
  });
  for (const [name, value] of new URL(request.url).searchParams) {
    if (security.queryNames.has(name.toLowerCase())) values.push(value);
  }
  return values;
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
function safeError(error: unknown, secrets: string[]): Error {
  // A name and a code, each only if it is one plain word with no key in it: neither is ever a message.
  const words = new Set<string>();
  const plain = (part: unknown): part is string => typeof part === "string" && /^[\w.-]{1,64}$/.test(part) && !secrets.some((secret) => secret !== "" && part.includes(secret));
  // The reason is often a few causes down: "fetch failed", then the socket's own error.
  for (let at: unknown = error, depth = 0; at instanceof Error && depth < 4; depth++) {
    for (const part of [at.name, (at as { code?: unknown }).code]) {
      if (plain(part)) words.add(part);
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
    return await within(ctx.keyFingerprint(key), "keyFingerprint");
  } catch (error) {
    // Valet's own message names what was wrong with the result. Anything else came from the
    // owner's function, which was holding the key, so nothing of it is passed on, not even its name.
    const ours = error instanceof Error && error.message.startsWith("Valet: ");
    ctx.onError(ours ? error : new Error("Valet: keyFingerprint failed, so a call went without a fingerprint."));
    return undefined;
  }
}

/** Asks the owner's `limitCall` whether this call may be sent. Null when it may. */
async function limited(ctx: Context, attempt: CallAttempt): Promise<Response | null> {
  if (!ctx.limitCall) return null;
  let answer: unknown;
  try {
    answer = await within(ctx.limitCall(attempt), "limitCall");
  } catch (error) {
    // Refused: this limit is all that stands between a stranger and guessing keys at the API,
    // so a call is not sent while it cannot answer.
    ctx.onError(error);
    return json(503, { error: "limit_unavailable", error_description: "Calls cannot be counted right now. Try again shortly." }, { "retry-after": String(HOOK_SECONDS) });
  }
  // Only an object with a wait in it refuses. Anything else an owner's function might return lets the call go.
  if (answer === null || typeof answer !== "object" || !("retryAfterSeconds" in answer)) return null;
  const seconds = answer.retryAfterSeconds;
  const wait = typeof seconds === "number" && Number.isFinite(seconds) ? Math.min(MAX_RETRY_SECONDS, Math.max(1, Math.ceil(seconds))) : 60;
  return json(429, { error: "rate_limited", error_description: "Too many calls. Try again later." }, { "retry-after": String(wait) });
}

/** A call under the mount with `upstream.passThrough`: no pass is asked for. The caller's own key
 *  for the API is sent on where they put it, to the one address the owner named, and kept nowhere. */
export async function passThrough(ctx: Context, request: Request, path: string, call: Call): Promise<Response> {
  const method = request.method.toUpperCase();
  const security = await apiSecurity(ctx);
  const { operation, template, ways } = security.requirementFor(method, path);
  const found = ways ? findKey(ways, request) : authorizationKey(request);
  // Known before anything can be refused, so the record of a refused call is as clean as any other.
  call.keyNames = security.names;
  call.queryNames = security.queryNames;
  call.blind = security.unread === true;
  if (template) call.template = template;
  call.keys = found?.map((part) => part.value) ?? [];
  // A header sent twice arrives as one value joined by commas, so the key's first parts are looked for too.
  const parts = call.keys.flatMap((key) => key.split(",", MAX_KEY_PARTS).map((part) => part.trim()));
  // So is whatever sits whole in another place the document names, when it is long enough to be a key.
  const others = declaredValues(request, security).filter(isRedactable);
  call.secrets = [...new Set([...call.keys, ...parts, ...others])].filter(Boolean).slice(0, MAX_SECRETS);
  // An ID is written down and sent on, so one that is the key, or is not a plain ID, is replaced.
  // So is any ID at all when nothing says what the key would be.
  if (call.blind || !isRecordableId(call.requestId, call)) call.requestId = crypto.randomUUID();

  // A call that keeps coming round is stopped here, at the first Valet it reaches a second time.
  if (request.headers.has(LOOP_HEADER)) {
    return json(508, { error: "loop_detected", error_description: "This call has already been sent on once, and has come back. It was not sent on again." });
  }

  const target = targetFor(ctx, path, new URL(request.url).search);
  if (!target) return leavesApi();
  if (operation) call.operation = operation;
  // Only presence is checked. Whether the key is any good is the API's to say, in its own words.
  if (ways && !found) return keyRequired(ctx, ways, security, isPage(request));
  if (found) {
    const fingerprint = await fingerprintOf(ctx, found[0]!.value);
    call.key = { ...describeKey(found), ...(fingerprint === undefined ? {} : { fingerprint }) };
  }

  const headers = headersFor(ctx, request, security);
  headers.set("x-request-id", call.requestId);
  headers.set(LOOP_HEADER, "1");
  // What the owner is told of the path: a key can be written into one too.
  const shown = recordedPath(path, call);

  const ip = ctx.clientIp(request);
  const refusal = await limited(ctx, {
    requestId: call.requestId,
    method,
    path: shown,
    ...(operation ? { operation } : {}),
    userAgent: recordedUserAgent(request, call),
    key: call.key,
    ...(ip ? { ip } : {}),
  });
  if (refusal) return refusal;

  const { response, refused } = await sendUpstream(ctx, call, request, target, headers, (error) => ctx.onError(safeError(error, call.secrets)));
  if (!response) return refused;
  ctx.emit({
    type: "call.forwarded",
    // There is no pass, so no subject of Valet's making. The masked key says which caller.
    subject: `key:${call.key?.masked ?? "none"}`,
    method,
    path: shown,
    status: response.status,
    requestId: call.requestId,
    durationMs: call.upstreamMs!,
  });

  // Whatever the API says is passed back as it said it, a refusal of the key included: the
  // caller holds that key already, so nothing is taken out of the answer.
  const relayed = new Headers();
  // A browser opening this address as a page would put up its own sign-in box for Valet's host on
  // the API's say-so. A caller that is a program still gets the challenge.
  const page = isPage(request);
  response.headers.forEach((value, name) => {
    // `refresh` is a redirect a browser follows unasked, to wherever the API says.
    if (isDroppedResponseHeader(name) || name === "refresh" || (page && name === "www-authenticate")) return;
    relayed.set(name, name === "location" || name === "content-location" ? relayedLocation(ctx, value, target) : value);
  });
  for (const [name, value] of Object.entries(RELAYED_RESPONSE_HEADERS)) relayed.set(name, value);
  const answer = answerBody(ctx, response);
  if (answer.refused) return answer.refused;
  return new Response(answer.body, { status: response.status, headers: relayed });
}
