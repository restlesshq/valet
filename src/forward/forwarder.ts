import { isExpired } from "../authmd/registrations.js";
import type { Context, CredentialRequest } from "../config.js";
import { sha256Hex } from "../encoding.js";
import { json, splitScope } from "../http.js";
import { agentCheckFailed, agentChecksBlocked } from "../limit.js";
import { tooManyAgentFetches } from "../oauth/authorize.js";
import { isEnded } from "../oauth/signins.js";
import { poppyAudiences } from "../poppy/document.js";
import { redactStream, redactText } from "./redact.js";
import { cachedOnly } from "../poppy/agentIdentity.js";
import { PoppySessionError, verifyPoppySession } from "../poppy/session.js";
import { verifyAccessToken, type AccessTokenClaims } from "../token/accessToken.js";
import { loadKey, openCarriedKey } from "../vault.js";

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const DEFAULT_TIMEOUT_SECONDS = 25;
const REJECTED = "The API did not accept the connected credential. The person must connect a new one.";

// Never sent on: they belong to one hop, or they are ours and not the API's.
const DROPPED_REQUEST_HEADERS = new Set([
  "authorization", "cookie", "host", "content-length", "accept-encoding", "expect",
  "poppy-session", "poppy-version", "forwarded", "proxy-authorization",
  "connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade",
  // The scope check goes by the real method. These would let a GET ask the API for a DELETE.
  "x-http-method-override", "x-http-method", "x-method-override",
  // Some servers route on these instead of the real path, which would step around the base path.
  "x-original-url", "x-rewrite-url", "x-original-uri", "x-original-host", "x-host",
  // An API may trust these for an address allowlist or a rate limit. The agent wrote them.
  "x-real-ip", "x-client-ip", "x-cluster-client-ip", "true-client-ip", "cf-connecting-ip", "fastly-client-ip",
]);

// `set-cookie` is session material for the API's own site, and the body arrives already decoded.
// The caching and content rules are replaced with Valet's own, below.
const DROPPED_RESPONSE_HEADERS = new Set([
  "set-cookie", "set-cookie2", "content-encoding", "content-length", "clear-site-data",
  "connection", "keep-alive", "proxy-authenticate", "te", "trailer", "transfer-encoding", "upgrade",
  "cache-control", "expires", "pragma", "age", "content-security-policy", "content-security-policy-report-only",
  "x-content-type-options",
  // These would set policy for Valet's own address in a browser, on the API's say-so.
  "strict-transport-security", "alt-svc", "public-key-pins", "report-to", "nel", "reporting-endpoints",
]);

/** True for a request header the API must not be sent. */
function isDroppedRequestHeader(name: string): boolean {
  // Many servers read "_" and "-" in a header name as the same character. A name spelled with
  // an underscore could then stand in for any header dropped here, so none is passed on.
  if (name.includes("_")) return true;
  return DROPPED_REQUEST_HEADERS.has(name) || name.startsWith("x-forwarded-");
}

/** True for an answer header that is not passed back. The API's cross-origin rules are among them. */
function isDroppedResponseHeader(name: string): boolean {
  return DROPPED_RESPONSE_HEADERS.has(name) || name.startsWith("access-control-");
}

// An answer was fetched with one person's credential, so no shared cache may keep it. And it
// must never run as a page on Valet's own address, which is where the sign-in cookie lives.
const RELAYED_RESPONSE_HEADERS = {
  "cache-control": "private, no-store",
  "x-content-type-options": "nosniff",
  "content-security-policy": "default-src 'none'; sandbox",
};

/** True for a path that, once decoded, climbs out of where it started or hides a separator. */
function isUnsafePath(path: string): boolean {
  let decoded: string;
  try {
    decoded = decodeURIComponent(path);
  } catch {
    return true;
  }
  // A server that decodes before routing would read "..%2f" as a step up, and "%5c" as a slash.
  if (/[\\\x00-\x1f\x7f]/.test(decoded)) return true;
  // Encoded twice, for a stack that decodes twice.
  if (/%(2e|2f|5c|25)/i.test(decoded)) return true;
  // An empty segment makes "//host/x", which some servers read as naming another host.
  if (path.includes("//") || decoded.includes("//")) return true;
  // Some Java servers drop ";..." from a segment before routing, so "..;" is a step up to them.
  return decoded.split("/").some((segment) => [".", ".."].includes(segment.split(";")[0]!));
}

function challenge(ctx: Context, status: number, error: string | null, description: string, scope?: string): Response {
  const parts = [
    ...(error ? [`error="${error}"`] : []),
    ...(scope ? [`scope="${scope}"`] : []),
    `resource_metadata="${ctx.issuer}/.well-known/oauth-protected-resource"`,
  ];
  return json(
    status,
    { error: error ?? "unauthorized", error_description: description },
    { "www-authenticate": `Bearer ${parts.join(", ")}` },
  );
}

/** A refused Session header. 400, never 401: OAuth libraries read a 401 as a bad access token. */
function sessionRefused(error: string, description: string): Response {
  return json(400, { error, error_description: description });
}

/** Who the call is for. Null when an auth.md registration behind the token has ended. */
async function callerOf(ctx: Context, claims: AccessTokenClaims): Promise<CredentialRequest | null> {
  const scopes = splitScope(claims.scope);
  const principal = claims.valet;
  if (principal.standard === "wag") return { principal, scopes };
  if (principal.standard === "poppy") return { principal, scopes, person: { id: principal.person } };

  const registration = await ctx.storage.registrations.find(principal.registration);
  // A claim raises the epoch, which is what ends the tokens issued before it.
  if (!registration || isExpired(ctx, registration) || registration.epoch !== principal.epoch) return null;
  return { principal, scopes, ...(registration.claimedBy ? { person: registration.claimedBy } : {}) };
}

/** The API's own credential for this caller: from the owner, from the token itself, or from storage. */
async function credentialFor(ctx: Context, caller: CredentialRequest, claims: AccessTokenClaims): Promise<string | null> {
  if (ctx.credential) return ctx.credential(caller);
  if (!caller.person) return null;
  if (!ctx.keySignIn) return loadKey(ctx, caller.person.id);
  return claims.valet_key ? openCarriedKey(ctx, caller.person.id, claims.valet_key) : null;
}

/** True when a scope covers this path: it names no paths, or the path is one of them or under one. */
function covers(scope: Context["scopes"][number], path: string): boolean {
  return !scope.paths || scope.paths.some((prefix) => prefix === "/" || path === prefix || path.startsWith(`${prefix}/`));
}

/** The scopes that would allow this call. Reading needs a viewing scope, anything else a write scope. */
function scopesFor(ctx: Context, method: string, path: string): string[] {
  const here = ctx.scopes.filter((scope) => covers(scope, path || "/"));
  const writes = here.filter((scope) => scope.write).map((scope) => scope.name);
  if (!SAFE_METHODS.has(method)) return writes;
  // An owner who defines no viewing scope at all means for a write scope to cover reading too.
  return ctx.scopes.some((scope) => !scope.write) ? here.filter((scope) => !scope.write).map((scope) => scope.name) : writes;
}

/** `<issuer>/api/...`: check the pass, swap in the API's own credential, and send the call on. */
export async function forward(ctx: Context, request: Request, path: string): Promise<Response> {
  const upstream = ctx.upstream;
  if (!upstream) return json(404, { error: "not_found" });
  const method = request.method.toUpperCase();
  const { search } = new URL(request.url);

  const bearer = /^Bearer\s+(.+)$/i.exec(request.headers.get("authorization") ?? "")?.[1];
  const claims = bearer ? await verifyAccessToken(ctx, bearer) : null;

  // The Session header is optional, and never ignored: one that fails any check is refused.
  const sessionJwt = request.headers.get("poppy-session");
  let hasSession = false;
  if (sessionJwt) {
    const blocked = await agentChecksBlocked(ctx, request);
    try {
      const session = await verifyPoppySession({
        sessionJwt,
        version: request.headers.get("poppy-version"),
        method,
        // The public URL the agent called, built from our issuer and never from the Host header.
        url: `${ctx.issuer}/api${path}`,
        audiences: poppyAudiences(ctx),
        ...(bearer ? { accessToken: bearer } : {}),
        // Undefined for a token that did not verify: that gets the 401 below, which an agent can act on.
        ...(claims ? { tokenClientId: claims.valet.standard === "poppy" ? claims.valet.client : "" } : {}),
        fetchJson: blocked ? cachedOnly(ctx.agentFetch) : ctx.agentFetch,
        now: ctx.nowSeconds(),
      });
      // One JWT, one request. A second use, with a new body or query, is someone replaying it.
      const seen = `poppy-jti:${await sha256Hex(session.clientId)}:${await sha256Hex(session.jti)}`;
      if ((await ctx.storage.counters.increment(seen, new Date(session.acceptedUntil * 1000))) > 1) {
        return sessionRefused("invalid_session", "This Poppy-Session header was already used. Sign a new one for each request.");
      }
      hasSession = true;
    } catch (error) {
      const known = error instanceof PoppySessionError;
      if (blocked) return tooManyAgentFetches();
      if (known && error.detail) ctx.emit({ type: "agent.refused", where: "session", detail: error.detail });
      if (!known) ctx.onError(error);
      // Only a failure that got as far as the agent's documents counts. Junk that was thrown
      // out on sight cost no request, and counting it would let anyone lock an address out.
      if (!known || error.detail) await agentCheckFailed(ctx, request);
      return sessionRefused(known ? error.code : "invalid_session", known ? error.message : "Session verification failed");
    }
  }

  const reading = SAFE_METHODS.has(method);
  const needed = scopesFor(ctx, method, path);
  if (!claims) {
    if (bearer) return challenge(ctx, 401, "invalid_token", "The access token is not valid here or has expired.");
    // The agent is told what to ask for when it signs the person in.
    return challenge(ctx, 401, null, "An access token is required.", needed.join(" ") || undefined);
  }
  // A token issued to an agent is useless without that agent's key, so a copied one gets nowhere.
  if (claims.valet.standard === "poppy" && !hasSession) {
    return sessionRefused("invalid_session", "This access token needs a Poppy-Session header");
  }

  // The agent signed out, or its refresh token was seen twice. The passes it holds end with it.
  if (claims.valet.standard === "poppy" && (await isEnded(ctx, claims.valet.signin))) {
    return challenge(ctx, 401, "invalid_token", "This sign-in has ended.");
  }

  const caller = await callerOf(ctx, claims);
  if (!caller) return challenge(ctx, 401, "invalid_token", "The access token is no longer valid.");
  if (!needed.some((scope) => caller.scopes.includes(scope))) {
    const what = reading ? "view this" : "make this change";
    return challenge(ctx, 403, "insufficient_scope", `This token may not ${what}.`, needed.join(" ") || undefined);
  }

  const credential = await credentialFor(ctx, caller, claims);
  if (!credential) {
    return json(403, {
      error: "credential_required",
      error_description: "No API credential is connected for this caller. The person must connect one by approving again.",
    });
  }

  // The parser resolves plain dot segments, so the result is checked. Encoded ones it leaves
  // for the API to decode, so those are refused before they are sent.
  const base = new URL(upstream.url);
  const basePath = base.pathname.replace(/\/$/, "");
  const target = new URL(`${base.origin}${basePath}${path}${search}`);
  const inside = target.pathname === basePath || target.pathname.startsWith(`${basePath}/`);
  if (target.origin !== base.origin || !inside || isUnsafePath(path)) {
    return json(400, { error: "invalid_request", error_description: "The path leaves the API." });
  }

  const auth = upstream.auth ?? { header: "authorization", prefix: "Bearer " };
  const headers = new Headers();
  request.headers.forEach((value, name) => {
    if (!isDroppedRequestHeader(name)) headers.set(name, value);
  });
  try {
    headers.set(auth.header, `${auth.prefix ?? ""}${credential}`);
  } catch {
    // Not passed to onError: the message would quote the credential.
    return json(403, { error: "credential_rejected", error_description: REJECTED });
  }

  // The deadline is for the API to start answering. A long download or a stream is not cut short.
  const deadline = new AbortController();
  const timer = setTimeout(() => deadline.abort(), (upstream.timeoutSeconds ?? DEFAULT_TIMEOUT_SECONDS) * 1000);
  let response: Response;
  try {
    response = await ctx.upstreamFetch(target, {
      method,
      headers,
      ...(reading || !request.body ? {} : { body: request.body, duplex: "half" }),
      // A redirect could aim the credential somewhere else, so it is handed back, not followed.
      redirect: "manual",
      signal: deadline.signal,
    } as RequestInit);
  } catch (error) {
    const timedOut = deadline.signal.aborted || (error instanceof Error && error.name === "TimeoutError");
    if (!timedOut) ctx.onError(error);
    return timedOut
      ? json(504, { error: "upstream_timeout", error_description: "The API did not respond in time." })
      : json(502, { error: "upstream_unreachable", error_description: "The API could not be reached." });
  } finally {
    clearTimeout(timer);
  }
  ctx.emit({ type: "call.forwarded", subject: claims.sub, method, path, status: response.status });

  // The API turned down its own credential. A 401 here would make the agent throw away a good token.
  if (response.status === 401) {
    void response.body?.cancel().catch(() => {});
    return json(403, { error: "credential_rejected", error_description: REJECTED });
  }

  // An API that echoes its request, in a debug page or an error, would hand the agent the key.
  // So the key is taken out of everything passed back, headers and body.
  const relayed = new Headers();
  response.headers.forEach((value, name) => {
    if (!isDroppedResponseHeader(name)) relayed.set(name, redactText(value, credential));
  });
  for (const [name, value] of Object.entries(RELAYED_RESPONSE_HEADERS)) relayed.set(name, value);
  const body = response.body ? redactStream(response.body, credential) : null;
  return new Response(body, { status: response.status, headers: relayed });
}
