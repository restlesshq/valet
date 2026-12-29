import { CALLER_HEADER_PREFIX } from "./callerHeaders.js";

// Never sent on: they belong to one hop, or they are ours and not the API's.
const DROPPED_REQUEST_HEADERS = new Set([
  "authorization", "cookie", "host", "content-length", "accept-encoding", "expect",
  "poppy-session", "poppy-version", "dpop", "forwarded", "proxy-authorization",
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
export function isDroppedRequestHeader(name: string): boolean {
  // Many servers read "_" and "-" in a header name as the same character. A name spelled with
  // an underscore could then stand in for any header dropped here, so none is passed on.
  if (name.includes("_")) return true;
  // Only Valet says who is calling. Dropped even when it adds none of its own.
  if (name.startsWith(CALLER_HEADER_PREFIX)) return true;
  return DROPPED_REQUEST_HEADERS.has(name) || name.startsWith("x-forwarded-");
}

// What most calls carry whoever makes them, and what a browser, a proxy, the host or Valet adds
// unasked. Kept short: a key sent in one of these is not taken for a key, and is written down.
const ORDINARY_REQUEST_HEADERS = new Set([
  "accept", "accept-language", "cache-control", "content-type", "origin", "priority", "referer", "user-agent",
  "via", "traceparent", "tracestate", "x-request-id", "sec-gpc", "sec-purpose",
]);
const ORDINARY_REQUEST_FAMILIES = ["sec-fetch-", "sec-ch-", "sec-websocket-"];

/** True for a name that is never a key's: a header most calls carry anyway. Taken for one, it
 *  would have every call found with a key, and what it holds cleaned out of every record. */
export function isOrdinaryRequestHeader(name: string): boolean {
  // As it is spelled. `User_Agent` is a header of the API's own, which no call carries by chance.
  const lower = name.toLowerCase();
  return ORDINARY_REQUEST_HEADERS.has(lower) || ORDINARY_REQUEST_FAMILIES.some((start) => lower.startsWith(start));
}

/** True for a header that may never be named as the place an API takes its key: one that is
 *  dropped for what it does to the request, and not merely because a pass arrives in it. */
export function isUnusableKeyHeader(name: string): boolean {
  const lower = name.toLowerCase();
  // An API may spell its own header with an underscore. Whatever it stands in for is still refused.
  const spelled = lower.replaceAll("_", "-");
  if (lower === "authorization") return false;
  // A header the host writes is the host's credential, and never a caller's key.
  return isDroppedRequestHeader(spelled) || isPlatformIdentityHeader(spelled) || isOrdinaryRequestHeader(lower);
}

/** The lower-cased names a request's `Connection` header lists. Each is for this hop alone
 *  (RFC 9110 section 7.6.1), so none is sent on. */
export function namedByConnection(request: Request): Set<string> {
  return new Set((request.headers.get("connection") ?? "").split(",").map((name) => name.trim().toLowerCase()));
}

// What a hosting platform writes onto a request to say who it let in. These are credentials of
// the host Valet runs on, and with pass-through the API is somebody else's.
const PLATFORM_IDENTITY_HEADERS = ["x-vercel-", "x-amzn-oidc-", "x-ms-client-principal", "x-ms-token-", "x-goog-iap-", "x-goog-authenticated-user-", "cf-access-jwt-assertion"];

/** True for a header the platform Valet runs on may have added about itself or its own sign-in. */
export function isPlatformIdentityHeader(name: string): boolean {
  return PLATFORM_IDENTITY_HEADERS.some((start) => name.startsWith(start));
}

/** True for an answer header that is not passed back. The API's cross-origin rules are among them. */
export function isDroppedResponseHeader(name: string): boolean {
  return DROPPED_RESPONSE_HEADERS.has(name) || name.startsWith("access-control-");
}

// An answer was fetched with one person's credential, so no shared cache may keep it. And it
// must never run as a page on Valet's own address, which is where the sign-in cookie lives.
export const RELAYED_RESPONSE_HEADERS = {
  "cache-control": "private, no-store",
  "x-content-type-options": "nosniff",
  "content-security-policy": "default-src 'none'; sandbox",
};

/** A header name as HTTP allows one (RFC 9110 section 5.1). */
export const HEADER_NAME = /^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/;

// A caller with no key is told these names, and an agent reads what it is told. So a name is a
// short plain word, and never room for a sentence of somebody else's.
const KEY_HEADER_NAME = /^[A-Za-z0-9_-]+$/;
const KEY_NAME = /^[A-Za-z0-9._~[\]-]+$/;
const MAX_KEY_NAME = 40;

/** True for a name a key's place may have: a header's, or a query parameter's or cookie's. */
export function isKeyName(place: "header" | "query" | "cookie", name: string): boolean {
  return name.length <= MAX_KEY_NAME && (place === "header" ? KEY_HEADER_NAME : KEY_NAME).test(name);
}

/** Why a header may not be named in `passThrough.accepts` as the place of a key, in a sentence
 *  that starts with `called`. Null when it may. For checking a name before a Valet is created. */
export function keyHeaderProblem(name: string, called = "The header"): string | null {
  if (typeof name !== "string" || !isKeyName("header", name)) return `${called} must be 40 characters at most, of letters, digits, - and _.`;
  if (isOrdinaryRequestHeader(name)) return `${called} is ${name}, which most calls carry anyway. An API's key cannot arrive in it.`;
  if (isUnusableKeyHeader(name)) return `${called} is ${name}, which Valet never sends on. An API's key cannot arrive in it.`;
  return null;
}

/** Set on every call a pass-through Valet sends on. One that arrives with it has already been
 *  through a Valet, and is refused: two pointed at each other would otherwise never stop. */
export const LOOP_HEADER = "valet-forwarded";
