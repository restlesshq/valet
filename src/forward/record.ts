import type { Context } from "../config.js";
import { isDroppedRequestHeader, isPlatformIdentityHeader, namedByConnection } from "./headers.js";
import type { Call } from "./relay.js";

// A name that usually holds a credential, whatever the API's document says. Wide on purpose: a
// header missing from a log costs little, and a key written into one cannot be taken back out.
const CREDENTIAL_NAME = /auth(?!or)|token|secret|passw|credential|session|signature|cookie|jwt|bearer|apikey|key$|(^|[-_.])key[-_.]|^sig$/i;

const MAX_USER_AGENT = 512;

/** Shorter than this, a key would turn up by chance in values that have nothing to do with it. */
const MIN_MATCHED_SECRET = 4;

/** True for a header or parameter whose name says it holds a key, here or in most APIs. */
function namesKey(call: Call, name: string): boolean {
  return CREDENTIAL_NAME.test(name) || call.keyNames.has(name.toLowerCase());
}

/** True for a value with the caller's key somewhere in it, wherever it was sent. */
function holdsKey(call: Call, value: string): boolean {
  return call.secrets.some((secret) => secret.length >= MIN_MATCHED_SECRET && value.includes(secret));
}

/** The caller's headers as a log may hold them: the ones sent on to the API, less every one that
 *  holds a key or is named like one. Those dropped on the way to the API are not here either. */
export function recordedRequestHeaders(ctx: Context, request: Request, call: Call): Record<string, string> {
  const hop = namedByConnection(request);
  const kept: Record<string, string> = {};
  request.headers.forEach((value, name) => {
    if (hop.has(name) || ctx.isOwnerDroppedHeader(name) || isPlatformIdentityHeader(name) || isDroppedRequestHeader(name)) return;
    if (!namesKey(call, name) && !holdsKey(call, value)) kept[name] = value;
  });
  return kept;
}

/** The caller's `User-Agent`, cut short for a log. Null when it has the caller's key in it. */
export function recordedUserAgent(request: Request, call: Call): string | null {
  const sent = request.headers.get("user-agent");
  return sent === null || holdsKey(call, sent) ? null : sent.slice(0, MAX_USER_AGENT);
}

/** One side of a query parameter as the API will read it. Null when it cannot be read at all. */
function decoded(part: string): string | null {
  try {
    return decodeURIComponent(part.replaceAll("+", " "));
  } catch {
    return null;
  }
}

/** The caller's query as a log may hold it: each parameter as it was written, less every one
 *  that holds a key or is named like one. No "?" in front, and empty when nothing is left. */
export function recordedQuery(request: Request, call: Call): string {
  const kept: string[] = [];
  for (const part of new URL(request.url).search.slice(1).split("&")) {
    const at = part.indexOf("=");
    const name = decoded(at < 0 ? part : part.slice(0, at));
    const value = decoded(at < 0 ? "" : part.slice(at + 1));
    // One that cannot be decoded cannot be checked, so it is left out.
    if (!part || name === null || value === null) continue;
    if (!namesKey(call, name) && !holdsKey(call, value) && !holdsKey(call, part)) kept.push(part);
  }
  return kept.join("&");
}

/** The answer's headers as the caller was sent them, less any that hands out a credential. */
export function recordedResponseHeaders(headers: Headers, call: Call): Record<string, string> {
  const kept: Record<string, string> = {};
  headers.forEach((value, name) => {
    // A challenge says how to sign in. It is named like a credential and is not one.
    if ((name === "www-authenticate" || !namesKey(call, name)) && !holdsKey(call, value)) kept[name] = value;
  });
  return kept;
}
