import type { Context } from "../config.js";
import { isDroppedRequestHeader, isPlatformIdentityHeader, namedByConnection } from "./headers.js";
import type { Call } from "./relay.js";

// A name that usually holds a credential, whatever the API's document says. Wide on purpose: a
// header missing from a log costs little, and a key written into one cannot be taken back out.
const CREDENTIAL_NAME = /authori[sz]|auth(?!or)|token|secret|passw|credential|session|signature|cookie|jwt|bearer|apikey|key$|(^|[-_.])key[-_.]|^sig$/i;

const MAX_USER_AGENT = 512;

/** Shorter than this, a key would turn up by chance in values that have nothing to do with it. */
const MIN_MATCHED_SECRET = 4;

/** How many times over a value is decoded when a key is looked for in it. */
const MAX_DECODINGS = 5;

/** Past this many segments a path is searched once, whole, and not a segment at a time as well. */
const MAX_SEGMENTS = 64;

/** Percent-escapes read as text. One that is not valid text is read a byte at a time, so a bad
 *  escape beside a key does not hide the key. */
function unescaped(text: string): string {
  return text.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      return run.replace(/%([0-9A-Fa-f]{2})/g, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)));
    }
  });
}

/** A value as it was written and as each further decoding reads it, until decoding changes nothing. */
function spellings(value: string): string[] {
  const seen = [value];
  for (let round = 0; round < MAX_DECODINGS; round++) {
    const next = unescaped(seen.at(-1)!);
    if (next === seen.at(-1)) break;
    seen.push(next);
  }
  return seen;
}

/** True for a header or parameter whose name says it holds a key, here or in most APIs. */
function namesKey(names: Set<string>, name: string): boolean {
  return CREDENTIAL_NAME.test(name) || names.has(name.toLowerCase());
}

/** True for a value with the caller's key somewhere in it, however many times it was encoded. */
function holdsKey(call: Call, value: string): boolean {
  const secrets = call.secrets.filter((secret) => secret.length >= MIN_MATCHED_SECRET);
  return secrets.length > 0 && spellings(value).some((spelling) => secrets.some((secret) => spelling.includes(secret)));
}

/** The caller's headers as a log may hold them: the ones sent on to the API, less every one that
 *  holds a key or is named like one. Those dropped on the way to the API are not here either. */
export function recordedRequestHeaders(ctx: Context, request: Request, call: Call): Record<string, string> {
  const hop = namedByConnection(request);
  const kept: Record<string, string> = {};
  request.headers.forEach((value, name) => {
    // With no reading of the document there is no telling which header holds a key.
    if (call.blind && name !== "user-agent") return;
    if (hop.has(name) || ctx.isOwnerDroppedHeader(name) || isPlatformIdentityHeader(name) || isDroppedRequestHeader(name)) return;
    // An ID that was not fit to use is not fit to write down either. The one used is in `requestId`.
    if (name === "x-request-id" && value !== call.requestId) return;
    if (!namesKey(call.keyNames, name) && !holdsKey(call, value)) kept[name] = value;
  });
  return kept;
}

// An ID a caller sent is used as it came only when it is plain: the marks a key or a line of
// text would need are not among these.
const PLAIN_ID = /^[A-Za-z0-9._:-]{1,128}$/;

/** True for a request ID that may be written down and sent on: plain, and with no key in it. */
export function isRecordableId(id: string, call: Call): boolean {
  return PLAIN_ID.test(id) && !call.secrets.some((secret) => secret !== "" && id.includes(secret));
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
  // With no reading of the document there is no telling which parameter holds a key.
  if (call.blind) return "";
  for (const part of new URL(request.url).search.slice(1).split("&")) {
    const at = part.indexOf("=");
    const name = decoded(at < 0 ? part : part.slice(0, at));
    const value = decoded(at < 0 ? "" : part.slice(at + 1));
    // One that cannot be decoded cannot be checked, so it is left out.
    if (!part || name === null || value === null) continue;
    // The whole of it is searched, name and all: a key can be written as the name of a parameter.
    const named = spellings(name).some((spelling) => namesKey(call.queryNames, spelling));
    if (!named && !holdsKey(call, part) && !holdsKey(call, part.replaceAll("+", " "))) kept.push(part);
  }
  return kept.join("&");
}

/** An address from the API's answer with its query and fragment left off: a signed address
 *  carries its signature there. Null for one that cannot be read as an address. */
function withoutQuery(value: string): string | null {
  const cut = value.search(/[?#]/);
  const address = cut < 0 ? value : value.slice(0, cut);
  return URL.canParse(address, "https://relative.invalid") ? address : null;
}

/** The answer's headers as the caller was sent them, less any that hands out a credential. */
export function recordedResponseHeaders(headers: Headers, call: Call): Record<string, string> {
  const kept: Record<string, string> = {};
  headers.forEach((value, name) => {
    const shown = name === "location" || name === "content-location" ? withoutQuery(value) : value;
    // A challenge says how to sign in. It is named like a credential and is not one.
    if (shown !== null && (name === "www-authenticate" || !namesKey(call.keyNames, name)) && !holdsKey(call, shown)) kept[name] = shown;
  });
  return kept;
}

/** The path as a log may hold it. A segment with the caller's key in it is left out, and so is
 *  one the document's own path names like a credential, such as `/bot{token}/send`. */
export function recordedPath(path: string, call: Call): string {
  // The document's path for this address, whatever the method: a token in a path is one for HEAD too.
  const template = (call.template ?? call.operation?.path)?.split("/") ?? [];
  const written = (path || "/").split("/");
  // The first of them is the nothing before the leading slash.
  const each = written.length - 1 <= MAX_SEGMENTS;
  const segments = written.map((segment, index) => {
    const named = [...(template[index] ?? "").matchAll(/\{([^{}]*)\}/g)];
    if (named.some((name) => CREDENTIAL_NAME.test(name[1]!))) return template[index]!;
    return each && holdsKey(call, segment) ? "[redacted]" : segment;
  });
  const shown = segments.join("/");
  // A key with a slash in it lies across segments, so the whole is searched once more.
  return holdsKey(call, shown) ? "/[redacted]" : shown;
}
