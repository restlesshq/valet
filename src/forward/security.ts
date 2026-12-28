import type { CallerKey, Context, KeyPlace, OpenApiDocument } from "../config.js";
import { isKeyName, isUnusableKeyHeader } from "./headers.js";

type Json = Record<string, unknown>;
const isObject = (value: unknown): value is Json => !!value && typeof value === "object" && !Array.isArray(value);

/** One way of proving who is calling: every place in it must hold something. */
export type KeyWay = KeyPlace[];

/** What a call needs, as far as the document says. `ways` is null when no key is needed, or when
 *  the document asks for something Valet cannot look for, such as a client certificate. */
export interface Requirement {
  operation?: { id?: string; path: string };
  ways: KeyWay[] | null;
}

/** Where an API takes its keys, read once from its document and the owner's settings. */
export interface ApiSecurity {
  /** Lower-cased names of the headers and cookies a key may arrive in. */
  headers: Set<string>;
  cookies: Set<string>;
  /** Lower-cased names of every header and query parameter a key may arrive in, for what is logged. */
  names: Set<string>;
  /** A page about getting a key, when the owner or the document names one. */
  keysUrl: string | null;
  requirementFor(method: string, path: string): Requirement;
}

/** A header an API names for its key, unless it is one that is never sent on. */
function headerPlace(name: unknown, prefix?: string): KeyPlace | null {
  if (typeof name !== "string" || !isKeyName("header", name) || isUnusableKeyHeader(name)) return null;
  return prefix === undefined ? { in: "header", name } : { in: "header", name, prefix };
}

/** The place one security scheme puts its key, or null for a scheme with no key to look for.
 *  `cookies` holds the names the owner's `accepts` gave: the only cookies a document may name. */
function placeOf(scheme: unknown, cookies: Set<string>): KeyPlace | null {
  if (!isObject(scheme)) return null;
  const type = scheme.type;
  if (type === "apiKey") {
    if (scheme.in === "header") return headerPlace(scheme.name);
    if (scheme.in === "query" && typeof scheme.name === "string" && isKeyName("query", scheme.name)) return { in: "query", name: scheme.name };
    // A cookie is never taken on the document's word alone: a browser sends the ones it holds for
    // this host unasked, and a document could name one of those. The owner's `accepts` must too.
    if (scheme.in === "cookie" && typeof scheme.name === "string" && cookies.has(scheme.name)) return { in: "cookie", name: scheme.name };
    return null;
  }
  // OAuth and OpenID Connect tokens are sent as bearer tokens (RFC 6750). Swagger 2.0 has `basic`.
  if (type === "oauth2" || type === "openIdConnect") return headerPlace("Authorization", "Bearer ");
  if (type === "basic") return headerPlace("Authorization", "Basic ");
  // Digest, Negotiate and the like answer a challenge from the API, so their first call has no
  // credential to look for. Only a scheme whose credential is sent up front is.
  const word = type === "http" && typeof scheme.scheme === "string" ? scheme.scheme.toLowerCase() : "";
  if (word === "bearer") return headerPlace("Authorization", "Bearer ");
  if (word === "basic") return headerPlace("Authorization", "Basic ");
  return null;
}

/** The ways one `security` list allows. Null when any of them is nothing, or cannot be looked for:
 *  a call is only turned away for a key when it is certain that one is needed. */
function waysOf(security: unknown, schemes: Json, cookies: Set<string>): KeyWay[] | null {
  if (!Array.isArray(security) || security.length === 0) return null;
  const ways: KeyWay[] = [];
  for (const alternative of security) {
    if (!isObject(alternative)) return null;
    const names = Object.keys(alternative);
    if (names.length === 0) return null;
    const way: KeyWay = [];
    for (const name of names) {
      const place = placeOf(schemes[name], cookies);
      if (!place) return null;
      way.push(place);
    }
    ways.push(way);
  }
  return ways;
}

const METHODS = new Set(["get", "put", "post", "delete", "options", "head", "patch", "trace", "query"]);

interface Template {
  path: string;
  segments: (string | RegExp)[];
  /** How many segments are written out in full. The most exact template wins. */
  exact: number;
  item: Json;
}

function templateOf(path: string, item: Json): Template {
  const segments = path.split("/").map((segment) => {
    if (!segment.includes("{")) return segment;
    const pattern = segment.split(/\{[^{}]*\}/).map((literal) => literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("[^/]+");
    return new RegExp(`^${pattern}$`);
  });
  return { path, segments, exact: segments.filter((segment) => typeof segment === "string").length, item };
}

function matches(template: Template, segments: string[]): boolean {
  if (template.segments.length !== segments.length) return false;
  return template.segments.every((expected, index) => {
    const given = segments[index]!;
    return typeof expected === "string" ? expected === given : expected.test(given);
  });
}

/** A scheme may be a reference to another. One step is followed, within the document. */
function resolved(schemes: Json): Json {
  const out: Json = {};
  for (const [name, scheme] of Object.entries(schemes)) {
    const ref = isObject(scheme) && typeof scheme.$ref === "string" ? /^#\/components\/securitySchemes\/([^/]+)$/.exec(scheme.$ref) : null;
    out[name] = ref ? schemes[ref[1]!.replaceAll("~1", "/").replaceAll("~0", "~")] : scheme;
  }
  return out;
}

/** The first https address in the description of a scheme the whole document asks for. That is
 *  where a document says how to get a key, when it says so anywhere. */
/** Longer than this, an address found in a description is not one a person is sent to. */
const MAX_KEYS_URL = 200;

function describedUrl(schemes: Json, document: Json): string | null {
  const first = Array.isArray(document.security) ? document.security[0] : undefined;
  for (const name of isObject(first) ? Object.keys(first) : []) {
    const scheme = schemes[name];
    const found = isObject(scheme) && typeof scheme.description === "string" ? /https:\/\/[^\s<>"'`)\]]+/.exec(scheme.description) : null;
    const url = found?.[0].replace(/[.,;:!?]+$/, "");
    if (url && url.length <= MAX_KEYS_URL && URL.canParse(url) && !new URL(url).username) return url;
  }
  return null;
}

function read(document: OpenApiDocument | null, accepts: KeyPlace[] | null, keysUrl: string | null): ApiSecurity {
  const swagger = !!document && typeof document.openapi !== "string";
  const components = document && isObject(document.components) ? document.components : {};
  const given = swagger ? document!.securityDefinitions : components.securitySchemes;
  const schemes = resolved(isObject(given) ? given : {});
  const cookies = new Set((accepts ?? []).flatMap((place) => (place.in === "cookie" ? [place.name] : [])));
  const everywhere = document ? waysOf(document.security, schemes, cookies) : null;
  const owners = accepts?.map((place) => [place]) ?? null;
  const templates = Object.entries(document && isObject(document.paths) ? document.paths : {})
    .filter((entry): entry is [string, Json] => isObject(entry[1]))
    .map(([path, item]) => templateOf(path, item))
    .sort((a, b) => b.exact - a.exact);

  const headers = new Set<string>();
  const names = new Set<string>();
  const places = [...Object.values(schemes).map((scheme) => placeOf(scheme, cookies)), ...(accepts ?? [])];
  for (const place of places) {
    if (place?.in === "header") headers.add(place.name.toLowerCase());
    if (place && place.in !== "cookie") names.add(place.name.toLowerCase());
  }

  return {
    headers,
    cookies,
    names,
    keysUrl: keysUrl ?? describedUrl(schemes, document ?? {}),
    requirementFor(method, path) {
      const segments = (path || "/").split("/");
      // A path written with or without its last slash is the same operation to most APIs.
      const lenient = path.length > 1 && path.endsWith("/") ? path.slice(0, -1).split("/") : null;
      const template = templates.find((candidate) => matches(candidate, segments) || (lenient !== null && matches(candidate, lenient)));
      const found = template && METHODS.has(method.toLowerCase()) ? template.item[method.toLowerCase()] : undefined;
      const operation = isObject(found) ? found : undefined;
      const named = operation && {
        operation: { ...(typeof operation.operationId === "string" ? { id: operation.operationId } : {}), path: template!.path },
      };
      // An operation's own list replaces the document's, and an empty one means no key at all.
      const own = operation && "security" in operation;
      if (own && waysOf(operation.security, schemes, cookies) === null) return { ...named, ways: null };
      // The owner's word on where a key goes stands in for the document's, wherever one is needed.
      const ways = owners ?? (own ? waysOf(operation.security, schemes, cookies) : everywhere);
      return { ...named, ways };
    },
  };
}

// A document is read once for as long as it is the same object, whichever Valet asks. An owner
// whose `openapi` function builds a new one for each call pays for the reading each time.
const cache = new WeakMap<object, Map<string, ApiSecurity>>();
const NO_DOCUMENT = {};

/** Where this API takes its keys. A document that cannot be read is reported, and counts as none. */
export async function apiSecurity(ctx: Context): Promise<ApiSecurity> {
  let document: OpenApiDocument | null = null;
  try {
    document = ctx.openapi ? await ctx.openapi() : null;
  } catch (error) {
    ctx.onError(error);
  }
  const accepts = ctx.passThrough?.accepts ?? null;
  const keysUrl = ctx.passThrough?.keysUrl ?? null;
  const readings = cache.get(document ?? NO_DOCUMENT) ?? new Map<string, ApiSecurity>();
  cache.set(document ?? NO_DOCUMENT, readings);
  // The owner's settings are part of what was read, and two Valets may share one document.
  const settings = JSON.stringify([accepts, keysUrl]);
  let security = readings.get(settings);
  if (!security) readings.set(settings, (security = read(document, accepts, keysUrl)));
  return security;
}

/** One part of a key a call arrived with. `value` is the key, so it goes nowhere but the API. */
export interface FoundKey {
  place: KeyPlace;
  value: string;
}

/** The cookies of a request, by name. */
export function cookiesOf(request: Request): Map<string, string> {
  const cookies = new Map<string, string>();
  for (const part of (request.headers.get("cookie") ?? "").split(";")) {
    const at = part.indexOf("=");
    if (at > 0 && !cookies.has(part.slice(0, at).trim())) cookies.set(part.slice(0, at).trim(), part.slice(at + 1).trim());
  }
  return cookies;
}

function valueAt(place: KeyPlace, request: Request, query: URLSearchParams): string | null {
  if (place.in === "query") return query.get(place.name) || null;
  if (place.in === "cookie") return cookiesOf(request).get(place.name) || null;
  const sent = request.headers.get(place.name)?.trim();
  if (!sent) return null;
  if (place.prefix === undefined) return sent;
  const word = place.prefix.trim();
  const rest = sent.slice(word.length);
  // The scheme word, in any case, then at least one space and a value.
  if (sent.slice(0, word.length).toLowerCase() !== word.toLowerCase() || !/^\s+\S/.test(rest)) return null;
  return rest.trim();
}

/** The key a call carries for the first way it fully meets, or null when it meets none. */
export function findKey(ways: KeyWay[], request: Request): FoundKey[] | null {
  const query = new URL(request.url).searchParams;
  for (const way of ways) {
    const found = way.map((place) => ({ place, value: valueAt(place, request, query) }));
    if (found.every((part) => part.value !== null)) return found as FoundKey[];
  }
  return null;
}

/** The key of a call when nothing says where the API takes one: whatever `Authorization` holds. */
export function authorizationKey(request: Request): FoundKey[] | null {
  const sent = request.headers.get("authorization")?.trim();
  if (!sent) return null;
  const value = /^[A-Za-z0-9._~+-]+\s+(\S.*)$/.exec(sent)?.[1] ?? sent;
  return [{ place: { in: "header", name: "Authorization" }, value }];
}

const SHOWN = 4;
/** Shorter than this and four characters would be too much of the key to give away. */
const MIN_LENGTH_TO_SHOW = 16;

/** A key as it may be written to a log: its last four characters, and none at all for a key so
 *  short that four would be a real share of it. Never enough to rebuild a key or to narrow a guess. */
export function maskKey(key: string): string {
  return key.length < MIN_LENGTH_TO_SHOW ? "..." : `...${key.slice(-SHOWN)}`;
}

/** What may be said of a key: where it arrived and its masked form. The key itself is left behind. */
export function describeKey(found: FoundKey[]): CallerKey {
  // An API that wants two things together is named by the first, which is the one it lists first.
  const { place, value } = found[0]!;
  return { in: place.in, name: place.name, masked: maskKey(value) };
}
