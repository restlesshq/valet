import { isIP } from "node:net";

import { isSafeIpAddress } from "guarded-fetch";

import type { ValetConfig } from "./config.js";
import { CALLER_HEADER_PREFIX } from "./forward/callerHeaders.js";
import { HEADER_NAME, isKeyName, isOrdinaryRequestHeader, isUnusableKeyHeader } from "./forward/headers.js";
import { isSessionCookie } from "./keySession.js";
import { isIssuerIdentifier, isLocalhostName, isLoopbackHost } from "./trust.js";
import {
  describe,
  fail,
  flag,
  func,
  httpUrl,
  isRecord,
  list,
  methods,
  optionalFunc,
  optionalText,
  settingsOf,
  text,
  textList,
  wholeNumber,
} from "./validate.js";

const CONFIG = [
  "issuer", "resource", "name", "scopes", "storage", "keys", "identity", "anonymous", "upstream", "credential", "apiKeys",
  "verifyKey", "openapi", "upstreamFetch", "lifetimes", "limits", "clientIp", "onEvent", "onError", "fetch", "agentFetch",
  "keyCache", "now", "selfCheck", "dpop", "onCall", "captureBodies", "keyFingerprint", "limitCall",
] as const;
const SCOPE = ["name", "description", "write", "paths", "changes", "personalData"] as const;
const UPSTREAM = [
  "url", "auth", "allowInsecure", "timeoutSeconds", "callerHeaders", "mount", "passThrough", "allowPrivateNetwork",
  "dropHeaders", "maxRequestBytes", "maxResponseBytes",
] as const;

/** Every path Valet answers itself, under the issuer. The forwarder may be mounted over none of them. */
export const OWN_PATHS = [
  "/.well-known/oauth-authorization-server",
  "/.well-known/oauth-protected-resource",
  "/.well-known/poppy.json",
  "/openapi.json",
  "/.well-known/jwks.json",
  "/oauth/authorize",
  "/oauth/token",
  "/oauth/revoke",
  "/agent/identity",
  "/agent/identity/claim",
  "/agent/identity/claim/complete",
  "/agent/event/notify",
  "/claim",
  "/connected",
] as const;

// What `captureBodies` keeps is held in memory for as long as the call runs.
const MAX_CAPTURE_BYTES = 1024 * 1024;

// Each must exist, or a request fails halfway through with "is not a function".
const STORAGE = {
  platforms: ["findByIssuer"],
  providers: ["findByIssuer"],
  agents: ["find", "count", "admit"],
  registrations: ["create", "find", "findByClaimToken", "findByAttemptToken", "findByProvider", "save"],
  grants: ["createCode", "findCode", "takeCode", "createRefreshToken", "findRefreshToken", "takeRefreshToken", "listRefreshTokens"],
  credentials: ["find", "save", "delete"],
  counters: ["increment", "read"],
} as const;
const OLDER = " A storage adapter written for an earlier version of Valet will be missing it.";

// RFC 6749 section 3.3: printable ASCII with no space, quote or backslash.
const SCOPE_TOKEN = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
function checkIssuer(config: Record<string, unknown>): URL {
  const issuer = text("issuer", config.issuer);
  if (!isIssuerIdentifier(issuer) || issuer.endsWith("/")) {
    fail("issuer must be an https URL with no query, fragment or trailing slash.");
  }
  // The issuer is compared as one exact string everywhere, by us and by every agent. A form a
  // URL parser would rewrite, such as an upper-case host, would never match what they compute.
  const parsed = new URL(issuer);
  const canonical = `${parsed.origin}${parsed.pathname.replace(/\/$/, "")}`;
  if (canonical !== issuer) fail(`issuer must be written the way a URL parser would write it: ${canonical}`);
  if (config.resource !== undefined && (typeof config.resource !== "string" || !URL.canParse(config.resource))) {
    fail("resource must be an absolute URL.");
  }
  return parsed;
}

function checkScopes(given: unknown, passThrough: boolean): void {
  const scopes = list("scopes", given);
  if (passThrough) {
    // Nothing checks a scope on a call that carries the API's own key, so one listed here would
    // promise the owner a limit that is not there.
    if (scopes.length > 0) fail("scopes must be an empty list with upstream.passThrough. A key that is passed through may do whatever your API lets it, and no scope here would limit it.");
    return;
  }
  if (scopes.length === 0) fail("at least one scope is required.");
  const names = new Set<string>();
  scopes.forEach((entry, index) => {
    const where = `scopes[${index}]`;
    const scope = settingsOf(where, entry, SCOPE);
    const name = text(`${where}.name`, scope.name);
    if (!SCOPE_TOKEN.test(name)) fail(`"${name}" is not a valid scope name. A name has no spaces, quotes or backslashes.`);
    if (names.has(name)) fail(`scope "${name}" is listed twice.`);
    names.add(name);
    // People read this on the consent page. Without it they would be asked to approve "undefined".
    text(`${where}.description`, scope.description);
    flag(`${where}.write`, scope.write);
    flag(`${where}.personalData`, scope.personalData);
    if (scope.changes !== undefined && !["none", "reversible", "irreversible"].includes(scope.changes as string)) {
      fail(`${where}.changes must be "none", "reversible" or "irreversible".`);
    }
    if (scope.paths !== undefined) {
      const paths = textList(`${where}.paths`, scope.paths);
      if (paths.length === 0) fail(`${where}.paths is empty, so the scope would cover nothing. Leave it out to cover every path.`);
      for (const path of paths) {
        if (!/^\/[^?#]*$/.test(path) || (path.length > 1 && path.endsWith("/"))) {
          fail(`scope "${name}" has the path "${path}". Paths start with "/" and do not end with one.`);
        }
      }
    }
  });
  // Two scopes that each cover every path cannot be told apart when a call arrives, so the
  // consent page would promise a narrower grant than is enforced.
  const typed = scopes as { name: string; write?: boolean; paths?: string[] }[];
  for (const write of [false, true]) {
    const everywhere = typed.filter((scope) => !!scope.write === write && !scope.paths);
    if (everywhere.length > 1) {
      const both = everywhere.map((scope) => `"${scope.name}"`).join(" and ");
      fail(`scopes ${both} would each allow the same calls. Give each one \`paths\`, or keep one.`);
    }
    const byPaths = new Map<string, string>();
    for (const scope of typed.filter((candidate) => !!candidate.write === write && candidate.paths)) {
      const key = JSON.stringify([...scope.paths!].sort());
      const twin = byPaths.get(key);
      if (twin) fail(`scopes "${twin}" and "${scope.name}" cover the same paths, so they would each allow the same calls. Keep one, or give them different paths.`);
      byPaths.set(key, scope.name);
    }
  }
}

function checkStorage(storage: unknown): void {
  if (!isRecord(storage)) fail(`storage must be a storage adapter, such as memoryStorage(). It was ${describe(storage)}.`);
  for (const [store, names] of Object.entries(STORAGE)) methods(`storage.${store}`, storage[store], names, OLDER);
}

function checkIdentity(identity: unknown): void {
  if (identity === undefined) return;
  methods("identity", identity, ["current", "signInUrl"]);
  const { findByEmail, create } = identity as Record<string, unknown>;
  optionalFunc("identity.findByEmail", findByEmail);
  optionalFunc("identity.create", create);
  // One without the other does nothing at all, which is not what whoever wrote it meant.
  if ((findByEmail === undefined) !== (create === undefined)) {
    fail("identity.findByEmail and identity.create only work together. Supply both, or neither.");
  }
}

function checkUpstream(given: unknown, issuer: URL): void {
  if (given === undefined) return;
  const upstream = settingsOf("upstream", given, UPSTREAM);
  const url = httpUrl("upstream.url", upstream.url);
  if (url.search || url.hash) fail("upstream.url must not have a query or fragment.");
  if (url.username || url.password) fail("upstream.url must not hold a user name or password.");
  flag("upstream.allowInsecure", upstream.allowInsecure);
  flag("upstream.callerHeaders", upstream.callerHeaders);
  // `localhost` is this machine wherever Valet runs. A name under it is often sent to DNS, which can
  // answer with another machine, and the forwarded call would carry the API's credential there.
  if (url.protocol === "http:" && isLocalhostName(url.hostname) && !upstream.allowInsecure) {
    fail(
      `upstream.url is http on ${url.hostname}. Not every system keeps a name under localhost on this machine, ` +
        "and the API's credential would go wherever it leads. Use http://localhost, or set upstream.allowInsecure.",
    );
  }
  if (url.protocol === "http:" && !isLoopbackHost(url.hostname) && !upstream.allowInsecure) {
    fail(
      "upstream.url is http, so the API's credential would cross the network unencrypted. " +
        "Use https, or set upstream.allowInsecure if that link is private.",
    );
  }
  const mount = checkMount(upstream.mount);
  // Forwarding into Valet's own forwarder would send each call, and the API's key, round again.
  // An API elsewhere on the same host is fine: an app may serve both.
  const forwarder = `${issuer.href.replace(/\/$/, "")}${mount}`;
  const target = url.href.replace(/\/$/, "");
  if (target === forwarder || target.startsWith(`${forwarder}/`)) fail("upstream.url is Valet's own address. It must be your API's.");
  flag("upstream.allowPrivateNetwork", upstream.allowPrivateNetwork);
  for (const name of ["maxRequestBytes", "maxResponseBytes"] as const) {
    if (upstream[name] !== undefined) wholeNumber(`upstream.${name}`, upstream[name]);
  }
  if (upstream.dropHeaders !== undefined) {
    for (const entry of textList("upstream.dropHeaders", upstream.dropHeaders)) {
      const name = entry.endsWith("*") ? entry.slice(0, -1) : entry;
      // A lone "*" would send your API a request with no headers at all.
      if (!HEADER_NAME.test(name) || name.includes("*")) {
        fail(`upstream.dropHeaders has "${entry}". Each entry is a header name, or the start of one followed by "*".`);
      }
    }
  }
  checkPassThrough(upstream.passThrough);

  if (upstream.auth !== undefined) {
    const auth = settingsOf("upstream.auth", upstream.auth, ["header", "prefix"]);
    const header = text("upstream.auth.header", auth.header);
    if (!HEADER_NAME.test(header)) fail("upstream.auth.header is not a valid header name.");
    // The credential is set last, so it would replace what says who is calling.
    if (upstream.callerHeaders && header.toLowerCase().startsWith(CALLER_HEADER_PREFIX)) {
      fail(`upstream.auth.header is ${header}, and upstream.callerHeaders keeps every header that starts with "Valet-" for itself. Send the credential in another header.`);
    }
    if (auth.prefix !== undefined && typeof auth.prefix !== "string") {
      fail(`upstream.auth.prefix must be text, such as "Bearer ". It was ${describe(auth.prefix)}.`);
    }
  }
  const timeout = upstream.timeoutSeconds;
  if (timeout !== undefined && (typeof timeout !== "number" || !Number.isFinite(timeout) || timeout <= 0)) {
    fail(`upstream.timeoutSeconds must be a positive number. It was ${typeof timeout === "number" ? timeout : describe(timeout)}.`);
  }
}

/** The mount, as the forwarder's path under the issuer: empty for the root. */
function checkMount(given: unknown): string {
  if (given === undefined) return "/api";
  const mount = text("upstream.mount", given);
  if (mount === "/") return "";
  // Compared with the path of each request as a URL parser writes it, so it is held to characters
  // a parser leaves alone, and to whole segments.
  if (!/^(\/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)+$/.test(mount)) {
    fail(`upstream.mount must be "/" or a path such as "/api": it starts with "/", does not end with one, and uses only letters, digits, ".", "_", "~" and "-". It was "${mount}".`);
  }
  const shadowed = OWN_PATHS.find((path) => path === mount || path.startsWith(`${mount}/`));
  if (shadowed) fail(`upstream.mount is ${mount}, which would take ${shadowed} away from Valet. Mount your API somewhere else, or at "/".`);
  return mount;
}

const MAX_KEYS_URL = 500;
/** The longest a pass-through Valet will wait for an API to start answering, in seconds. */
const MAX_PASS_THROUGH_TIMEOUT = 300;

function checkPassThrough(given: unknown): void {
  if (given === undefined || typeof given === "boolean") return;
  // The text "false" would otherwise switch it on.
  if (!isRecord(given)) fail(`upstream.passThrough must be true, or an object of its settings. It was ${describe(given)}.`);
  const passThrough = settingsOf("upstream.passThrough", given, ["accepts", "keysUrl", "unlimited"]);
  flag("upstream.passThrough.unlimited", passThrough.unlimited);
  if (passThrough.accepts !== undefined) {
    const places = list("upstream.passThrough.accepts", passThrough.accepts);
    if (places.length === 0) fail("upstream.passThrough.accepts is empty. Leave it out to read where a key goes from `openapi`.");
    places.forEach((entry, index) => {
      const where = `upstream.passThrough.accepts[${index}]`;
      const place = settingsOf(where, entry, ["in", "name", "prefix"]);
      if (!["header", "query", "cookie"].includes(place.in as string)) fail(`${where}.in must be "header", "query" or "cookie".`);
      const name = text(`${where}.name`, place.name);
      if (place.in !== "header") {
        if (place.prefix !== undefined) fail(`${where}.prefix is only for a key in a header.`);
        // A caller with no key is told this name, so it is a short plain word.
        if (!isKeyName(place.in as "query" | "cookie", name)) fail(`${where}.name must be 40 characters at most, of letters, digits and . _ ~ - [ ].`);
        // Named here, Valet's own sign-in cookie would be asked of every caller, and is never sent on.
        if (place.in === "cookie" && isSessionCookie(name)) fail(`${where}.name is ${name}, which is Valet's own cookie. An API's key cannot arrive in it.`);
        return;
      }
      if (!isKeyName("header", name)) fail(`${where}.name must be 40 characters at most, of letters, digits, - and _.`);
      // Named as the key's place, a header such as User-Agent would have a key found on every call.
      if (isOrdinaryRequestHeader(name)) fail(`${where}.name is ${name}, which most calls carry anyway. An API's key cannot arrive in it.`);
      // Named as the key's place, a header such as Host would be let through with whatever a caller wrote.
      if (isUnusableKeyHeader(name)) fail(`${where}.name is ${name}, which Valet never sends on. An API's key cannot arrive in it.`);
      if (place.prefix !== undefined && (typeof place.prefix !== "string" || !/^[A-Za-z0-9._~+-]+ $/.test(place.prefix))) {
        fail(`${where}.prefix must be one word and a space, such as "Bearer ".`);
      }
    });
  }
  if (passThrough.keysUrl !== undefined) {
    const url = httpUrl("upstream.passThrough.keysUrl", passThrough.keysUrl);
    // A caller is told to send a person here for a key, so it must be a page they can trust the address of.
    if (url.protocol !== "https:" && !isLoopbackHost(url.hostname)) fail("upstream.passThrough.keysUrl must be an https URL.");
    if (url.username || url.password) fail("upstream.passThrough.keysUrl must not hold a user name or password.");
    if (url.href.length > MAX_KEYS_URL) fail(`upstream.passThrough.keysUrl must be ${MAX_KEYS_URL} characters at most.`);
  }
}

/** True for a host that names this machine or a private network without asking DNS. */
function isPrivateHost(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  if (host === "localhost" || /\.(localhost|local|internal)$/.test(host)) return true;
  return isIP(host) !== 0 && !isSafeIpAddress(host);
}

// With pass-through there is no pass, no sign-in and nobody Valet knows. A setting that only
// means something with those would be set, believed, and never used.
function checkPassThroughAlone(config: Record<string, unknown>): void {
  const upstream = isRecord(config.upstream) ? config.upstream : {};
  if (!upstream.passThrough) {
    const unused = ["keyFingerprint", "limitCall"].find((name) => config[name] !== undefined);
    if (unused) fail(`${unused} is set, but upstream.passThrough is not. It is only asked about a key that a caller sends for your API.`);
    return;
  }
  const why: [string, unknown, string][] = [
    ["identity", config.identity, "Nobody signs in: each caller sends the API's own key."],
    ["credential", config.credential, "The caller's own key is what is sent, so Valet supplies none."],
    ["anonymous", config.anonymous, "No pass is issued, so there is nothing for an anonymous agent to be given."],
    ["verifyKey", config.verifyKey, "Nobody pastes a key to check: your API judges each key as it arrives."],
    ["upstream.auth", upstream.auth, "The key is sent on where the caller put it. Say where your API takes one in upstream.passThrough.accepts."],
    ["upstream.callerHeaders", upstream.callerHeaders || undefined, "Valet does not know who is calling: it only passes their key on."],
    ["dpop", config.dpop || undefined, "No pass is issued, so there is none to bind."],
  ];
  const wrong = why.find(([, value]) => value !== undefined);
  if (wrong) fail(`${wrong[0]} is set with upstream.passThrough. ${wrong[2]}`);
  // Every waiting call holds a connection, and anyone at all can make one.
  if (typeof upstream.timeoutSeconds === "number" && upstream.timeoutSeconds > MAX_PASS_THROUGH_TIMEOUT) {
    fail(`upstream.timeoutSeconds may be ${MAX_PASS_THROUGH_TIMEOUT} at most with upstream.passThrough. It was ${upstream.timeoutSeconds}.`);
  }
  const limits = isRecord(config.limits) ? config.limits : {};
  const limit = ["callsPerMinutePerCaller", "writesPerDayPerCaller"].find((name) => limits[name] !== undefined);
  if (limit) fail(`limits.${limit} is set with upstream.passThrough. Those count calls by pass, and there is none. Use limitCall.`);

  // Refused here, once, and not on every call: the default fetch would turn each one away.
  const url = new URL(upstream.url as string);
  if (isPrivateHost(url.hostname) && upstream.allowPrivateNetwork !== true && config.upstreamFetch === undefined) {
    fail(
      `upstream.url is on this machine or a private network (${url.hostname}), and with upstream.passThrough calls are not sent to those. ` +
        "For local development, set upstream.allowPrivateNetwork.",
    );
  }
  // Nothing else here slows anyone trying keys against the API, so going without is said out loud.
  const unlimited = isRecord(upstream.passThrough) && upstream.passThrough.unlimited === true;
  if (config.limitCall === undefined && !unlimited) {
    fail("upstream.passThrough is set with no limitCall. Without one, anyone can try keys against your API through Valet as fast as it answers. Pass limitCall, or set upstream.passThrough.unlimited to true to go without.");
  }
  if (config.limitCall !== undefined && unlimited) fail("upstream.passThrough.unlimited is set, and so is limitCall. Set one or the other.");
}

function checkCallHooks(config: Record<string, unknown>): void {
  for (const name of ["onCall", "keyFingerprint", "limitCall"] as const) optionalFunc(name, config[name]);
  if (config.captureBodies === undefined) return;
  const capture = settingsOf("captureBodies", config.captureBodies, ["maxBytes"]);
  wholeNumber("captureBodies.maxBytes", capture.maxBytes);
  if ((capture.maxBytes as number) > MAX_CAPTURE_BYTES) {
    fail(`captureBodies.maxBytes may be ${MAX_CAPTURE_BYTES} at most. What is kept is held in memory for as long as each call runs.`);
  }
  if (config.onCall === undefined) fail("captureBodies is set, but there is no onCall to hand the bodies to.");
}

function checkOpenApi(openapi: unknown): void {
  if (openapi === undefined || typeof openapi === "function") return;
  checkOpenApiDocument("openapi", openapi);
}

/** An OpenAPI document as parsed JSON or YAML. Also used on what an `openapi` function returns. */
export function checkOpenApiDocument(where: string, document: unknown): void {
  if (!isRecord(document)) {
    fail(`${where} must be the document as an object, parsed from its JSON or YAML, or a function that returns it. It was ${describe(document)}.`);
  }
  if (typeof document.openapi !== "string" && typeof document.swagger !== "string") {
    fail(`${where} does not look like an OpenAPI document: it has neither an \`openapi\` nor a \`swagger\` version.`);
  }
}

function checkApiKeys(config: Record<string, unknown>): void {
  if (config.apiKeys === undefined) return;
  const apiKeys = settingsOf("apiKeys", config.apiKeys, ["scopes", "automatic", "hint", "connect"]);
  func("apiKeys.connect", apiKeys.connect);
  optionalFunc("apiKeys.hint", apiKeys.hint);
  optionalText("apiKeys.automatic", apiKeys.automatic);
  const names = textList("apiKeys.scopes", apiKeys.scopes);
  if (names.length === 0) fail("apiKeys needs at least one scope, or nobody would ever be asked for a key.");
  const scopes = config.scopes as { name: string }[];
  for (const name of names) {
    if (!scopes.some((scope) => scope.name === name)) fail(`apiKeys scope "${name}" is not in scopes.`);
  }
  if (config.upstream) fail("apiKeys is set with upstream. With an upstream, Valet asks for the key and keeps it, so use one or the other.");
  if (!config.identity) fail("apiKeys is set, but there is no identity. A key is kept for a person, so someone has to be signed in.");
}

// The check runs on a key a person pastes. Where nobody pastes one it would sit there unused,
// and whoever set it would believe keys were being checked.
function checkVerifyKey(config: Record<string, unknown>): void {
  optionalFunc("verifyKey", config.verifyKey);
  if (config.verifyKey === undefined) return;
  if (config.credential !== undefined) {
    fail("verifyKey is set with credential. You supply the key yourself, so nobody pastes one to check.");
  }
  if (!config.upstream && !config.apiKeys) {
    fail("verifyKey is set, but there is neither upstream nor apiKeys. Nobody is asked for a key, so it would never be called.");
  }
  if (isRecord(config.apiKeys) && config.apiKeys.automatic !== undefined) {
    fail("verifyKey is set with apiKeys.automatic. Your connect finds the key by itself, so nobody pastes one to check.");
  }
}

/** Refuse any configuration that would fail later, or quietly do something other than what was meant. */
export function validateConfig(given: ValetConfig): void {
  const config = settingsOf("config", given, CONFIG);
  const issuer = checkIssuer(config);
  text("name", config.name);
  // Before the scopes, which pass-through wants empty: a mistyped `passThrough` is named first.
  checkUpstream(config.upstream, issuer);
  checkScopes(config.scopes, isRecord(config.upstream) && !!config.upstream.passThrough);
  checkStorage(config.storage);
  methods("keys", config.keys, ["signJwt", "jwks", "seal", "open"]);
  checkIdentity(config.identity);
  optionalFunc("credential", config.credential);
  checkApiKeys(config);
  checkOpenApi(config.openapi);
  checkCallHooks(config);
  for (const name of ["upstreamFetch", "clientIp", "onEvent", "onError", "fetch", "agentFetch", "now"] as const) {
    optionalFunc(name, config[name]);
  }
  if (config.keyCache !== undefined) methods("keyCache", config.keyCache, ["resolve"]);
  flag("selfCheck", config.selfCheck);
  flag("dpop", config.dpop);
  if (typeof config.now === "function") {
    const now = (config.now as () => unknown)();
    if (!(now instanceof Date) || Number.isNaN(now.getTime())) fail(`now must return a Date. It returned ${describe(now)}.`);
  }

  // Settings that are fine alone and wrong together.
  if (!config.upstream) {
    const unused = ["credential", "openapi", "upstreamFetch", "onCall", "keyFingerprint", "limitCall"].find((name) => config[name] !== undefined);
    if (unused) fail(`${unused} is set, but there is no upstream. Without an API to forward to it would never be used.`);
  } else {
    // Either says where a call may go, and only one of them would be asked.
    if (isRecord(config.upstream) && config.upstream.allowPrivateNetwork !== undefined && config.upstreamFetch !== undefined) {
      fail("upstream.allowPrivateNetwork is set with upstreamFetch. Your own fetch decides where a call may go, so the setting would do nothing.");
    }
    checkPassThroughAlone(config);
  }
  checkVerifyKey(config);
  if (config.anonymous !== undefined) {
    const anonymous = settingsOf("anonymous", config.anonymous, ["scopes"]);
    const names = textList("anonymous.scopes", anonymous.scopes);
    if (names.length === 0) fail("anonymous needs at least one scope.");
    const scopes = config.scopes as { name: string; write?: boolean }[];
    for (const name of names) {
      const scope = scopes.find((candidate) => candidate.name === name);
      if (!scope) fail(`anonymous scope "${name}" is not in scopes.`);
      if (scope.write) fail(`anonymous scope "${name}" is a write scope. A person must grant those.`);
    }
    // An anonymous agent has no person, so no pasted key. With no sign-in either, nobody could
    // ever claim it and paste one, and every call it made would be refused.
    if (config.upstream && !config.credential && !config.identity) {
      fail("anonymous is set with neither credential nor identity. An agent with no person has no key to call your API with.");
    }
  }
}
