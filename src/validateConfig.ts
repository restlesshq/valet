import type { ValetConfig } from "./config.js";
import { CALLER_HEADER_PREFIX } from "./forward/callerHeaders.js";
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
} from "./validate.js";

const CONFIG = [
  "issuer", "resource", "name", "scopes", "storage", "keys", "identity", "anonymous", "upstream", "credential", "apiKeys",
  "verifyKey", "openapi", "upstreamFetch", "lifetimes", "limits", "clientIp", "onEvent", "onError", "fetch", "agentFetch",
  "keyCache", "now", "selfCheck", "dpop",
] as const;
const SCOPE = ["name", "description", "write", "paths", "changes", "personalData"] as const;
const UPSTREAM = ["url", "auth", "allowInsecure", "timeoutSeconds", "callerHeaders"] as const;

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
const HEADER_NAME = /^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/;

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

function checkScopes(given: unknown): void {
  const scopes = list("scopes", given);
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
  // Forwarding into Valet's own forwarder would send each call, and the API's key, round again.
  // An API elsewhere on the same host is fine: an app may serve both.
  const forwarder = `${issuer.href.replace(/\/$/, "")}/api`;
  const target = url.href.replace(/\/$/, "");
  if (target === forwarder || target.startsWith(`${forwarder}/`)) fail("upstream.url is Valet's own address. It must be your API's.");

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
  checkScopes(config.scopes);
  checkStorage(config.storage);
  methods("keys", config.keys, ["signJwt", "jwks", "seal", "open"]);
  checkIdentity(config.identity);
  checkUpstream(config.upstream, issuer);
  optionalFunc("credential", config.credential);
  checkApiKeys(config);
  checkOpenApi(config.openapi);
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
    const unused = ["credential", "openapi", "upstreamFetch"].find((name) => config[name] !== undefined);
    if (unused) fail(`${unused} is set, but there is no upstream. Without an API to forward to it would never be used.`);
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
