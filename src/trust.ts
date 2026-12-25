import type { Platform } from "./storage.js";
import { describe, fail, isRecord, list, optionalText, settingsOf, text, textList, wholeNumber } from "./validate.js";

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** True for a URL hostname that names this machine. Every `*.localhost` name does (RFC 6761 section 6.3). */
export function isLoopbackHost(hostname: string): boolean {
  return LOOPBACK.has(hostname) || isLocalhostName(hostname);
}

/** True for a name under `localhost`. It means this machine, but unlike `localhost` itself it is often
 *  sent to DNS, so a request to one is safe only when it is connected to the loopback address directly. */
export function isLocalhostName(hostname: string): boolean {
  return hostname.endsWith(".localhost");
}

/** True for an address no caller on the internet has: this machine, or a private network. */
export function isPrivateAddress(address: string): boolean {
  const ip = address.replace(/^::ffff:/i, "");
  if (ip === "::1" || /^f[cd]/i.test(ip) || /^fe[89ab]/i.test(ip)) return true;
  const [a, b] = ip.split(".").map(Number);
  return a === 10 || a === 127 || (a === 172 && b! >= 16 && b! <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
}

/** True for https, and for http on this machine (local development). */
export function isSecureUrl(value: string): boolean {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.protocol === "https:") return true;
  return url.protocol === "http:" && isLoopbackHost(url.hostname);
}

/** An issuer identifier as RFC 8414 section 2 defines it. */
export function isIssuerIdentifier(value: string): boolean {
  if (!isSecureUrl(value)) return false;
  const url = new URL(value);
  return !url.search && !url.hash && !value.includes("?") && !value.includes("#");
}

/** The origin an adapter builds request URLs on: Valet's own. A different one given is a mistake caught here. */
export function adapterOrigin(adapter: string, valet: { issuer: string }, given: unknown): string {
  if (!isRecord(valet) || typeof valet.issuer !== "string") fail(`${adapter} needs the Valet that createValet returned.`);
  const origin = new URL(valet.issuer).origin;
  if (given === undefined) return origin;
  if (typeof given !== "string" || !URL.canParse(given)) fail(`${adapter} options.origin must be a URL. It was ${describe(given)}.`);
  const url = new URL(given);
  if (url.pathname !== "/" || url.search || url.hash) {
    fail(`${adapter} options.origin must be only scheme, host and port. A path belongs in the issuer given to createValet.`);
  }
  // Requests would be answered, but every address Valet hands out would point somewhere else.
  if (url.origin !== origin) fail(`${adapter} options.origin is ${url.origin}, but this Valet's issuer is at ${origin}. Leave origin out, or make them agree.`);
  return origin;
}

/** A public key a signature could be checked with. Catches a pasted private key, and a key too weak to trust. */
export function checkPublicJwk(where: string, key: unknown): void {
  if (!isRecord(key)) fail(`${where} must be a key in JWK form. It was ${describe(key)}.`);
  // A private key here would be a leaked secret, not a trust anchor.
  if ("d" in key || "k" in key) fail(`${where} is a private or shared-secret key. Only public keys belong here.`);
  if (key.kty === "RSA") {
    // 2048 bits is 342 characters of base64url. Anything shorter can be forged.
    if (typeof key.n !== "string" || key.n.length < 342) fail(`${where} is an RSA key of less than 2048 bits.`);
    if (typeof key.e !== "string") fail(`${where} is an RSA key with no exponent.`);
    return;
  }
  if (key.kty === "EC") {
    if (!["P-256", "P-384", "P-521"].includes(key.crv as string)) fail(`${where} is on a curve Valet does not accept.`);
    if (typeof key.x !== "string" || typeof key.y !== "string") fail(`${where} is an EC key with no public point.`);
    return;
  }
  if (key.kty === "OKP") {
    if (key.crv !== "Ed25519" || typeof key.x !== "string") fail(`${where} must be an Ed25519 key.`);
    return;
  }
  fail(`${where} has kty ${JSON.stringify(key.kty)}. It must be RSA, EC or OKP.`);
}

function checkKeys(label: string, given: unknown): void {
  const keys = settingsOf(`${label}: keys`, given, ["jwks", "jwksUri", "discovery"]);
  const chosen = Object.keys(keys);
  if (chosen.length !== 1) fail(`${label}: keys must be exactly one of jwks, jwksUri or discovery.`);
  if ("jwks" in keys) {
    const set = isRecord(keys.jwks) ? keys.jwks.keys : undefined;
    if (!Array.isArray(set) || set.length === 0) fail(`${label}: keys.jwks must be a key set with at least one key: { keys: [...] }.`);
    set.forEach((key, index) => checkPublicJwk(`${label}: keys.jwks.keys[${index}]`, key));
    return;
  }
  if ("jwksUri" in keys) {
    if (typeof keys.jwksUri !== "string" || !isSecureUrl(keys.jwksUri)) fail(`${label}: keys.jwksUri must be an https URL.`);
    return;
  }
  if (keys.discovery !== "oauth" && keys.discovery !== "oidc") fail(`${label}: keys.discovery must be "oauth" or "oidc".`);
}

const PLATFORM = ["id", "name", "issuer", "keys", "tenant", "scopes", "maxAgents", "assertionType"] as const;

/** What a list of platforms can be checked against when the rest of the configuration is at hand. */
export interface PlatformContext {
  /** Valet's own issuer. A platform cannot share it. */
  issuer?: string;
  /** The names of the scopes the API defines. A platform may only be given these. */
  scopes?: string[];
}

/** Throws unless every platform is usable, and an assertion can match at most one (WAG section 6.1). */
export function checkPlatforms(given: unknown, against: PlatformContext = {}): void {
  const platforms = list("platforms", given);
  const ids = new Set<string>();
  const byIssuer = new Map<string, Platform[]>();
  platforms.forEach((entry, index) => {
    const raw = settingsOf(`platforms[${index}]`, entry, PLATFORM);
    const id = text(`platforms[${index}].id`, raw.id);
    const label = `platform "${id}"`;
    if (!/^[A-Za-z0-9_-]+$/.test(id)) fail(`${label}: id may only use letters, digits, "_" and "-".`);
    if (ids.has(id)) fail(`${label}: id is used twice.`);
    ids.add(id);
    if (typeof raw.issuer !== "string" || !isIssuerIdentifier(raw.issuer)) {
      fail(`${label}: issuer must be an https URL with no query or fragment.`);
    }
    // An assertion in Valet's own name is read as one Valet signed, so this platform could never match.
    if (raw.issuer === against.issuer) fail(`${label}: issuer is Valet's own address. It must be the platform's.`);
    optionalText(`${label}: name`, raw.name);
    optionalText(`${label}: assertionType`, raw.assertionType);
    if (raw.maxAgents !== undefined) wholeNumber(`${label}: maxAgents`, raw.maxAgents);
    if (raw.tenant !== undefined) {
      const tenant = settingsOf(`${label}: tenant`, raw.tenant, ["claim", "value"]);
      if (typeof tenant.claim !== "string" || !tenant.claim || typeof tenant.value !== "string" || !tenant.value) {
        fail(`${label}: tenant needs both a claim and a value, as text.`);
      }
    }
    // Without scopes the platform's agents could be granted nothing, and each request would fail.
    const scopes = textList(`${label}: scopes`, raw.scopes);
    if (scopes.length === 0) fail(`${label}: scopes is empty, so its agents could be granted nothing.`);
    const unknown = against.scopes ? scopes.filter((scope) => !against.scopes!.includes(scope)) : [];
    if (unknown.length > 0) {
      fail(`${label}: scopes names ${unknown.map((scope) => `"${scope}"`).join(", ")}, which the API does not define.`);
    }
    checkKeys(label, raw.keys);
    const platform = raw as unknown as Platform;
    byIssuer.set(platform.issuer, [...(byIssuer.get(platform.issuer) ?? []), platform]);
  });
  for (const [issuer, group] of byIssuer) {
    if (group.length === 1) continue;
    if (group.some((platform) => !platform.tenant)) fail(`platforms sharing ${issuer} must each name a tenant claim.`);
    const seen = new Set(group.map((platform) => JSON.stringify([platform.tenant!.claim, platform.tenant!.value])));
    if (seen.size !== group.length) fail(`two platforms for ${issuer} name the same tenant claim and value.`);
  }
}

export function checkProviders(given: unknown): void {
  const providers = list("providers", given);
  const issuers = new Set<string>();
  providers.forEach((entry, index) => {
    const raw = settingsOf(`providers[${index}]`, entry, ["issuer", "name", "keys"]);
    if (typeof raw.issuer !== "string" || !isIssuerIdentifier(raw.issuer)) {
      fail(`providers[${index}]: issuer must be an https URL with no query or fragment.`);
    }
    const label = `provider "${raw.issuer}"`;
    if (issuers.has(raw.issuer)) fail(`${label}: issuer is listed twice.`);
    issuers.add(raw.issuer);
    // Shown to the person being asked to link their account, so it cannot be left to the provider.
    text(`${label}: name`, raw.name);
    checkKeys(label, raw.keys);
  });
}
