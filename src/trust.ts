import type { IssuerKeys, Platform, Provider } from "./storage.js";

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** True for a URL hostname that names this machine. */
export function isLoopbackHost(hostname: string): boolean {
  return LOOPBACK.has(hostname);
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
  return url.protocol === "http:" && LOOPBACK.has(url.hostname);
}

/** An issuer identifier as RFC 8414 section 2 defines it. */
export function isIssuerIdentifier(value: string): boolean {
  if (!isSecureUrl(value)) return false;
  const url = new URL(value);
  return !url.search && !url.hash && !value.includes("?") && !value.includes("#");
}

function checkKeys(label: string, keys: IssuerKeys): void {
  if ("jwks" in keys) {
    if (!Array.isArray(keys.jwks?.keys) || keys.jwks.keys.length === 0) {
      throw new Error(`${label}: keys.jwks must hold at least one key.`);
    }
    // A private key here would be a leaked secret, not a trust anchor.
    if (keys.jwks.keys.some((key) => "d" in key || "k" in key)) {
      throw new Error(`${label}: keys.jwks must hold public keys only.`);
    }
    return;
  }
  if ("jwksUri" in keys) {
    if (!isSecureUrl(keys.jwksUri)) throw new Error(`${label}: keys.jwksUri must be an https URL.`);
    return;
  }
  if ("discovery" in keys && (keys.discovery === "oauth" || keys.discovery === "oidc")) return;
  throw new Error(`${label}: keys must be one of jwks, jwksUri or discovery.`);
}

/** Throws unless an assertion can match at most one of these (WAG section 6.1). */
export function checkPlatforms(platforms: Platform[]): void {
  const ids = new Set<string>();
  const byIssuer = new Map<string, Platform[]>();
  for (const platform of platforms) {
    const label = `Platform "${platform.id}"`;
    if (!/^[A-Za-z0-9_-]+$/.test(platform.id)) {
      throw new Error(`${label}: id may only use letters, digits, "_" and "-".`);
    }
    if (ids.has(platform.id)) throw new Error(`${label}: id is used twice.`);
    ids.add(platform.id);
    if (!isIssuerIdentifier(platform.issuer)) {
      throw new Error(`${label}: issuer must be an https URL with no query or fragment.`);
    }
    if (platform.tenant && (!platform.tenant.claim || !platform.tenant.value)) {
      throw new Error(`${label}: tenant needs both a claim and a value.`);
    }
    checkKeys(label, platform.keys);
    byIssuer.set(platform.issuer, [...(byIssuer.get(platform.issuer) ?? []), platform]);
  }
  for (const [issuer, group] of byIssuer) {
    if (group.length === 1) continue;
    if (group.some((platform) => !platform.tenant)) {
      throw new Error(`Platforms sharing ${issuer} must each name a tenant claim.`);
    }
    const seen = new Set(group.map((platform) => JSON.stringify([platform.tenant!.claim, platform.tenant!.value])));
    if (seen.size !== group.length) {
      throw new Error(`Two platforms for ${issuer} name the same tenant claim and value.`);
    }
  }
}

export function checkProviders(providers: Provider[]): void {
  const issuers = new Set<string>();
  for (const provider of providers) {
    const label = `Provider "${provider.issuer}"`;
    if (!isIssuerIdentifier(provider.issuer)) {
      throw new Error(`${label}: issuer must be an https URL with no query or fragment.`);
    }
    if (issuers.has(provider.issuer)) throw new Error(`${label}: issuer is listed twice.`);
    issuers.add(provider.issuer);
    if (!provider.name) throw new Error(`${label}: name is required.`);
    checkKeys(label, provider.keys);
  }
}
