import { guardedFetch } from "guarded-fetch";
import { createLocalJWKSet, createRemoteJWKSet, customFetch, type JWTVerifyGetKey } from "jose";

import type { IssuerKeys } from "../storage.js";
import { loopbackFetch } from "../loopbackFetch.js";
import { isLocalhostName, isLoopbackHost, isSecureUrl } from "../trust.js";

/** Thrown when a trusted issuer's keys cannot be fetched right now. */
export class KeysUnavailable extends Error {}

export interface KeyCache {
  /** The key lookup for one trusted issuer, from its registration only. */
  resolve(issuer: string, keys: IssuerKeys): Promise<JWTVerifyGetKey>;
}

const FETCH_TIMEOUT_MS = 5_000;
const METADATA_MAX_BYTES = 64 * 1024;
const METADATA_TTL_MS = 10 * 60_000;
const METADATA_RETRY_MS = 30_000;

type Discovered = { until: number; jwksUri: string } | { until: number; failed: true };

/** RFC 8414 section 3.1 puts the well-known part before the issuer's path. */
export function metadataUrl(issuer: string, kind: "oauth" | "oidc"): string {
  const url = new URL(issuer);
  const path = url.pathname.replace(/\/$/, "");
  if (kind === "oidc") return `${url.origin}${path}/.well-known/openid-configuration`;
  return `${url.origin}/.well-known/oauth-authorization-server${path}`;
}

/** A fetch for issuer keys that refuses private addresses, plain http and redirects. A key URL
 *  can come from an issuer's own metadata, so it is not assumed to point somewhere harmless. */
export function guardedKeyFetch(allowLoopback = false): typeof fetch {
  return (async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    // A local test issuer is the one exception, and only when Valet itself is running locally.
    if (allowLoopback && isLoopbackHost(url.hostname)) {
      // A `*.localhost` name is connected to this machine directly, and never looked up.
      return url.protocol === "http:" && isLocalhostName(url.hostname) ? loopbackFetch(url, init) : fetch(url, init);
    }
    return guardedFetch(url, {
      headers: init.headers as Record<string, string> | undefined,
      httpsOnly: true,
      redirect: "manual",
      timeoutMs: FETCH_TIMEOUT_MS,
    });
  }) as typeof fetch;
}

export function createKeyCache(fetchImpl: typeof fetch = guardedKeyFetch()): KeyCache {
  const remote = new Map<string, JWTVerifyGetKey>();
  const discovered = new Map<string, Discovered>();

  const remoteSet = (jwksUri: string): JWTVerifyGetKey => {
    let set = remote.get(jwksUri);
    if (!set) {
      // jose refuses redirects, caches the set and limits refetches itself.
      set = createRemoteJWKSet(new URL(jwksUri), {
        timeoutDuration: FETCH_TIMEOUT_MS,
        [customFetch]: (url, init) => fetchImpl(url, init),
      });
      remote.set(jwksUri, set);
    }
    return set;
  };

  const discover = async (issuer: string, kind: "oauth" | "oidc"): Promise<string> => {
    const response = await fetchImpl(metadataUrl(issuer, kind), {
      headers: { accept: "application/json" },
      redirect: "manual",
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    // With redirects handed back and not followed, one arrives here as a status that is not 200.
    if (response.status !== 200) throw new KeysUnavailable("The issuer's metadata did not load.");
    const text = await response.text();
    if (text.length > METADATA_MAX_BYTES) throw new KeysUnavailable("The issuer's metadata is too large.");
    const document = JSON.parse(text) as { issuer?: unknown; jwks_uri?: unknown };
    // RFC 8414 section 3.3: a document that names another issuer must not be used.
    if (document.issuer !== issuer) throw new KeysUnavailable("The issuer's metadata names a different issuer.");
    const jwksUri = document.jwks_uri;
    if (typeof jwksUri !== "string" || !isSecureUrl(jwksUri)) {
      throw new KeysUnavailable("The issuer's metadata has no usable jwks_uri.");
    }
    if (issuer.startsWith("https:") && !jwksUri.startsWith("https:")) {
      throw new KeysUnavailable("The issuer's jwks_uri is not https.");
    }
    return jwksUri;
  };

  return {
    async resolve(issuer, keys) {
      if ("jwks" in keys) return createLocalJWKSet(keys.jwks);
      if ("jwksUri" in keys) return remoteSet(keys.jwksUri);

      const key = `${keys.discovery} ${issuer}`;
      const cached = discovered.get(key);
      if (cached && cached.until > Date.now()) {
        if ("failed" in cached) throw new KeysUnavailable("The issuer's metadata did not load.");
        return remoteSet(cached.jwksUri);
      }
      try {
        const jwksUri = await discover(issuer, keys.discovery);
        discovered.set(key, { until: Date.now() + METADATA_TTL_MS, jwksUri });
        return remoteSet(jwksUri);
      } catch (error) {
        // Remember the failure briefly, so junk assertions cannot make us refetch in a loop.
        discovered.set(key, { until: Date.now() + METADATA_RETRY_MS, failed: true });
        throw error instanceof KeysUnavailable ? error : new KeysUnavailable("The issuer's metadata did not load.");
      }
    },
  };
}
