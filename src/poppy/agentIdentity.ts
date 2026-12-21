import type { JWK } from "jose";

/** Fetches a document from a URL the agent chose. `fresh` looks past the cache, and `cachedOnly`
 *  must answer from the cache or throw, without making a request. */
export type FetchAgentJson = (url: string, options?: { fresh?: boolean; cachedOnly?: boolean }) => Promise<unknown>;

/** The same fetcher, made to answer only from what it already holds. */
export function cachedOnly(fetchJson: FetchAgentJson): FetchAgentJson {
  return (url) => fetchJson(url, { cachedOnly: true });
}

/** A Personal Agent's published identity: its metadata document and key set (Poppy 4.1). */
export interface AgentIdentity {
  /** The URL the metadata was fetched from. */
  clientId: string;
  clientName?: string;
  jwksUri: string;
  metadata: Record<string, unknown>;
}

function record(value: unknown, what: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error(`${what} is not an object`);
  return value as Record<string, unknown>;
}

/** Throws a plain Error whose message is for the owner's log only: it says what a fetch saw. */
export async function loadAgentIdentity(clientId: string, fetchJson: FetchAgentJson): Promise<AgentIdentity> {
  const metadata = record(await fetchJson(clientId), "client metadata");
  if (metadata.client_id !== clientId) throw new Error("client_id does not match its URL");
  if (typeof metadata.jwks_uri !== "string" || new URL(metadata.jwks_uri).hostname !== new URL(clientId).hostname) {
    throw new Error("jwks_uri is not on the client_id's domain");
  }
  return {
    clientId,
    clientName: typeof metadata.client_name === "string" ? metadata.client_name : undefined,
    jwksUri: metadata.jwks_uri,
    metadata,
  };
}

export async function loadAgentKeys(jwksUri: string, fetchJson: FetchAgentJson, fresh = false): Promise<JWK[]> {
  const jwks = record(await fetchJson(jwksUri, { fresh }), "key set");
  if (!Array.isArray(jwks.keys)) throw new Error("key set has no keys");
  return jwks.keys as JWK[];
}

/** The published key a `kid` names. An agent may just have rotated, so look once past the cache. */
export async function findAgentKey(jwksUri: string, kid: string | undefined, fetchJson: FetchAgentJson): Promise<JWK> {
  let key = (await loadAgentKeys(jwksUri, fetchJson)).find((candidate) => candidate.kid === kid);
  if (!key) key = (await loadAgentKeys(jwksUri, fetchJson, true)).find((candidate) => candidate.kid === kid);
  if (!key) throw new Error("signing key is not in jwks_uri");
  return key;
}

const MAX_CANDIDATE_KEYS = 8;

/** The keys a signature may have been made with: the one its `kid` names, or with no `kid`, any published. */
export async function candidateAgentKeys(jwksUri: string, kid: string | undefined, fetchJson: FetchAgentJson): Promise<JWK[]> {
  if (kid !== undefined) return [await findAgentKey(jwksUri, kid, fetchJson)];
  const keys = await loadAgentKeys(jwksUri, fetchJson);
  if (keys.length === 0) throw new Error("key set has no keys");
  // Bounded, so a key set padded with junk cannot be turned into many signature checks.
  return keys.slice(0, MAX_CANDIDATE_KEYS);
}

/** Run `verify` with each candidate until one passes. Throws the last failure when none does. */
export async function verifyWithAny<T>(keys: JWK[], verify: (key: JWK) => Promise<T>): Promise<T> {
  let failure: unknown = new Error("no key to verify with");
  for (const key of keys) {
    try {
      return await verify(key);
    } catch (error) {
      failure = error;
    }
  }
  throw failure;
}
