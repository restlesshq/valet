import type { JWK } from "jose";

/** Fetches a document from a URL the agent chose. `fresh` looks past the cache. */
export type FetchAgentJson = (url: string, options?: { fresh?: boolean }) => Promise<unknown>;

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
