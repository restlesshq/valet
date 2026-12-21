import { loadAgentIdentity, type AgentIdentity, type FetchAgentJson } from "../poppy/agentIdentity.js";
import { isLoopbackHost } from "../trust.js";

/** A Personal Agent as an OAuth client (Poppy 4.1). Its `client_id` is the URL of its metadata. */
export interface AgentClient extends AgentIdentity {
  redirectUris: string[];
}

function parse(url: unknown): URL | null {
  try {
    return typeof url === "string" ? new URL(url) : null;
  } catch {
    return null;
  }
}

const isLoopbackHttp = (url: URL) => url.protocol === "http:" && isLoopbackHost(url.hostname);
// For a redirect, only the address itself. The name "localhost" can be made to resolve elsewhere.
const isLoopbackRedirect = (url: URL) => url.protocol === "http:" && (url.hostname === "127.0.0.1" || url.hostname === "[::1]");

/** True for a URL `client_id`. `allowLoopback` takes http on this machine, for a local test agent. */
export function isAgentClientId(clientId: string, allowLoopback = false): boolean {
  const url = parse(clientId);
  if (!url) return false;
  return url.protocol === "https:" || (allowLoopback && isLoopbackHttp(url));
}

/** Loads the agent's metadata and checks what sign-in needs of it. Throws with a log-only message. */
export async function resolveAgentClient(clientId: string, fetchJson: FetchAgentJson): Promise<AgentClient> {
  const identity = await loadAgentIdentity(clientId, fetchJson);
  const { metadata } = identity;
  if (metadata.token_endpoint_auth_method !== "private_key_jwt") {
    throw new Error("token_endpoint_auth_method is not private_key_jwt");
  }
  const host = new URL(clientId).hostname;
  const uris = Array.isArray(metadata.redirect_uris) ? metadata.redirect_uris : [];
  const allowed = (raw: unknown) => {
    const url = parse(raw);
    return !!url && ((url.protocol === "https:" && url.hostname === host) || isLoopbackRedirect(url));
  };
  if (uris.length === 0 || !uris.every(allowed)) {
    throw new Error("redirect_uris must be https on the client_id's domain, or loopback http");
  }
  return { ...identity, redirectUris: uris as string[] };
}

/** Exact match, except that a loopback entry matches on any port (RFC 8252 section 7.3). */
export function redirectUriAllowed(client: Pick<AgentClient, "redirectUris">, redirectUri: string): boolean {
  if (client.redirectUris.includes(redirectUri)) return true;
  const wanted = parse(redirectUri);
  if (!wanted || !isLoopbackRedirect(wanted)) return false;
  return client.redirectUris.some((raw) => {
    const entry = parse(raw);
    return (
      !!entry &&
      isLoopbackRedirect(entry) &&
      entry.hostname === wanted.hostname &&
      entry.pathname === wanted.pathname &&
      entry.search === wanted.search
    );
  });
}
