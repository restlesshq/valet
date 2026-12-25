import { SignJWT, calculateJwkThumbprint, exportJWK, generateKeyPair } from "jose";

import { sha256Base64url } from "../encoding.js";
import { CLIENT_ASSERTION_TYPE } from "../oauth/clientAssertion.js";
import type { FetchAgentJson } from "../poppy/agentIdentity.js";

export interface TestAgentOptions {
  host?: string;
  /** The Company identifier: what assertions and Session JWTs are addressed to. */
  audience: string;
  /** Unix seconds. Read each time something is signed. */
  now: () => number;
}

/** A Personal Agent with real keys: its two documents, and what it would sign. */
export async function makeTestAgent(options: TestAgentOptions) {
  const host = options.host ?? "agent.example";
  const clientId = `https://${host}/agent.json`;
  const jwksUri = `https://${host}/jwks.json`;
  const redirectUri = `https://${host}/oauth/callback`;
  const root = await generateKeyPair("ES256");
  const rootJwk = { ...(await exportJWK(root.publicKey)), kid: "root-1" };
  const delegated = await generateKeyPair("ES256");
  const delegatedJwk = await exportJWK(delegated.publicKey);
  const delegatedKid = await calculateJwkThumbprint(delegatedJwk);

  const documents: Record<string, unknown> = {
    [clientId]: {
      client_id: clientId,
      client_name: "Example Agent",
      jwks_uri: jwksUri,
      redirect_uris: [redirectUri],
      token_endpoint_auth_method: "private_key_jwt",
    },
    [jwksUri]: { keys: [rootJwk] },
  };

  /** The form fields that authenticate this agent at the token endpoint. */
  async function assertion(claims: Record<string, unknown> = {}): Promise<Record<string, string>> {
    const now = options.now();
    const jwt = await new SignJWT({
      iss: clientId,
      sub: clientId,
      aud: options.audience,
      iat: now,
      exp: now + 120,
      jti: crypto.randomUUID(),
      ...claims,
    })
      .setProtectedHeader({ alg: "ES256", kid: "root-1" })
      .sign(root.privateKey);
    return { client_assertion_type: CLIENT_ASSERTION_TYPE, client_assertion: jwt };
  }

  /** The `Poppy-Session` header for one request, bound to `accessToken` when there is one. */
  async function sessionJwt(request: { method: string; url: string; accessToken?: string }, claims: Record<string, unknown> = {}) {
    const now = options.now();
    const delegation = await new SignJWT({ cnf: { jwk: delegatedJwk }, jti: "dlg-1" })
      .setProtectedHeader({ alg: "ES256", typ: "poppy-delegation+jwt", kid: "root-1" })
      .setIssuer(clientId)
      .setIssuedAt(now - 60)
      .setExpirationTime(now + 3600)
      .sign(root.privateKey);
    return new SignJWT({
      iss: clientId,
      aud: options.audience,
      sid: "Yx2b7Qd_Kp8mR3vT1nWc4A",
      sub: "usr_Q7c1vK",
      htm: request.method,
      htu: request.url,
      iat: now,
      jti: crypto.randomUUID(),
      ...(request.accessToken ? { ath: await sha256Base64url(request.accessToken) } : {}),
      ...claims,
    })
      .setProtectedHeader({ alg: "ES256", typ: "poppy-session+jwt", kid: delegatedKid, poppy_dlg: delegation } as never)
      .sign(delegated.privateKey);
  }

  return { clientId, jwksUri, redirectUri, documents, assertion, sessionJwt };
}

export type TestAgent = Awaited<ReturnType<typeof makeTestAgent>>;

/** Serves the documents of the given agents, as their hosts would. */
export function serveAgents(...agents: Pick<TestAgent, "documents">[]): FetchAgentJson & { calls: string[] } {
  const calls: string[] = [];
  const held = new Set<string>();
  const fetchJson: FetchAgentJson = async (url, options) => {
    // Like the real fetcher: asked for what it already holds, it makes no request.
    if (options?.cachedOnly && !held.has(url)) throw new Error("not fetched");
    if (!options?.cachedOnly) calls.push(url);
    for (const agent of agents) {
      if (url in agent.documents) {
        held.add(url);
        return agent.documents[url];
      }
    }
    throw new Error("status 404");
  };
  return Object.assign(fetchJson, { calls });
}

/** A key an agent holds for DPoP (RFC 9449), and the proofs it signs with it. */
export async function makeDpopKey(now: () => number) {
  const { publicKey, privateKey } = await generateKeyPair("ES256");
  const jwk = await exportJWK(publicKey);

  /** The `DPoP` header for one request. `claims` and `header` override what a correct proof has. */
  async function proof(
    request: { method: string; url: string; accessToken?: string },
    claims: Record<string, unknown> = {},
    header: Record<string, unknown> = {},
  ) {
    return new SignJWT({
      htm: request.method,
      htu: request.url,
      iat: now(),
      jti: crypto.randomUUID(),
      ...(request.accessToken ? { ath: await sha256Base64url(request.accessToken) } : {}),
      ...claims,
    })
      .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk, ...header } as never)
      .sign(privateKey);
  }

  return { jwk, thumbprint: await calculateJwkThumbprint(jwk), proof };
}

export type DpopKey = Awaited<ReturnType<typeof makeDpopKey>>;
