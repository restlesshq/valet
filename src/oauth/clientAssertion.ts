import { decodeJwt, decodeProtectedHeader, importJWK, jwtVerify } from "jose";

import { candidateAgentKeys, loadAgentIdentity, verifyWithAny, type FetchAgentJson } from "../poppy/agentIdentity.js";
import { isAgentClientId } from "./agentClient.js";

export const CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/** Both are mandatory for a Company to accept (Poppy 4.1). */
export const CLIENT_ASSERTION_ALGS = ["ES256", "PS384"];
const MAX_LIFETIME_SECONDS = 300;
const SKEW_SECONDS = 30;

export class ClientAssertionError extends Error {
  constructor(
    message: string,
    /** For the owner's log only: what a fetch of the agent's URL saw must not reach the caller. */
    readonly detail?: string,
  ) {
    super(message);
  }
}

const refuse = (message: string) => new ClientAssertionError(message);

export interface VerifyClientAssertionInput {
  assertionType: string;
  assertion: string;
  /** Our issuer. The assertion's `aud` must be exactly this string. */
  issuer: string;
  fetchJson: FetchAgentJson;
  /** Take an http `client_id` on this machine, for a local test agent. */
  allowLoopback?: boolean;
  /** Unix seconds, for tests. */
  now?: number;
}

/** Verifies a Personal Agent's `private_key_jwt` client assertion (RFC 7523, Poppy 4.1). */
export async function verifyClientAssertion(
  input: VerifyClientAssertionInput,
): Promise<{ clientId: string; jti: string; expiresAt: number }> {
  if (input.assertionType !== CLIENT_ASSERTION_TYPE) throw refuse("unsupported client_assertion_type");
  const now = input.now ?? Math.floor(Date.now() / 1000);

  let header: ReturnType<typeof decodeProtectedHeader>;
  let claims: Record<string, unknown>;
  try {
    header = decodeProtectedHeader(input.assertion);
    claims = decodeJwt(input.assertion) as Record<string, unknown>;
  } catch {
    throw refuse("client_assertion is not a JWT");
  }

  // Everything that needs no network runs first, so a junk assertion never makes us fetch its `iss`.
  const { iss, sub, aud, iat, exp, jti } = claims;
  if (!header.alg || !CLIENT_ASSERTION_ALGS.includes(header.alg)) throw refuse("unsupported alg");
  // The agent's key signs other things too, a delegation for one. Only a plain JWT is an assertion.
  if (header.typ !== undefined && String(header.typ).toLowerCase() !== "jwt") throw refuse("wrong typ");
  if (typeof iss !== "string" || iss !== sub || !isAgentClientId(iss, input.allowLoopback)) {
    throw refuse("iss and sub must be the client_id URL");
  }
  // One string, compared exactly: the token endpoint URL, or a list naming us, is refused (Poppy 10.4).
  if (aud !== input.issuer) throw refuse("aud is not this issuer");
  if (typeof iat !== "number" || typeof exp !== "number" || typeof jti !== "string" || !jti) {
    throw refuse("iat, exp and jti are required");
  }
  if (exp - iat > MAX_LIFETIME_SECONDS) throw refuse("assertion lasts more than 5 minutes");
  if (exp < now - SKEW_SECONDS || iat > now + SKEW_SECONDS) throw refuse("assertion is expired or not yet valid");

  // One message for every failure past here: which one it was describes what our fetch saw.
  try {
    const agent = await loadAgentIdentity(iss, input.fetchJson);
    const alg = header.alg;
    const keys = await candidateAgentKeys(agent.jwksUri, header.kid, input.fetchJson);
    await verifyWithAny(keys, async (key) =>
      jwtVerify(input.assertion, await importJWK(key, alg), {
        algorithms: [alg],
        issuer: iss,
        subject: iss,
        audience: input.issuer,
        clockTolerance: SKEW_SECONDS,
        currentDate: new Date(now * 1000),
      }),
    );
  } catch (error) {
    throw new ClientAssertionError("client assertion did not verify", error instanceof Error ? error.message : "error");
  }
  return { clientId: iss, jti, expiresAt: exp };
}
