import {
  calculateJwkThumbprint,
  decodeJwt,
  decodeProtectedHeader,
  importJWK,
  jwtVerify,
  type JWK,
} from "jose";

import { sha256Base64url } from "../encoding.js";
import { candidateAgentKeys, loadAgentIdentity, verifyWithAny, type AgentIdentity, type FetchAgentJson } from "./agentIdentity.js";

const SESSION_TYP = "poppy-session+jwt";
const DELEGATION_TYP = "poppy-delegation+jwt";
const DELEGATION_ALGS = ["ES256", "PS384"];
const DELEGATION_MAX_SECONDS = 24 * 60 * 60;
/** A Session JWT is signed fresh for each request: good for a minute, plus drift between clocks. */
const MAX_AGE_SECONDS = 60;
const SKEW_SECONDS = 30;

export type PoppyErrorCode = "invalid_session" | "version_unsupported";

export class PoppySessionError extends Error {
  constructor(
    readonly code: PoppyErrorCode,
    message: string,
    /** For the owner's log only: what a fetch of the caller's URL saw must not reach the caller. */
    readonly detail?: string,
  ) {
    super(message);
  }
}

export interface VerifiedPoppySession {
  /** The Personal Agent's `client_id`: the URL of its metadata document. */
  clientId: string;
  clientName?: string;
  sessionId: string;
  /** The agent's opaque, per-Company ID for its user. Never an email. */
  userId: string;
  agentId?: string;
  /** Unique to this one JWT. A caller that tracks these can refuse a second use. */
  jti: string;
  /** Unix seconds. */
  acceptedUntil: number;
}

export interface VerifyPoppySessionInput {
  sessionJwt: string;
  /** The `Poppy-Version` header. */
  version: string | null;
  method: string;
  /** The public URL the agent called, as `poppy.json` lists it. */
  url: string;
  /** The Company identifier (Poppy 3.2): our issuer. More than one only in local development. */
  audiences: string[];
  /** The Bearer token the request carries, if any. The Session JWT must hash it in `ath`. */
  accessToken?: string;
  /** The `client_id` a verified token was issued to ("" for none). Leave undefined for a token
   *  that did not verify: the caller answers that with a 401, which an agent can act on. */
  tokenClientId?: string;
  fetchJson: FetchAgentJson;
  /** Unix seconds, for tests. */
  now?: number;
}

const invalid = (message: string) => new PoppySessionError("invalid_session", message);

function sameUrlIgnoringQuery(a: string, b: string): boolean {
  try {
    const x = new URL(a);
    const y = new URL(b);
    return x.origin === y.origin && x.pathname === y.pathname;
  } catch {
    return false;
  }
}

function asRecord(value: unknown, what: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw invalid(`${what} is not an object`);
  return value as Record<string, unknown>;
}

/** Verifies a `Poppy-Session` header (Poppy 5.2, 5.3), signed in or out. The checks that need
 *  no network run first, so a junk header costs no outbound request. */
export async function verifyPoppySession(input: VerifyPoppySessionInput): Promise<VerifiedPoppySession> {
  // The same major version is compatible from 1.0 (Poppy 3.4).
  if (!input.version || !/^1\.\d+$/.test(input.version.trim())) {
    throw new PoppySessionError("version_unsupported", "Poppy-Version is missing or not 1.x");
  }
  const now = input.now ?? Math.floor(Date.now() / 1000);
  const currentDate = new Date(now * 1000);

  let header: ReturnType<typeof decodeProtectedHeader>;
  let unverified: ReturnType<typeof decodeJwt>;
  try {
    header = decodeProtectedHeader(input.sessionJwt);
    unverified = decodeJwt(input.sessionJwt);
  } catch {
    throw invalid("Poppy-Session is not a JWT");
  }
  const delegation = header.poppy_dlg;
  const iss = unverified.iss;
  if (header.typ !== SESSION_TYP || header.alg !== "ES256") throw invalid("wrong typ or alg");
  // A Session JWT signed directly by a published key carries no delegation and is refused.
  if (typeof delegation !== "string" || typeof header.kid !== "string") throw invalid("no delegation");
  if (typeof iss !== "string") throw invalid("no iss");

  // `aud` is one string, compared exactly: a list naming us among others is refused (Poppy 10.4).
  const claims = unverified as Record<string, unknown>;
  const aud = claims.aud;
  if (typeof aud !== "string" || !input.audiences.includes(aud)) throw invalid("aud is not this Company's identifier");
  if (claims.htm !== input.method.toUpperCase()) throw invalid("htm does not match the request");
  if (typeof claims.htu !== "string" || !sameUrlIgnoringQuery(claims.htu, input.url)) {
    throw invalid("htu does not match the request");
  }
  // Not symmetric: one dated ahead would otherwise stay good for twice the window.
  const age = typeof claims.iat === "number" ? now - claims.iat : NaN;
  if (!(age >= -SKEW_SECONDS && age <= MAX_AGE_SECONDS + SKEW_SECONDS)) {
    throw invalid("iat is outside the acceptance window");
  }
  if (typeof claims.jti !== "string" || !claims.jti) throw invalid("jti");
  if (typeof claims.sid !== "string" || typeof claims.sub !== "string") throw invalid("sid or sub");
  // Signed in: the JWT is bound to this token, and the token to this agent (Poppy 5.3 step 3).
  if (input.accessToken) {
    if (claims.ath !== (await sha256Base64url(input.accessToken))) throw invalid("ath does not match the access token");
    if (input.tokenClientId !== undefined && input.tokenClientId !== iss) {
      throw invalid("the access token was not issued to this agent");
    }
  } else if (claims.ath !== undefined) {
    throw invalid("ath without an access token");
  }

  // 1. The agent's metadata, fetched from the URL that is its client_id.
  // One message for every failure here: which one it was describes what our fetch saw.
  let agent: AgentIdentity;
  try {
    agent = await loadAgentIdentity(iss, input.fetchJson);
  } catch (error) {
    throw new PoppySessionError(
      "invalid_session",
      "could not load the agent's metadata",
      error instanceof Error ? error.message : "error",
    );
  }

  // 2. The delegation, signed by a published key, vouches for the key that signed this request.
  let delegatedJwk: JWK;
  try {
    const delegationHeader = decodeProtectedHeader(delegation);
    if (!delegationHeader.alg || !DELEGATION_ALGS.includes(delegationHeader.alg)) throw invalid("delegation alg");
    const delegationAlg = delegationHeader.alg;
    const published = await candidateAgentKeys(agent.jwksUri, delegationHeader.kid, input.fetchJson);
    const { payload } = await verifyWithAny(published, async (key) =>
      jwtVerify(delegation, await importJWK(key, delegationAlg), {
        algorithms: [delegationAlg],
        typ: DELEGATION_TYP,
        issuer: iss,
        requiredClaims: ["iat", "exp"],
        clockTolerance: SKEW_SECONDS,
        currentDate,
      }),
    );
    if ((payload.exp ?? 0) - (payload.iat ?? 0) > DELEGATION_MAX_SECONDS) {
      throw invalid("delegation lasts more than 24 hours");
    }
    // Without this, a delegation dated next week would be good from today until then:
    // the 24-hour cap only measures the distance between its two dates.
    if ((payload.iat ?? 0) > now + SKEW_SECONDS) throw invalid("delegation is dated in the future");
    delegatedJwk = asRecord(asRecord(payload.cnf, "cnf").jwk, "cnf.jwk") as JWK;
    if ("d" in delegatedJwk) throw invalid("delegated key has private members");
  } catch (error) {
    // Also one message: a key set refetch happens in here, and its outcome must not show through.
    throw new PoppySessionError(
      "invalid_session",
      "delegation did not verify",
      error instanceof Error ? error.message : "error",
    );
  }

  // 3. The Session JWT itself, for this one request.
  try {
    await jwtVerify(input.sessionJwt, await importJWK(delegatedJwk, "ES256"), {
      algorithms: ["ES256"],
      typ: SESSION_TYP,
      issuer: iss,
      audience: aud,
      requiredClaims: ["sid", "sub", "htm", "htu", "iat", "jti"],
      clockTolerance: SKEW_SECONDS,
      currentDate,
    });
    if (header.kid !== (await calculateJwkThumbprint(delegatedJwk))) throw invalid("kid is not the key's thumbprint");
  } catch (error) {
    if (error instanceof PoppySessionError) throw error;
    throw invalid("Session JWT did not verify");
  }

  return {
    clientId: iss,
    clientName: agent.clientName,
    sessionId: claims.sid,
    userId: claims.sub,
    agentId: typeof claims.agent_id === "string" ? claims.agent_id : undefined,
    jti: claims.jti,
    // When this JWT stops being accepted, so a record of having seen it can be dropped then.
    acceptedUntil: (claims.iat as number) + MAX_AGE_SECONDS + SKEW_SECONDS,
  };
}
