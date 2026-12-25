import { EmbeddedJWK, calculateJwkThumbprint, decodeProtectedHeader, jwtVerify } from "jose";

import type { Context } from "../config.js";
import { replayExpiry, sha256Base64url, sha256Hex } from "../encoding.js";

/** The algorithms a DPoP proof may be signed with (RFC 9449). Never symmetric and never "none". */
export const DPOP_ALGS = ["ES256", "ES384", "PS256", "PS384", "EdDSA"];

const PROOF_TYP = "dpop+jwt";
// A proof is made for one request and used at once.
const MAX_AGE_SECONDS = 60;
const SKEW_SECONDS = 30;
const MAX_PROOF_LENGTH = 8192;
const MAX_JTI_LENGTH = 256;

/** A proof that was refused. The message is safe to show the agent. */
export class DpopError extends Error {}

const refused = (why: string) => new DpopError(why);

export interface VerifyDpopProofInput {
  /** The `DPoP` header. */
  proof: string;
  method: string;
  /** The URL the request was made to, as the public sees it. Its query and fragment are ignored. */
  url: string;
  /** The access token sent with the request, when there is one. The proof must then name it. */
  accessToken?: string;
  /** Seconds since the epoch. */
  now: number;
}

export interface VerifiedDpopProof {
  /** The SHA-256 thumbprint of the key that signed the proof (RFC 7638). */
  jkt: string;
  jti: string;
  /** When this proof stops being accepted, so a record of having seen it can be dropped then. */
  acceptedUntil: number;
}

function sameUrlIgnoringQuery(a: string, b: string): boolean {
  try {
    const x = new URL(a);
    const y = new URL(b);
    return x.origin === y.origin && x.pathname === y.pathname;
  } catch {
    return false;
  }
}

/**
 * Check one DPoP proof against the request it came with (RFC 9449 section 4.3). Nothing is stored:
 * the caller decides whether a `jti` seen before is refused.
 */
export async function verifyDpopProof(input: VerifyDpopProofInput): Promise<VerifiedDpopProof> {
  // Two proofs on one request arrive joined by a comma, which is no JWT.
  if (!input.proof || input.proof.length > MAX_PROOF_LENGTH || !/^[\w-]+\.[\w-]+\.[\w-]+$/.test(input.proof)) {
    throw refused("The DPoP header is not one signed JWT.");
  }
  let header: ReturnType<typeof decodeProtectedHeader>;
  try {
    header = decodeProtectedHeader(input.proof);
  } catch {
    throw refused("The DPoP header is not one signed JWT.");
  }
  if (header.typ !== PROOF_TYP) throw refused('The DPoP proof must have the typ "dpop+jwt".');
  if (!header.alg || !DPOP_ALGS.includes(header.alg)) throw refused("The DPoP proof is signed with an algorithm that is not accepted here.");
  const jwk = header.jwk;
  if (!jwk || typeof jwk !== "object") throw refused("The DPoP proof carries no public key.");
  // A private key in a header was published to everyone on the way here.
  if (["d", "p", "q", "dp", "dq", "qi", "k"].some((member) => member in jwk)) {
    throw refused("The DPoP proof carries a private key.");
  }

  let claims: Record<string, unknown>;
  try {
    const { payload } = await jwtVerify(input.proof, EmbeddedJWK, {
      algorithms: DPOP_ALGS,
      typ: PROOF_TYP,
      clockTolerance: SKEW_SECONDS,
      currentDate: new Date(input.now * 1000),
    });
    claims = payload as Record<string, unknown>;
  } catch {
    throw refused("The DPoP proof's signature does not verify under the key it carries.");
  }

  if (typeof claims.jti !== "string" || !claims.jti || claims.jti.length > MAX_JTI_LENGTH) throw refused("The DPoP proof has no usable jti.");
  if (claims.htm !== input.method.toUpperCase()) throw refused("The DPoP proof's htm is not this request's method.");
  if (typeof claims.htu !== "string" || !sameUrlIgnoringQuery(claims.htu, input.url)) {
    throw refused("The DPoP proof's htu is not this request's URL.");
  }
  // Not symmetric: one dated ahead would otherwise stay good for twice the window.
  const age = typeof claims.iat === "number" ? input.now - claims.iat : NaN;
  if (!(age >= -SKEW_SECONDS && age <= MAX_AGE_SECONDS + SKEW_SECONDS)) {
    throw refused("The DPoP proof's iat is not recent. Sign a new one for each request.");
  }
  if (input.accessToken !== undefined) {
    if (claims.ath !== (await sha256Base64url(input.accessToken))) throw refused("The DPoP proof's ath is not this access token's hash.");
  }

  return {
    jkt: await calculateJwkThumbprint(jwk as Parameters<typeof calculateJwkThumbprint>[0], "sha256"),
    jti: claims.jti,
    acceptedUntil: (claims.iat as number) + MAX_AGE_SECONDS + SKEW_SECONDS,
  };
}

/**
 * Check the proof on a request to Valet, and spend it: one proof is good for one request.
 * Resolves to the key's thumbprint. Throws `DpopError` for a proof that is refused.
 */
export async function acceptDpopProof(
  ctx: Context,
  request: Request,
  url: string,
  accessToken?: string,
): Promise<string> {
  const verified = await verifyDpopProof({
    proof: request.headers.get("dpop") ?? "",
    method: request.method,
    url,
    ...(accessToken === undefined ? {} : { accessToken }),
    now: ctx.nowSeconds(),
  });
  const seen = `dpop-jti:${verified.jkt}:${await sha256Hex(verified.jti)}`;
  if ((await ctx.storage.counters.increment(seen, replayExpiry(verified.acceptedUntil))) > 1) {
    throw refused("This DPoP proof was already used. Sign a new one for each request.");
  }
  return verified.jkt;
}
