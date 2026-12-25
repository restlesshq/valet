import {
  decodeJwt,
  decodeProtectedHeader,
  errors,
  jwtVerify,
  type JWTPayload,
  type JWTVerifyGetKey,
  type JWTVerifyOptions,
  type ProtectedHeaderParameters,
} from "jose";

import type { Context } from "../config.js";
import type { IssuerKeys } from "../storage.js";
import { KeysUnavailable } from "./issuerKeys.js";

export type AssertionProblem =
  | "malformed"
  | "wrong_type"
  | "keys_unavailable"
  | "bad_signature"
  | "expired"
  | "wrong_audience"
  | "missing_claim"
  | "too_long"
  | "issued_in_future"
  | "not_yet_valid"
  | "invalid_claim";

// One fixed message per problem: what a key fetch saw must never reach the caller.
const MESSAGES: Record<AssertionProblem, string> = {
  malformed: "it is not a signed JWT",
  wrong_type: "its `typ` header is not one this endpoint accepts",
  keys_unavailable: "the issuer's keys could not be fetched",
  bad_signature: "its signature does not verify under the issuer's registered keys",
  expired: "it has expired",
  wrong_audience: "its `aud` does not name this server",
  missing_claim: "it lacks one of the claims it must carry, such as iss, sub, aud, iat and jti",
  too_long: "it expires too far in the future",
  issued_in_future: "its `iat` is in the future",
  not_yet_valid: "its `nbf` is in the future",
  invalid_claim: "one of its claims has the wrong type or value",
};

export class AssertionError extends Error {
  constructor(readonly problem: AssertionProblem) {
    super(MESSAGES[problem]);
  }
}

/** Never symmetric and never "none": an issuer proves itself with a private key. */
export const ALGORITHMS = [
  "RS256", "RS384", "RS512",
  "PS256", "PS384", "PS512",
  "ES256", "ES384", "ES512",
  "EdDSA", "Ed25519",
];

const MAX_IDENTIFIER_LENGTH = 512;

export interface Peeked {
  header: ProtectedHeaderParameters;
  claims: JWTPayload;
}

/** Read a JWT without trusting it. Only good for choosing the keys to check it with. */
export function peek(jwt: string): Peeked {
  try {
    return { header: decodeProtectedHeader(jwt), claims: decodeJwt(jwt) };
  } catch {
    throw new AssertionError("malformed");
  }
}

/** `typ` values compare without case, and "application/" may be left off (RFC 7515). */
export function normalizeType(typ: unknown): string | undefined {
  if (typeof typ !== "string") return undefined;
  return typ.toLowerCase().replace(/^application\//, "");
}

export interface AssertionRules {
  issuer: string;
  /** `aud` must name one of these. */
  audiences: string[];
  /** Refuse an `aud` that is a list, even one that names us. */
  singleAudience?: boolean;
  /** Accepted `typ` headers. Include `undefined` to accept a JWT with none. */
  types: (string | undefined)[];
  /** The furthest ahead `exp` may be. Defaults to `maxAssertionSeconds`. */
  maxSeconds?: number;
}

export interface VerifiedAssertion extends JWTPayload {
  iss: string;
  sub: string;
  exp: number;
  iat: number;
  jti: string;
}

/** A security event carries no `exp` as a rule (RFC 8417 section 2.2). Its age is the caller's to judge. */
export interface VerifiedEvent extends JWTPayload {
  iss: string;
  sub: string;
  iat: number;
  jti: string;
}

type Clock = Pick<Context, "lifetimes" | "now" | "nowSeconds" | "onError">;

function problemOf(error: unknown, ctx: Clock): AssertionProblem {
  if (error instanceof AssertionError) return error.problem;
  if (error instanceof KeysUnavailable || error instanceof errors.JWKSTimeout) return "keys_unavailable";
  if (error instanceof errors.JWTExpired) return "expired";
  if (error instanceof errors.JWTClaimValidationFailed) {
    if (error.reason === "missing") return "missing_claim";
    if (error.reason !== "check_failed") return "invalid_claim";
    if (error.claim === "aud") return "wrong_audience";
    if (error.claim === "typ") return "wrong_type";
    return error.claim === "nbf" ? "not_yet_valid" : "invalid_claim";
  }
  if (error instanceof errors.JWKSInvalid) return "keys_unavailable";
  if (error instanceof errors.JOSEError) {
    // The generic code is what jose raises when a key set does not load.
    return error.code === "ERR_JOSE_GENERIC" ? "keys_unavailable" : "bad_signature";
  }
  ctx.onError(error);
  return "keys_unavailable";
}

/** Verify, trying each candidate when a key set has several and the JWT names no `kid`. */
async function verifyWithAnyKey(jwt: string, getKey: JWTVerifyGetKey, options: JWTVerifyOptions) {
  try {
    return await jwtVerify(jwt, getKey, options);
  } catch (error) {
    if (!(error instanceof errors.JWKSMultipleMatchingKeys)) throw error;
    for await (const key of error) {
      try {
        return await jwtVerify(jwt, key, options);
      } catch (inner) {
        if (!(inner instanceof errors.JWSSignatureVerificationFailed)) throw inner;
      }
    }
    throw new errors.JWSSignatureVerificationFailed();
  }
}

async function verify(ctx: Clock, jwt: string, getKey: JWTVerifyGetKey, rules: AssertionRules, expires: boolean): Promise<JWTPayload> {
  const { header } = peek(jwt);
  const type = normalizeType(header.typ);
  if (!rules.types.map(normalizeType).includes(type) || (header.typ !== undefined && type === undefined)) {
    throw new AssertionError("wrong_type");
  }

  const skew = ctx.lifetimes.clockSkewSeconds;
  let claims: JWTPayload;
  try {
    const verified = await verifyWithAnyKey(jwt, getKey, {
      algorithms: ALGORITHMS,
      issuer: rules.issuer,
      audience: rules.audiences,
      requiredClaims: ["iss", "sub", "aud", "iat", "jti", ...(expires ? ["exp"] : [])],
      clockTolerance: skew,
      currentDate: ctx.now(),
    });
    claims = verified.payload;
  } catch (error) {
    throw new AssertionError(problemOf(error, ctx));
  }

  const { sub, jti, exp, iat, aud } = claims;
  if (typeof sub !== "string" || !sub || typeof jti !== "string" || !jti) throw new AssertionError("missing_claim");
  if (typeof iat !== "number" || (expires && typeof exp !== "number")) throw new AssertionError("missing_claim");
  // These end up in storage keys, tokens and logs, so they are kept to a sane size.
  if (sub.length > MAX_IDENTIFIER_LENGTH || jti.length > MAX_IDENTIFIER_LENGTH) throw new AssertionError("invalid_claim");
  if (rules.singleAudience && typeof aud !== "string") throw new AssertionError("wrong_audience");

  const now = ctx.nowSeconds();
  if (iat > now + skew) throw new AssertionError("issued_in_future");
  const maxSeconds = rules.maxSeconds ?? ctx.lifetimes.maxAssertionSeconds;
  if (expires && (exp as number) > now + maxSeconds + skew) throw new AssertionError("too_long");

  return claims;
}

/** Check a signed JWT against a key lookup. The checks WAG and auth.md share. */
export async function verifyWithKeys(
  ctx: Clock,
  jwt: string,
  getKey: JWTVerifyGetKey,
  rules: AssertionRules,
): Promise<VerifiedAssertion> {
  return (await verify(ctx, jwt, getKey, rules, true)) as VerifiedAssertion;
}

/** Check an assertion from an issuer an admin registered, under that issuer's keys only. */
export async function verifyTrustedAssertion(
  ctx: Clock & Pick<Context, "keyCache">,
  jwt: string,
  keys: IssuerKeys,
  rules: AssertionRules,
): Promise<VerifiedAssertion> {
  let getKey: JWTVerifyGetKey;
  try {
    getKey = await ctx.keyCache.resolve(rules.issuer, keys);
  } catch (error) {
    throw new AssertionError(problemOf(error, ctx));
  }
  return verifyWithKeys(ctx, jwt, getKey, rules);
}

/** Check a security event from a registered issuer. The same checks, but `exp` may be absent. */
export async function verifyTrustedEvent(
  ctx: Clock & Pick<Context, "keyCache">,
  jwt: string,
  keys: IssuerKeys,
  rules: AssertionRules,
): Promise<VerifiedEvent> {
  let getKey: JWTVerifyGetKey;
  try {
    getKey = await ctx.keyCache.resolve(rules.issuer, keys);
  } catch (error) {
    throw new AssertionError(problemOf(error, ctx));
  }
  return (await verify(ctx, jwt, getKey, rules, false)) as VerifiedEvent;
}
