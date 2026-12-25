import { createLocalJWKSet, jwtVerify } from "jose";

import type { Context } from "../config.js";
import { base64url, randomBytes, replayExpiry } from "../encoding.js";
import { json, splitScope } from "../http.js";
import { ALGORITHMS } from "../jwt/assertion.js";

/** Who a token was issued to, and under which standard. */
export type Principal =
  | { standard: "wag"; platform: string; agent: string }
  | { standard: "auth.md"; registration: string; epoch: number }
  | { standard: "poppy"; client: string; person: string; signin: string; generation: { person: number; client: number } };

export interface AccessTokenClaims {
  iss: string;
  sub: string;
  aud: string;
  exp: number;
  iat: number;
  jti: string;
  /** Space-delimited, as RFC 9068 has it. */
  scope: string;
  client_id: string;
  valet: Principal;
  /** Set on a token bound to a key (RFC 9449): the thumbprint of that key. */
  cnf?: { jkt: string };
  /** The person's API key, locked so only Valet can open it. Set when nothing is stored. */
  valet_key?: string;
}

/** A platform ID has no ":", so an agent's subject never reads as another platform's. */
export function subjectOf(principal: Principal): string {
  if (principal.standard === "wag") return `agent:${principal.platform}:${principal.agent}`;
  if (principal.standard === "poppy") return `person:${principal.person}`;
  return principal.registration;
}

/** Every `resource` a token request may name. A Personal Agent may name the issuer itself. */
export function resources(ctx: Pick<Context, "issuer" | "resource">): string[] {
  return [...new Set([ctx.resource, ctx.issuer])];
}

export interface TokenResponse {
  access_token: string;
  token_type: "Bearer" | "DPoP";
  expires_in: number;
  scope: string;
}

/** Sign a pass. Nothing is recorded or announced, so a caller may still decide not to hand it over. */
export async function signAccessToken(
  ctx: Context,
  principal: Principal,
  scopes: string[],
  audience = ctx.resource,
  carriedKey?: string,
  /** The thumbprint of the key this pass is bound to. A bound pass needs a proof on every call. */
  boundTo?: string,
): Promise<TokenResponse> {
  const now = ctx.nowSeconds();
  const subject = subjectOf(principal);
  const claims: AccessTokenClaims = {
    iss: ctx.issuer,
    sub: subject,
    aud: audience,
    exp: now + ctx.lifetimes.accessTokenSeconds,
    iat: now,
    jti: base64url(randomBytes(16)),
    scope: scopes.join(" "),
    // For a Personal Agent this is the agent, which its Session header must then name.
    client_id: principal.standard === "poppy" ? principal.client : subject,
    valet: principal,
    ...(boundTo ? { cnf: { jkt: boundTo } } : {}),
    ...(carriedKey ? { valet_key: carriedKey } : {}),
  };
  const token = await ctx.keys.signJwt({ ...claims }, { typ: "at+jwt" });
  return {
    access_token: token,
    token_type: boundTo ? "DPoP" : "Bearer",
    expires_in: ctx.lifetimes.accessTokenSeconds,
    scope: claims.scope,
  };
}

export function announceToken(ctx: Context, principal: Principal, scopes: string[]): void {
  ctx.emit({ type: "token.issued", standard: principal.standard, subject: subjectOf(principal), scopes });
}

/** Sign a pass and announce it, for a grant with nothing left that could fail. */
export async function issueAccessToken(
  ctx: Context,
  principal: Principal,
  scopes: string[],
  audience = ctx.resource,
  carriedKey?: string,
): Promise<TokenResponse> {
  const token = await signAccessToken(ctx, principal, scopes, audience, carriedKey);
  announceToken(ctx, principal, scopes);
  return token;
}

/** `extra` carries auth.md's additions to the standard token response. */
export function tokenResponse(token: TokenResponse, extra: Record<string, unknown> = {}): Response {
  return json(200, { ...token, ...extra });
}

/** Check a token Valet issued. Null for anything that does not verify. */
export async function verifyAccessToken(ctx: Context, token: string): Promise<AccessTokenClaims | null> {
  try {
    const { payload } = await jwtVerify(token, createLocalJWKSet(await ctx.keys.jwks()), {
      algorithms: ALGORITHMS,
      issuer: ctx.issuer,
      audience: resources(ctx),
      typ: "at+jwt",
      requiredClaims: ["sub", "exp", "iat", "jti", "scope"],
      currentDate: ctx.now(),
    });
    return payload as unknown as AccessTokenClaims;
  } catch {
    return null;
  }
}

const revokedKey = (claims: Pick<AccessTokenClaims, "jti">) => `pass-revoked:${claims.jti}`;

/** End one pass early. It is remembered only until the pass would have expired anyway. */
export async function revokePass(ctx: Context, claims: AccessTokenClaims): Promise<void> {
  await ctx.storage.counters.increment(revokedKey(claims), replayExpiry(claims.exp));
  ctx.emit({ type: "token.revoked", standard: claims.valet.standard, subject: claims.sub });
}

export async function isRevoked(ctx: Context, claims: Pick<AccessTokenClaims, "jti">): Promise<boolean> {
  return (await ctx.storage.counters.read(revokedKey(claims))) > 0;
}

/** True when a token's scope string holds `wanted`. */
export function hasScope(claims: Pick<AccessTokenClaims, "scope">, wanted: string): boolean {
  return splitScope(claims.scope).includes(wanted);
}
