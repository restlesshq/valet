import type { Context } from "../config.js";
import { sha256Hex } from "../encoding.js";
import { keysUnavailable, oauthError, splitScope } from "../http.js";
import { AssertionError, peek, verifyTrustedAssertion, type Peeked } from "../jwt/assertion.js";
import type { Platform } from "../storage.js";
import { issueAccessToken, tokenResponse } from "./accessToken.js";

// WAG section 7 asks that each refusal say who must act: an admin here, or the platform.
const ADMIN = "An administrator of this server must act.";
const PLATFORM = "The platform must issue a new assertion.";
const TEN_YEARS_MS = 10 * 365 * 24 * 3600 * 1000;

function matches(platform: Platform, claims: Peeked["claims"]): boolean {
  if (!platform.tenant) return true;
  return claims[platform.tenant.claim] === platform.tenant.value;
}

/** The Workload Authorization Grant: a platform-signed JWT naming one agent. */
export async function wagGrant(ctx: Context, form: URLSearchParams, peeked: Peeked): Promise<Response> {
  const assertion = form.get("assertion")!;
  const issuer = peeked.claims.iss;
  if (typeof issuer !== "string") {
    return oauthError("invalid_grant", `The assertion has no issuer. ${PLATFORM}`);
  }

  const candidates = (await ctx.storage.platforms.findByIssuer(issuer)).filter((platform) =>
    matches(platform, peeked.claims),
  );
  if (candidates.length === 0) {
    return oauthError("invalid_grant", `This server does not trust the platform that issued the assertion. ${ADMIN}`);
  }
  if (candidates.length > 1) {
    return oauthError("invalid_grant", `The assertion matches more than one platform registration. ${ADMIN}`);
  }
  const platform = candidates[0]!;

  let claims;
  try {
    // No `typ` is defined for this grant, so a typed JWT is another kind of token.
    claims = await verifyTrustedAssertion(ctx, assertion, platform.keys, {
      issuer: platform.issuer,
      audiences: [ctx.issuer],
      singleAudience: true,
      types: platform.assertionType ? [platform.assertionType] : [undefined, "JWT"],
    });
  } catch (error) {
    if (!(error instanceof AssertionError)) throw error;
    if (error.problem === "keys_unavailable") return keysUnavailable();
    return oauthError("invalid_grant", `The assertion was refused: ${error.message}. ${PLATFORM}`);
  }
  // The signed claims are the ones that count, so the match is checked again.
  if (!matches(platform, claims)) {
    return oauthError("invalid_grant", `The assertion was refused. ${PLATFORM}`);
  }

  const resource = form.get("resource");
  if (resource !== null && resource !== ctx.resource) {
    return oauthError("invalid_target", `This server issues tokens for ${ctx.resource} only.`);
  }

  if (claims.scope !== undefined && typeof claims.scope !== "string") {
    return oauthError("invalid_grant", `The assertion's scope claim is not a string. ${PLATFORM}`);
  }
  const asserted = claims.scope === undefined ? null : splitScope(claims.scope);
  const requested = form.has("scope") ? splitScope(form.get("scope")!) : asserted;
  if (asserted && requested!.some((scope) => !asserted.includes(scope))) {
    return oauthError("invalid_scope", `The request names a scope the platform did not assert. ${PLATFORM}`);
  }
  const allowed = platform.scopes.filter((scope) => ctx.scopeNames.has(scope));
  const granted = (requested ?? allowed).filter((scope) => allowed.includes(scope));
  if (granted.length === 0) {
    return oauthError("invalid_scope", `The agent holds no permission for this request. ${ADMIN}`);
  }

  const known = await ctx.storage.agents.find(platform.id, claims.sub);

  // Single use. Recorded last, so a request refused above does not spend the assertion.
  const key = `wag-jti:${platform.id}:${await sha256Hex(claims.jti)}`;
  const expiresAt = new Date((claims.exp + ctx.lifetimes.clockSkewSeconds) * 1000);
  if ((await ctx.storage.counters.increment(key, expiresAt)) > 1) {
    return oauthError("invalid_grant", `The assertion has already been used. ${PLATFORM}`);
  }

  // Counted with one atomic step. Reading the number of agents and then adding one would let
  // any number of new agents through if they all arrived at the same moment.
  if (!known && platform.maxAgents !== undefined) {
    const admitted = await ctx.storage.counters.increment(`wag-agents:${platform.id}`, new Date(ctx.now().getTime() + TEN_YEARS_MS));
    if (admitted > platform.maxAgents) {
      return oauthError("invalid_grant", `This platform has reached its limit of agents. ${ADMIN}`);
    }
  }
  await ctx.storage.agents.seen(platform.id, claims.sub, ctx.now());
  const token = await issueAccessToken(
    ctx,
    { standard: "wag", platform: platform.id, agent: claims.sub },
    granted,
  );
  // No refresh token, by rule: the agent presents a fresh assertion instead.
  return tokenResponse(token);
}
