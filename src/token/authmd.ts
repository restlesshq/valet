import { createLocalJWKSet } from "jose";

import { ID_JAG_TYPE, endpoints, isExpired, isSignedOut, mintIdentityAssertion } from "../authmd/registrations.js";
import type { Context } from "../config.js";
import { sha256Hex } from "../encoding.js";
import { oauthError, splitScope } from "../http.js";
import { AssertionError, verifyWithKeys } from "../jwt/assertion.js";
import type { Registration } from "../storage.js";
import { issueAccessToken, tokenResponse } from "./accessToken.js";

function principal(registration: Registration) {
  return { standard: "auth.md" as const, registration: registration.id, epoch: registration.epoch };
}

/** The auth.md exchange: an identity assertion Valet signed, for an access token. */
export async function identityAssertionGrant(ctx: Context, form: URLSearchParams): Promise<Response> {
  const again = `Register again at ${endpoints(ctx).identity}.`;
  let claims;
  try {
    claims = await verifyWithKeys(ctx, form.get("assertion")!, createLocalJWKSet(await ctx.keys.jwks()), {
      issuer: ctx.issuer,
      audiences: [endpoints(ctx).token],
      singleAudience: true,
      types: [ID_JAG_TYPE],
      maxSeconds: ctx.lifetimes.identityAssertionSeconds,
    });
  } catch (error) {
    if (!(error instanceof AssertionError)) throw error;
    return oauthError("invalid_grant", `The identity assertion was refused: ${error.message}. ${again}`);
  }

  const registration = await ctx.storage.registrations.find(claims.sub);
  if (!registration || isExpired(ctx, registration)) {
    return oauthError("invalid_grant", `The registration behind this assertion has ended. ${again}`);
  }
  // A claim raises the epoch, so an assertion from before it cannot pick up the new scopes.
  if (claims.epoch !== registration.epoch) {
    return oauthError("invalid_grant", `A newer identity assertion has replaced this one. ${again}`);
  }
  if (await isSignedOut(ctx, registration)) {
    return oauthError("invalid_grant", `The person has ended this agent's access. ${again}`);
  }
  if (registration.kind !== "anonymous" && !registration.claimedBy) {
    return oauthError("invalid_grant", `This registration has not been claimed. ${again}`);
  }

  const resource = form.get("resource");
  if (resource !== null && resource !== ctx.resource) {
    return oauthError("invalid_target", `This server issues tokens for ${ctx.resource} only.`);
  }
  const requested = form.has("scope") ? splitScope(form.get("scope")!) : registration.scopes;
  if (requested.length === 0 || requested.some((scope) => !registration.scopes.includes(scope))) {
    return oauthError("invalid_scope", "The request names a scope this registration does not hold.");
  }

  return tokenResponse(await issueAccessToken(ctx, principal(registration), requested));
}

/** The auth.md claim grant: the agent polls here until a person has approved. */
export async function claimGrant(ctx: Context, form: URLSearchParams): Promise<Response> {
  const claimToken = form.get("claim_token");
  if (!claimToken) return oauthError("invalid_request", "claim_token is required.");

  const registration = await ctx.storage.registrations.findByClaimToken(await sha256Hex(claimToken));
  const now = ctx.now();
  if (!registration || !registration.claimTokenExpiresAt || registration.claimTokenExpiresAt <= now) {
    return oauthError("expired_token", `The claim_token is unknown or has expired. Register again at ${endpoints(ctx).identity}.`);
  }

  if (registration.claimedBy && (await isSignedOut(ctx, registration))) {
    return oauthError("expired_token", `The person has ended this agent's access. Register again at ${endpoints(ctx).identity}.`);
  }
  if (registration.claimedBy) {
    const token = await issueAccessToken(ctx, principal(registration), registration.scopes);
    return tokenResponse(token, await mintIdentityAssertion(ctx, registration));
  }

  const renew = `Ask for a new code at ${endpoints(ctx).claim}.`;
  if (isExpired(ctx, registration)) {
    return oauthError("expired_token", `The registration expired before it was claimed. Register again at ${endpoints(ctx).identity}.`);
  }
  if (!registration.attempt) return oauthError("expired_token", `No claim is in progress. ${renew}`);
  if (registration.attempt.expiresAt <= now) return oauthError("expired_token", `The code has expired. ${renew}`);

  // One poll per interval. A second one in the same window is told to slow down.
  const interval = ctx.lifetimes.pollIntervalSeconds;
  const window = Math.floor(ctx.nowSeconds() / interval);
  const windowEnds = new Date((window + 1) * interval * 1000);
  const polls = await ctx.storage.counters.increment(`claim-poll:${registration.id}:${window}`, windowEnds);
  if (polls > 1) return oauthError("slow_down", `Wait at least ${interval} seconds between polls.`);

  return oauthError("authorization_pending", "The person has not finished approving yet.");
}
