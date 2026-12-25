import type { Context } from "../config.js";
import { replayExpiry, sha256Hex } from "../encoding.js";
import { BadRequest, json, keysUnavailable, readJson } from "../http.js";
import { AssertionError, peek, verifyTrustedAssertion } from "../jwt/assertion.js";
import { overLimit } from "../limit.js";
import {
  ID_JAG_TOKEN_TYPE,
  ID_JAG_TYPE,
  claimFor,
  grantableScopes,
  isRevocationMarker,
  isSignedOut,
  mintIdentityAssertion,
  newRegistration,
  normalizeEmail,
  providerRegistration,
  setClaimToken,
  startAttempt,
} from "./registrations.js";

export function profileError(status: number, error: string, description: string, extra: object = {}): Response {
  return json(status, { error, error_description: description, ...extra });
}

const openLimit = (ctx: Context) => ({
  windowSeconds: 3600,
  perIp: ctx.limits.openRegistrationsPerHourPerIp,
  total: ctx.limits.openRegistrationsPerHour,
});

function rateLimited(): Response {
  return json(429, { error: "rate_limited", error_description: "Too many registrations. Try again later." }, {
    "retry-after": "3600",
  });
}

/** A 401 that tells the agent a person, or its provider, has to do something first. */
function challenge(error: string, description: string, body: object, params = ""): Response {
  // Quotes and backslashes would break out of the header's quoted string.
  const safe = description.replace(/["\\]/g, "");
  return json(401, { error, error_description: description, ...body }, {
    "www-authenticate": `AgentAuth error="${error}"${params}, error_description="${safe}"`,
  });
}

async function registerAnonymous(ctx: Context, request: Request): Promise<Response> {
  if (!ctx.anonymousScopes) {
    return profileError(400, "anonymous_not_enabled", "This service does not accept anonymous agents.");
  }
  if (await overLimit(ctx, request, "open", openLimit(ctx))) return rateLimited();

  const registration = newRegistration(ctx, "anonymous", ctx.anonymousScopes);
  // With nobody to sign in, there is no claim to offer.
  const claim = ctx.identity
    ? { ...(await setClaimToken(ctx, registration)), post_claim_scopes: grantableScopes(ctx) }
    : {};
  await ctx.storage.registrations.create(registration);
  ctx.emit({ type: "registration.created", registrationId: registration.id, kind: "anonymous" });

  return json(200, {
    registration_id: registration.id,
    registration_type: "anonymous",
    ...(await mintIdentityAssertion(ctx, registration)),
    pre_claim_scopes: ctx.anonymousScopes,
    ...claim,
  });
}

async function registerServiceAuth(ctx: Context, request: Request, body: Record<string, unknown>): Promise<Response> {
  if (!ctx.identity) {
    return profileError(400, "service_auth_not_enabled", "This service cannot sign a person in, so it has no email flow.");
  }
  const email = normalizeEmail(body.login_hint);
  if (!email) return profileError(400, "invalid_login_hint", "login_hint must be an email address.");
  if (await overLimit(ctx, request, "open", openLimit(ctx))) return rateLimited();

  const registration = newRegistration(ctx, "service_auth", []);
  registration.claimEmail = email;
  const claimToken = await setClaimToken(ctx, registration);
  const claim = await startAttempt(ctx, registration);
  await ctx.storage.registrations.create(registration);
  ctx.emit({ type: "registration.created", registrationId: registration.id, kind: "service_auth" });
  ctx.emit({ type: "claim.requested", registrationId: registration.id });

  return json(200, {
    registration_id: registration.id,
    registration_type: "service_auth",
    ...claimToken,
    post_claim_scopes: grantableScopes(ctx),
    claim,
  });
}

async function registerIdJag(ctx: Context, request: Request, body: Record<string, unknown>): Promise<Response> {
  if (body.assertion_type !== ID_JAG_TOKEN_TYPE) {
    return profileError(400, "invalid_request", `assertion_type must be ${ID_JAG_TOKEN_TYPE}.`);
  }
  if (typeof body.assertion !== "string") return profileError(400, "invalid_request", "assertion is required.");

  let claims;
  let provider;
  try {
    const issuer = peek(body.assertion).claims.iss;
    // Linking a provider's person to an account needs that person to sign in here.
    provider = ctx.identity && typeof issuer === "string" ? await ctx.storage.providers.findByIssuer(issuer) : null;
    if (!provider) {
      return profileError(400, "issuer_not_enabled", "The provider that issued the assertion is not trusted here.");
    }
    claims = await verifyTrustedAssertion(ctx, body.assertion, provider.keys, {
      issuer: provider.issuer,
      audiences: [...new Set([ctx.resource, ctx.issuer])],
      // One that names another service as well could be replayed here by that service.
      singleAudience: true,
      types: [ID_JAG_TYPE],
    });
  } catch (error) {
    if (!(error instanceof AssertionError)) throw error;
    if (error.problem === "keys_unavailable") return keysUnavailable();
    return profileError(400, "invalid_request", `The ID-JAG was refused: ${error.message}. Mint a new one.`);
  }

  const email = claims.email_verified === true ? normalizeEmail(claims.email) : null;
  if (!email) return profileError(400, "invalid_request", "The ID-JAG must carry a verified email.");

  const maxAge = ctx.lifetimes.maxAuthAgeSeconds;
  const skew = ctx.lifetimes.clockSkewSeconds;
  const age = typeof claims.auth_time === "number" ? ctx.nowSeconds() - claims.auth_time : null;
  if (age === null || age > maxAge + skew || age < -skew) {
    const why = age === null ? "The ID-JAG has no auth_time." : `auth_time must be within the last ${maxAge} seconds.`;
    return challenge(
      "login_required",
      `${why} Sign the person in again at the provider and mint a new ID-JAG.`,
      { max_age: maxAge },
      `, max_age="${maxAge}"`,
    );
  }

  // A sign-in cannot be later than the ID-JAG that reports it. Holding to that is what lets a
  // revocation be forgotten in time: every ID-JAG from before it has a sign-in that goes stale.
  if ((claims.auth_time as number) > claims.iat + skew) {
    return profileError(400, "invalid_request", "The ID-JAG's auth_time is later than the ID-JAG itself. Mint a new one.");
  }

  const { providerRegistrationsPerHourPerIp: perIp, providerRegistrationsPerHour: total } = ctx.limits;
  if (await overLimit(ctx, request, "provider", { windowSeconds: 3600, perIp, total })) return rateLimited();

  // Single use, and scoped to the provider: two providers may reuse a jti.
  const replayKey = `idjag-jti:${await sha256Hex(provider.issuer)}:${await sha256Hex(claims.jti)}`;
  const replayUntil = replayExpiry(claims.exp + skew);
  if ((await ctx.storage.counters.increment(replayKey, replayUntil)) > 1) {
    return profileError(400, "invalid_request", "The ID-JAG has already been used. Mint a new one.");
  }

  const { id, existing } = await providerRegistration(ctx, provider.issuer, claims.sub);
  // The provider has revoked this person since. Only an ID-JAG it minted afterwards counts.
  if (existing?.revokedAt && claims.iat * 1000 <= existing.revokedAt.getTime()) {
    return profileError(400, "invalid_request", "The ID-JAG is from before the provider revoked this identity. Mint a new one.");
  }
  // A link the person has since signed out of counts for nothing: they are asked again.
  if (existing?.claimedBy && (await isSignedOut(ctx, existing))) {
    delete existing.claimedBy;
    delete existing.claimedAt;
    delete existing.claimedGeneration;
    existing.scopes = [];
    // The passes and assertions from before name the old epoch. Without this they would come
    // back to life, since nothing on the record would say the person had signed out.
    existing.epoch += 1;
  }
  if (existing?.claimedBy) {
    return json(200, {
      registration_id: existing.id,
      registration_type: "identity_assertion",
      ...(await mintIdentityAssertion(ctx, existing)),
      scopes: existing.scopes,
    });
  }

  const registration = existing ?? newRegistration(ctx, "identity_assertion", []);
  // Two first requests arriving together cannot each make one: the second create is refused.
  if (!existing) registration.id = id;
  // A record that only held a revocation counts as new: this is the first an agent has made of it.
  const isNew = isRevocationMarker(registration);
  registration.provider = { issuer: provider.issuer, subject: claims.sub };
  registration.claimEmail = email;

  // Nobody has this email yet, so there is no account to take over. If the owner allows it,
  // one is created on the provider's word and the agent is let straight in.
  const identity = ctx.identity!;
  if (identity.findByEmail && identity.create && !(await identity.findByEmail(email))) {
    const person = await identity.create({
      email,
      ...(typeof claims.name === "string" ? { name: claims.name } : {}),
      provider: { issuer: provider.issuer, name: provider.name, subject: claims.sub },
    });
    // The account is new and empty, so there is nothing a write scope could damage.
    registration.scopes = grantableScopes(ctx);
    await claimFor(ctx, registration, { id: person.id, email });
    delete registration.claimTokenHash;
    delete registration.claimTokenExpiresAt;
    await (existing ? ctx.storage.registrations.save(registration) : ctx.storage.registrations.create(registration));
    if (isNew) ctx.emit({ type: "registration.created", registrationId: registration.id, kind: "identity_assertion" });
    ctx.emit({ type: "account.created", registrationId: registration.id, personId: person.id });
    return json(200, {
      registration_id: registration.id,
      registration_type: "identity_assertion",
      ...(await mintIdentityAssertion(ctx, registration)),
      scopes: registration.scopes,
    });
  }

  // An account exists (or the owner creates none this way): a provider's word alone never
  // binds one. The person signs in and confirms.
  const window = new Date(ctx.now().getTime() + ctx.lifetimes.claimWindowSeconds * 1000);
  // Never sooner than it already was: a record that holds a revocation has to outlast the
  // ID-JAGs from before it, however short the claim window is.
  if (!registration.expiresAt || registration.expiresAt < window) registration.expiresAt = window;
  const claimToken = await setClaimToken(ctx, registration);
  const claim = await startAttempt(ctx, registration);
  await (existing ? ctx.storage.registrations.save(registration) : ctx.storage.registrations.create(registration));
  if (isNew) ctx.emit({ type: "registration.created", registrationId: registration.id, kind: "identity_assertion" });
  ctx.emit({ type: "claim.requested", registrationId: registration.id });

  return challenge("interaction_required", "The person must sign in and confirm linking this provider to their account.", {
    registration_id: registration.id,
    registration_type: "identity_assertion",
    ...claimToken,
    post_claim_scopes: grantableScopes(ctx),
    claim,
  });
}

/** POST /agent/identity: the three ways an auth.md agent registers. */
export async function registerAgent(ctx: Context, request: Request): Promise<Response> {
  let body: Record<string, unknown>;
  try {
    body = await readJson(request);
  } catch (error) {
    if (!(error instanceof BadRequest)) throw error;
    return profileError(400, "invalid_request", error.description);
  }
  if (body.type === "anonymous") return registerAnonymous(ctx, request);
  if (body.type === "service_auth") return registerServiceAuth(ctx, request, body);
  if (body.type === "identity_assertion") return registerIdJag(ctx, request, body);
  return profileError(400, "invalid_request", "type must be anonymous, service_auth or identity_assertion.");
}
