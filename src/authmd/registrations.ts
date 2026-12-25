import type { Context } from "../config.js";
import { base64url, randomBytes, randomCode, randomToken, sha256Hex } from "../encoding.js";
import { personGeneration } from "../oauth/signins.js";
import type { Registration, RegistrationKind } from "../storage.js";

/** The `typ` header of an ID-JAG, and of the assertion Valet signs in return. */
export const ID_JAG_TYPE = "oauth-id-jag+jwt";
export const ID_JAG_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id-jag";
export const JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer";
export const CLAIM_GRANT = "urn:workos:agent-auth:grant-type:claim";
/** The one security event Valet acts on: a provider's sign-in for a person has ended. */
export const ASSERTION_REVOKED_EVENT = "https://schemas.workos.com/events/agent/auth/identity/assertion/revoked";

export function endpoints(ctx: Pick<Context, "issuer">) {
  return {
    authorize: `${ctx.issuer}/oauth/authorize`,
    token: `${ctx.issuer}/oauth/token`,
    revoke: `${ctx.issuer}/oauth/revoke`,
    jwks: `${ctx.issuer}/.well-known/jwks.json`,
    identity: `${ctx.issuer}/agent/identity`,
    claim: `${ctx.issuer}/agent/identity/claim`,
    claimComplete: `${ctx.issuer}/agent/identity/claim/complete`,
    claimPage: `${ctx.issuer}/claim`,
    events: `${ctx.issuer}/agent/event/notify`,
  };
}

/** The registration for one person at a provider, and the ID it has or would be given. There is
 *  one per pair, under an ID derived from it, so two first requests cannot each make their own. */
export async function providerRegistration(ctx: Context, issuer: string, subject: string) {
  const id = `reg_${(await sha256Hex(`${ctx.issuer}\n${issuer}\n${subject}`)).slice(0, 32)}`;
  // Looked up by ID as well, in case storage has dropped the pointer to an old row before the row.
  const existing = (await ctx.storage.registrations.findByProvider(issuer, subject)) ?? (await ctx.storage.registrations.find(id));
  return { id, existing };
}

/** True for a record made only to hold the time of a revocation. No agent has registered with
 *  it, so it has no email, and nothing was ever issued on it. */
export function isRevocationMarker(registration: Registration): boolean {
  return registration.kind === "identity_assertion" && registration.claimEmail === undefined;
}

/** Lower-cased and trimmed, or null when it does not look like an email. */
export function normalizeEmail(value: unknown): string | null {
  if (typeof value !== "string") return null;
  // Only A to Z is folded. Folding all of Unicode would make two different mailboxes compare
  // equal: the Kelvin sign, for one, lower-cases to a plain "k".
  const email = value.trim().replace(/[A-Z]/g, (letter) => letter.toLowerCase());
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return null;
  if (/[\x00-\x1f\x7f]/.test(email)) return null;
  return email;
}

/** An unclaimed registration ends when its window closes. A claimed one does not. */
export function isExpired(ctx: Pick<Context, "now">, registration: Registration): boolean {
  if (registration.claimedBy) return false;
  return !!registration.expiresAt && registration.expiresAt <= ctx.now();
}

/** True once the person who claimed this has been signed out of everything since. */
export async function isSignedOut(ctx: Context, registration: Registration): Promise<boolean> {
  if (!registration.claimedBy) return false;
  return (await personGeneration(ctx, registration.claimedBy.id)) !== (registration.claimedGeneration ?? 0);
}

/** Mark a registration as claimed by this person, as of now. Older assertions and passes end. */
export async function claimFor(ctx: Context, registration: Registration, person: { id: string; email: string }): Promise<void> {
  registration.claimedBy = person;
  registration.claimedAt = ctx.now();
  registration.claimedGeneration = await personGeneration(ctx, person.id);
  registration.epoch += 1;
  delete registration.attempt;
  delete registration.expiresAt;
}

export function newRegistration(ctx: Context, kind: RegistrationKind, scopes: string[]): Registration {
  const now = ctx.now();
  return {
    id: randomToken("reg", 16),
    issuer: ctx.issuer,
    version: 0,
    kind,
    createdAt: now,
    epoch: 0,
    scopes,
    expiresAt: new Date(now.getTime() + ctx.lifetimes.claimWindowSeconds * 1000),
  };
}

/** Give the registration a new claim token. Only its hash is kept. */
export async function setClaimToken(ctx: Context, registration: Registration) {
  const token = randomToken("clm");
  const expires = new Date(ctx.now().getTime() + ctx.lifetimes.claimWindowSeconds * 1000);
  registration.claimTokenHash = await sha256Hex(token);
  registration.claimTokenExpiresAt = expires;
  return { claim_url: endpoints(ctx).claim, claim_token: token, claim_token_expires: expires.toISOString() };
}

export function codeHash(attemptId: string, code: string): Promise<string> {
  return sha256Hex(`${attemptId}:${code}`);
}

/** Start a new run of the ceremony. The link and code of any earlier run stop working. */
export async function startAttempt(ctx: Context, registration: Registration) {
  const id = randomToken("cla", 16);
  const token = randomToken("cat");
  const code = randomCode();
  const seconds = ctx.lifetimes.userCodeSeconds;
  registration.attempt = {
    id,
    tokenHash: await sha256Hex(token),
    codeHash: await codeHash(id, code),
    expiresAt: new Date(ctx.now().getTime() + seconds * 1000),
  };
  return {
    user_code: code,
    expires_in: seconds,
    verification_uri: `${endpoints(ctx).claimPage}?claim_attempt_token=${token}`,
    interval: ctx.lifetimes.pollIntervalSeconds,
  };
}

/** The scopes a person could grant: what an agent is told to expect after a claim. */
export function grantableScopes(ctx: Context): string[] {
  return ctx.scopes.map((scope) => scope.name);
}

/** Sign the assertion an agent exchanges for access tokens. `sub` is the registration. */
export async function mintIdentityAssertion(ctx: Context, registration: Registration) {
  const now = ctx.nowSeconds();
  const exp = now + ctx.lifetimes.identityAssertionSeconds;
  const claims: Record<string, unknown> = {
    iss: ctx.issuer,
    // Addressed to the token endpoint, so a verifier that only checks `aud` never takes it for a pass.
    aud: endpoints(ctx).token,
    sub: registration.id,
    jti: base64url(randomBytes(16)),
    iat: now,
    exp,
    epoch: registration.epoch,
  };
  if (registration.claimedBy) {
    claims.email = registration.claimedBy.email;
    claims.email_verified = true;
  }
  return {
    identity_assertion: await ctx.keys.signJwt(claims, { typ: ID_JAG_TYPE }),
    assertion_expires: new Date(exp * 1000).toISOString(),
  };
}
