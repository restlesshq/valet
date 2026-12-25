import { isExpired, isSignedOut } from "../authmd/registrations.js";
import type { Context, CredentialRequest } from "../config.js";
import { splitScope } from "../http.js";
import { isCurrentPass, isEnded } from "../oauth/signins.js";
import { isRevoked, type AccessTokenClaims } from "./accessToken.js";

/** Who a verified pass is for. Null when the pass was revoked, or what stands behind it has ended:
 *  the agent signed out, the person signed everything out, or a claim replaced the registration. */
export async function callerOf(ctx: Context, claims: AccessTokenClaims): Promise<CredentialRequest | null> {
  const scopes = splitScope(claims.scope);
  const principal = claims.valet;
  if (await isRevoked(ctx, claims)) return null;
  if (principal.standard === "wag") return { principal, scopes };
  if (principal.standard === "poppy") {
    // A pass signed by an older version has no sign-in or generation on it. It cannot be
    // checked against a sign-out, so it is refused, and the agent refreshes for a new one.
    if (typeof principal.signin !== "string" || !principal.generation) return null;
    if (await isEnded(ctx, principal.signin)) return null;
    if (!(await isCurrentPass(ctx, principal.person, principal.client, principal.generation))) return null;
    return { principal, scopes, person: { id: principal.person } };
  }
  if (principal.standard !== "auth.md") return null;

  const registration = await ctx.storage.registrations.find(principal.registration);
  // A claim raises the epoch, which is what ends the tokens issued before it.
  if (!registration || isExpired(ctx, registration) || registration.epoch !== principal.epoch) return null;
  if (await isSignedOut(ctx, registration)) return null;
  // Only an anonymous registration may act with nobody behind it.
  if (!registration.claimedBy && registration.kind !== "anonymous") return null;
  return { principal, scopes, ...(registration.claimedBy ? { person: registration.claimedBy } : {}) };
}
