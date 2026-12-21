import type { Context } from "../config.js";
import { replayExpiry, sha256Hex } from "../encoding.js";
import { BadRequest, json, readJwt } from "../http.js";
import { AssertionError, peek, verifyTrustedEvent, type AssertionProblem } from "../jwt/assertion.js";
import type { Provider } from "../storage.js";
import { isRecord } from "../validate.js";
import { ASSERTION_REVOKED_EVENT, isRevocationMarker, newRegistration, providerRegistration } from "./registrations.js";

const EVENT_MEDIA_TYPE = "application/secevent+jwt";
// An event carries no expiry. One older than this is refused, which bounds how long its ID is kept.
const MAX_EVENT_AGE_SECONDS = 24 * 3600;

/** A refusal as RFC 8935 section 2.3 shapes it: `err` and `description`, and the language named. */
function refuse(err: string, description: string, status = 400, headers: Record<string, string> = {}): Response {
  return json(status, { err, description }, { "content-language": "en", ...headers });
}

function refusalFor(problem: AssertionProblem, message: string): Response {
  // The provider's keys did not load. That is ours to get past, so the provider is asked to send again.
  if (problem === "keys_unavailable") {
    return refuse("temporarily_unavailable", "The issuer's keys could not be fetched. Send the event again shortly.", 503, { "retry-after": "30" });
  }
  const description = `The event was refused: ${message}.`;
  if (problem === "wrong_audience") return refuse("invalid_audience", description);
  if (problem === "bad_signature" || problem === "expired") return refuse("authentication_failed", description);
  return refuse("invalid_request", description);
}

/** End what was issued on a provider's word for one person: the assertion and every pass from it.
 *  The person's link stays, so a sign-in at the provider after `at` brings the agent back. */
async function revokeIdentity(ctx: Context, provider: Provider, subject: string, at: number): Promise<void> {
  const { id, existing } = await providerRegistration(ctx, provider.issuer, subject);
  const revokedAt = new Date(at * 1000);
  // Already ended as of then, or later. A copy of an old event changes nothing.
  if (existing?.revokedAt && existing.revokedAt >= revokedAt) return;

  // With nothing issued for this person, an empty registration still holds the time, so that an
  // ID-JAG minted before it and not yet presented is refused when it comes.
  const registration = existing ?? { ...newRegistration(ctx, "identity_assertion", []), id, provider: { issuer: provider.issuer, subject } };
  const issued = !isRevocationMarker(registration);
  registration.revokedAt = revokedAt;
  if (!registration.claimedBy) {
    // Storage may drop an unclaimed registration when it expires. This one has to outlast every
    // ID-JAG from before the event, and the last of those dies when its sign-in is too old to count.
    const { maxAuthAgeSeconds, maxAssertionSeconds, clockSkewSeconds } = ctx.lifetimes;
    const keepUntil = new Date((at + Math.max(maxAuthAgeSeconds, maxAssertionSeconds) + 2 * clockSkewSeconds) * 1000);
    if (!registration.expiresAt || registration.expiresAt < keepUntil) registration.expiresAt = keepUntil;
  }
  if (issued) {
    // Passes and assertions name the epoch they were signed in, so raising it ends them all.
    registration.epoch += 1;
    // A claim token would hand out new ones, and a ceremony under way rests on the old sign-in.
    delete registration.claimTokenHash;
    delete registration.claimTokenExpiresAt;
    delete registration.attempt;
  }
  await (existing ? ctx.storage.registrations.save(registration) : ctx.storage.registrations.create(registration));
  // The owner is told only when something ended. A record that held nothing but a time is not news.
  if (issued) ctx.emit({ type: "registration.revoked", registrationId: registration.id, issuer: provider.issuer });
}

/** POST /agent/event/notify (RFC 8935): a trusted provider reports what happened to a person there. */
export async function receiveEvent(ctx: Context, request: Request): Promise<Response> {
  let token: string;
  try {
    token = await readJwt(request, EVENT_MEDIA_TYPE);
  } catch (error) {
    if (!(error instanceof BadRequest)) throw error;
    return refuse("invalid_request", error.description);
  }

  let claims;
  let provider;
  try {
    const issuer = peek(token).claims.iss;
    provider = ctx.identity && typeof issuer === "string" ? await ctx.storage.providers.findByIssuer(issuer) : null;
    if (!provider) return refuse("invalid_issuer", "The issuer of this event is not a provider trusted here.");
    claims = await verifyTrustedEvent(ctx, token, provider.keys, {
      issuer: provider.issuer,
      // Unlike an ID-JAG, one event may be addressed to several services at once.
      audiences: [...new Set([ctx.resource, ctx.issuer])],
      types: ["secevent+jwt"],
    });
  } catch (error) {
    if (!(error instanceof AssertionError)) throw error;
    return refusalFor(error.problem, error.message);
  }

  const skew = ctx.lifetimes.clockSkewSeconds;
  if (claims.iat < ctx.nowSeconds() - MAX_EVENT_AGE_SECONDS - skew) {
    return refuse("invalid_request", "The event was issued more than a day ago. Send a new one.");
  }
  const events = claims.events;
  if (!isRecord(events) || Object.keys(events).length === 0) {
    return refuse("invalid_request", "The token has no `events` claim that names what happened.");
  }

  const accepted = () => new Response(null, { status: 202, headers: { "cache-control": "no-store" } });
  // A provider that never saw our answer sends again. Said twice, it is still done once.
  const seen = `event-jti:${await sha256Hex(provider.issuer)}:${await sha256Hex(claims.jti)}`;
  if ((await ctx.storage.counters.read(seen)) > 0) return accepted();

  // Any other kind of event is one Valet has nothing to do for, which is not an error (RFC 8417 2.2).
  if (Object.hasOwn(events, ASSERTION_REVOKED_EVENT)) await revokeIdentity(ctx, provider, claims.sub, claims.iat);
  // Noted last, so an event whose work failed part way is done in full when it is sent again.
  await ctx.storage.counters.increment(seen, replayExpiry(claims.iat + MAX_EVENT_AGE_SECONDS + skew));
  return accepted();
}
