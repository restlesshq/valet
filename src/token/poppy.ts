import type { Context } from "../config.js";
import { replayExpiry, sha256Hex } from "../encoding.js";
import { oauthError, splitScope } from "../http.js";
import { agentCheckFailed, agentChecksBlocked } from "../limit.js";
import { tooManyAgentFetches } from "../oauth/authorize.js";
import { ClientAssertionError, verifyClientAssertion } from "../oauth/clientAssertion.js";
import { DpopError, acceptDpopProof } from "../oauth/dpop.js";
import { endpoints } from "../authmd/registrations.js";
import { verifyPkceS256 } from "../oauth/pkce.js";
import { cachedOnly } from "../poppy/agentIdentity.js";
import { carriedIn, endIfReused, endSignIn, isCurrent, isEnded, markUsed, newSecret } from "../oauth/signins.js";
import type { Grant } from "../storage.js";
import { announceToken, resources, signAccessToken, tokenResponse, type TokenResponse } from "./accessToken.js";

type Client = { ok: true; clientId: string } | { ok: false; response: Response };

/** Who is asking. An agent's `client_id` is a public URL, so only its signed assertion counts. */
export async function identifyClient(ctx: Context, request: Request, form: URLSearchParams): Promise<Client> {
  const refused = { ok: false as const, response: oauthError("invalid_client", "Client authentication failed.", 401) };
  const assertion = form.get("client_assertion");
  if (!assertion || !ctx.canSignIn) return refused;
  // Checking an assertion fetches a URL the caller chose.
  const blocked = await agentChecksBlocked(ctx, request);
  try {
    const { clientId, jti, expiresAt } = await verifyClientAssertion({
      assertionType: form.get("client_assertion_type") ?? "",
      assertion,
      issuer: ctx.issuer,
      fetchJson: blocked ? cachedOnly(ctx.agentFetch) : ctx.agentFetch,
      allowLoopback: ctx.local,
      now: ctx.nowSeconds(),
    });
    const named = form.get("client_id");
    if (named && named !== clientId) return refused;
    // Good once. A copy of an assertion, lifted from a log or a proxy, buys nothing.
    const seen = `assertion-jti:${await sha256Hex(clientId)}:${await sha256Hex(jti)}`;
    if ((await ctx.storage.counters.increment(seen, replayExpiry(expiresAt + 30))) > 1) return refused;
    return { ok: true, clientId };
  } catch (error) {
    if (blocked) return { ok: false, response: tooManyAgentFetches() };
    const known = error instanceof ClientAssertionError;
    ctx.emit({ type: "agent.refused", where: "token", detail: known ? error.detail || error.message : "error" });
    // Counted only when it got as far as the agent's documents, as in the forwarder.
    if (!known || error.detail) await agentCheckFailed(ctx, request);
    return refused;
  }
}

type Target = { audience: string; scopes: string[] } | { refusal: Response };

/** Which resource and scopes this one access token is for (Poppy 4.4, 4.5). */
function targetOf(ctx: Context, form: URLSearchParams, grant: Grant, narrowing: boolean): Target {
  // No `resource` asks for the default token: the one resource the sign-in named, or else the API.
  const audience = form.get("resource") || grant.resource || ctx.resource;
  if (!resources(ctx).includes(audience) || (grant.resource && grant.resource !== audience)) {
    return { refusal: oauthError("invalid_target", "resource is not served here or not covered by this grant.") };
  }
  const asked = narrowing ? splitScope(form.get("scope") ?? "") : [];
  if (asked.some((name) => !grant.scopes.includes(name))) {
    return { refusal: oauthError("invalid_scope", "scope exceeds what this refresh token was granted.") };
  }
  return { audience, scopes: asked.length > 0 ? asked : grant.scopes };
}

const principalOf = (grant: Grant) =>
  ({
    standard: "poppy",
    client: grant.clientId,
    person: grant.person.id,
    signin: grant.family,
    generation: grant.generation,
  }) as const;

/** Store the next refresh token and answer. The pass was signed earlier, before anything was spent. */
async function finish(
  ctx: Context,
  grant: Grant,
  token: TokenResponse,
  scopes: string[],
  carried: string | undefined,
  /** The key the sign-in is bound to, which every later refresh token keeps. */
  boundTo: string | null,
): Promise<Response> {
  // The new refresh token keeps everything that was granted, not what this one access token asked for.
  const refreshToken = newSecret(grant.family, carried);
  await ctx.storage.grants.createRefreshToken({
    tokenHash: await sha256Hex(refreshToken),
    issuer: ctx.issuer,
    clientId: grant.clientId,
    person: grant.person,
    scopes: grant.scopes,
    ...(grant.resource ? { resource: grant.resource } : {}),
    family: grant.family,
    ...(boundTo ? { dpopJkt: boundTo } : {}),
    generation: grant.generation,
    expiresAt: new Date(ctx.now().getTime() + ctx.lifetimes.refreshTokenSeconds * 1000),
  });
  announceToken(ctx, principalOf(grant), scopes);
  return tokenResponse(token, { refresh_token: refreshToken });
}

/** What every redemption checks about the row, whichever kind of secret it was found by. */
async function refusalFor(ctx: Context, row: Grant, clientId: string, what: string): Promise<Response | null> {
  if (row.expiresAt <= ctx.now()) return oauthError("invalid_grant", `The ${what} has expired.`);
  if (row.clientId !== clientId) return oauthError("invalid_grant", `The ${what} was issued to another client.`);
  if ((await isEnded(ctx, row.family)) || !(await isCurrent(ctx, row))) {
    return oauthError("invalid_grant", "This sign-in has ended. The person must approve again.");
  }
  return null;
}

const REUSED = "This was already used, so the sign-in it belongs to has been ended. The person must approve again.";

/** A secret that is not on file: either it was never issued, or it was used and has come back. */
async function missing(ctx: Context, secret: string, hash: string, plain: string): Promise<Response> {
  // One that comes back was copied. Whatever it bought the first time is taken away.
  return oauthError("invalid_grant", (await endIfReused(ctx, secret, hash)) ? REUSED : plain);
}

async function codeGrant(ctx: Context, form: URLSearchParams, clientId: string, proofKey: string | null): Promise<Response> {
  const code = form.get("code");
  if (!code) return oauthError("invalid_request", "code is required.");
  const hash = await sha256Hex(code);
  const invalid = "The code is not valid.";

  // Everything is checked on a copy first, and the pass is signed, before the code is spent.
  // A refused resource, or a signing service that is briefly down, then costs the agent nothing.
  const seen = await ctx.storage.grants.findCode(hash);
  if (!seen) return missing(ctx, code, hash, invalid);
  const target = targetOf(ctx, form, seen, false);
  // Told at once to the code's own client. Anyone else is told only that the code is not theirs, below.
  if ("refusal" in target && seen.clientId === clientId) return target.refusal;
  const signed =
    "refusal" in target
      ? target
      : {
          ...target,
          token: await signAccessToken(ctx, principalOf(seen), target.scopes, target.audience, carriedIn(code), proofKey ?? undefined),
        };

  const row = await ctx.storage.grants.takeCode(hash);
  if (!row) return missing(ctx, code, hash, invalid);
  await markUsed(ctx, hash);
  const refusal = await refusalFor(ctx, row, clientId, "code");
  if (refusal) return refusal;
  if (row.redirectUri !== form.get("redirect_uri")) return oauthError("invalid_grant", "redirect_uri does not match.");
  if (!(await verifyPkceS256(form.get("code_verifier") ?? "", row.codeChallenge))) {
    return oauthError("invalid_grant", "The PKCE check failed.");
  }
  if ("refusal" in signed) return signed.refusal;
  // The key that proved itself here is the one every refresh must prove again (Poppy 4.4).
  return finish(ctx, row, signed.token, signed.scopes, carriedIn(code), proofKey);
}

const WRONG_KEY = "This refresh token is bound to a DPoP key. Send a proof signed with that key.";

async function refreshGrant(ctx: Context, form: URLSearchParams, clientId: string, proofKey: string | null): Promise<Response> {
  const refreshToken = form.get("refresh_token");
  if (!refreshToken) return oauthError("invalid_request", "refresh_token is required.");
  const hash = await sha256Hex(refreshToken);
  const invalid = "The refresh token is not valid or was revoked.";

  // As with a code: checked and signed for first, so a refusal or an outage does not cost
  // the agent its sign-in.
  const seen = await ctx.storage.grants.findRefreshToken(hash);
  if (!seen) return missing(ctx, refreshToken, hash, invalid);
  if (seen.clientId !== clientId) return oauthError("invalid_grant", "The refresh token was issued to another client.");
  // A copy of a bound refresh token is worth nothing without the key. Refused before it is spent,
  // so whoever tried without the key has not ended the real agent's sign-in.
  if (seen.dpopJkt && seen.dpopJkt !== proofKey) return oauthError("invalid_grant", WRONG_KEY);
  const target = targetOf(ctx, form, seen, true);
  if ("refusal" in target) return target.refusal;
  const carried = carriedIn(refreshToken);
  const token = await signAccessToken(ctx, principalOf(seen), target.scopes, target.audience, carried, proofKey ?? undefined);

  // Each use replaces the token. If an old one is ever shown again, two parties hold the
  // sign-in and there is no telling which is the agent, so it ends for both.
  const row = await ctx.storage.grants.takeRefreshToken(hash);
  if (!row) return missing(ctx, refreshToken, hash, invalid);
  await markUsed(ctx, hash);
  const refusal = await refusalFor(ctx, row, clientId, "refresh token");
  if (refusal) return refusal;
  if (row.dpopJkt && row.dpopJkt !== proofKey) return oauthError("invalid_grant", WRONG_KEY);
  // A sign-in that began without a key stays without one: only the pass is bound to this proof.
  return finish(ctx, row, token, target.scopes, carried, row.dpopJkt ?? null);
}

/** The two grants a signed-in Personal Agent uses: its code, then its refresh token. */
export async function poppyGrant(ctx: Context, request: Request, form: URLSearchParams): Promise<Response> {
  const client = await identifyClient(ctx, request, form);
  if (!client.ok) return client.response;

  // A proof is optional (Poppy 4.5). One that is sent is never ignored: if it fails, nothing is issued.
  let proofKey: string | null = null;
  if (ctx.dpop && request.headers.has("dpop")) {
    try {
      proofKey = await acceptDpopProof(ctx, request, endpoints(ctx).token);
    } catch (error) {
      if (!(error instanceof DpopError)) throw error;
      return oauthError("invalid_dpop_proof", error.message);
    }
  }
  return form.get("grant_type") === "authorization_code"
    ? codeGrant(ctx, form, client.clientId, proofKey)
    : refreshGrant(ctx, form, client.clientId, proofKey);
}

/** A Personal Agent signs out with its refresh token. Another agent's token is left alone. */
export async function signOutWith(ctx: Context, clientId: string, token: string): Promise<void> {
  const hash = await sha256Hex(token);
  const row = await ctx.storage.grants.findRefreshToken(hash);
  if (row?.clientId !== clientId) return;
  await ctx.storage.grants.takeRefreshToken(hash);
  await markUsed(ctx, hash);
  // Signing out ends the passes already issued as well, not only the way to get more.
  await endSignIn(ctx, row.family);
}
