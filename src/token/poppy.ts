import type { Context } from "../config.js";
import { sha256Hex } from "../encoding.js";
import { BadRequest, oauthError, readForm, splitScope } from "../http.js";
import { agentCheckFailed, agentChecksBlocked } from "../limit.js";
import { tooManyAgentFetches } from "../oauth/authorize.js";
import { ClientAssertionError, verifyClientAssertion } from "../oauth/clientAssertion.js";
import { verifyPkceS256 } from "../oauth/pkce.js";
import { carriedIn, endIfReused, endSignIn, isCurrent, isEnded, markUsed, newSecret } from "../oauth/signins.js";
import type { Grant } from "../storage.js";
import { issueAccessToken, resources, tokenResponse } from "./accessToken.js";

type Client = { ok: true; clientId: string } | { ok: false; response: Response };

/** Who is asking. An agent's `client_id` is a public URL, so only its signed assertion counts. */
async function identifyClient(ctx: Context, request: Request, form: URLSearchParams): Promise<Client> {
  const refused = { ok: false as const, response: oauthError("invalid_client", "Client authentication failed.", 401) };
  const assertion = form.get("client_assertion");
  if (!assertion || !ctx.canSignIn) return refused;
  // Checking an assertion fetches a URL the caller chose.
  if (await agentChecksBlocked(ctx, request)) return { ok: false, response: tooManyAgentFetches() };
  try {
    const { clientId, jti, expiresAt } = await verifyClientAssertion({
      assertionType: form.get("client_assertion_type") ?? "",
      assertion,
      issuer: ctx.issuer,
      fetchJson: ctx.agentFetch,
      allowLoopback: ctx.local,
      now: ctx.nowSeconds(),
    });
    const named = form.get("client_id");
    if (named && named !== clientId) return refused;
    // Good once. A copy of an assertion, lifted from a log or a proxy, buys nothing.
    const seen = `assertion-jti:${await sha256Hex(clientId)}:${await sha256Hex(jti)}`;
    if ((await ctx.storage.counters.increment(seen, new Date((expiresAt + 60) * 1000))) > 1) return refused;
    return { ok: true, clientId };
  } catch (error) {
    const detail = error instanceof ClientAssertionError ? error.detail || error.message : "error";
    ctx.emit({ type: "agent.refused", where: "token", detail });
    await agentCheckFailed(ctx, request);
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

async function issue(
  ctx: Context,
  grant: Grant,
  target: { audience: string; scopes: string[] },
  carried: string | undefined,
): Promise<Response> {
  const token = await issueAccessToken(
    ctx,
    { standard: "poppy", client: grant.clientId, person: grant.person.id, signin: grant.family },
    target.scopes,
    target.audience,
    carried,
  );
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
    generation: grant.generation,
    expiresAt: new Date(ctx.now().getTime() + ctx.lifetimes.refreshTokenSeconds * 1000),
  });
  return tokenResponse(token, { refresh_token: refreshToken });
}

/** What every redemption checks once the row is in hand, whichever kind of secret it was. */
async function refusalFor(ctx: Context, row: Grant, clientId: string, what: string): Promise<Response | null> {
  if (row.expiresAt <= ctx.now()) return oauthError("invalid_grant", `The ${what} has expired.`);
  if (row.clientId !== clientId) return oauthError("invalid_grant", `The ${what} was issued to another client.`);
  if ((await isEnded(ctx, row.family)) || !(await isCurrent(ctx, row))) {
    return oauthError("invalid_grant", "This sign-in has ended. The person must approve again.");
  }
  return null;
}

const REUSED = "This was already used, so the sign-in it belongs to has been ended. The person must approve again.";

async function codeGrant(ctx: Context, form: URLSearchParams, clientId: string): Promise<Response> {
  const code = form.get("code");
  if (!code) return oauthError("invalid_request", "code is required.");
  const hash = await sha256Hex(code);

  // A refused resource must not cost the agent its code, so that is checked before the code is taken.
  const peeked = await ctx.storage.grants.findCode(hash);
  if (peeked?.clientId === clientId) {
    const early = targetOf(ctx, form, peeked, false);
    if ("refusal" in early) return early.refusal;
  }

  const row = await ctx.storage.grants.takeCode(hash);
  if (!row) {
    // A code that comes back was copied. Whatever it bought the first time is taken away.
    if (await endIfReused(ctx, code, hash)) return oauthError("invalid_grant", REUSED);
    return oauthError("invalid_grant", "The code is not valid.");
  }
  await markUsed(ctx, hash);
  const refusal = await refusalFor(ctx, row, clientId, "code");
  if (refusal) return refusal;
  if (row.redirectUri !== form.get("redirect_uri")) return oauthError("invalid_grant", "redirect_uri does not match.");
  if (!(await verifyPkceS256(form.get("code_verifier") ?? "", row.codeChallenge))) {
    return oauthError("invalid_grant", "The PKCE check failed.");
  }
  const target = targetOf(ctx, form, row, false);
  return "refusal" in target ? target.refusal : issue(ctx, row, target, carriedIn(code));
}

async function refreshGrant(ctx: Context, form: URLSearchParams, clientId: string): Promise<Response> {
  const refreshToken = form.get("refresh_token");
  if (!refreshToken) return oauthError("invalid_request", "refresh_token is required.");
  const hash = await sha256Hex(refreshToken);

  // A refused scope or resource must not cost the agent its sign-in.
  const peeked = await ctx.storage.grants.findRefreshToken(hash);
  if (peeked?.clientId === clientId) {
    const early = targetOf(ctx, form, peeked, true);
    if ("refusal" in early) return early.refusal;
  }

  // Each use replaces the token. If an old one is ever shown again, two parties hold the
  // sign-in and there is no telling which is the agent, so it ends for both.
  const row = await ctx.storage.grants.takeRefreshToken(hash);
  if (!row) {
    if (await endIfReused(ctx, refreshToken, hash)) return oauthError("invalid_grant", REUSED);
    return oauthError("invalid_grant", "The refresh token is not valid or was revoked.");
  }
  await markUsed(ctx, hash);
  const refusal = await refusalFor(ctx, row, clientId, "refresh token");
  if (refusal) return refusal;
  const target = targetOf(ctx, form, row, true);
  return "refusal" in target ? target.refusal : issue(ctx, row, target, carriedIn(refreshToken));
}

/** The two grants a signed-in Personal Agent uses: its code, then its refresh token. */
export async function poppyGrant(ctx: Context, request: Request, form: URLSearchParams): Promise<Response> {
  const client = await identifyClient(ctx, request, form);
  if (!client.ok) return client.response;
  return form.get("grant_type") === "authorization_code"
    ? codeGrant(ctx, form, client.clientId)
    : refreshGrant(ctx, form, client.clientId);
}

/** POST /oauth/revoke (RFC 7009): an agent signs out. Answers 200 whether or not the token existed. */
export async function revokeEndpoint(ctx: Context, request: Request): Promise<Response> {
  let form: URLSearchParams;
  try {
    form = await readForm(request);
  } catch (error) {
    if (!(error instanceof BadRequest)) throw error;
    return oauthError("invalid_request", error.description);
  }
  const client = await identifyClient(ctx, request, form);
  if (!client.ok) return client.response;
  const token = form.get("token");
  if (!token) return oauthError("invalid_request", "token is required.");

  const hash = await sha256Hex(token);
  const row = await ctx.storage.grants.findRefreshToken(hash);
  // Another client's token is left alone, and looks unknown.
  if (row?.clientId === client.clientId) {
    await ctx.storage.grants.takeRefreshToken(hash);
    await markUsed(ctx, hash);
    // Signing out ends the passes already issued as well, not only the way to get more.
    await endSignIn(ctx, row.family);
  }
  return new Response(null, { status: 200, headers: { "cache-control": "no-store" } });
}
