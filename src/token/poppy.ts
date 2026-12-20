import type { Context } from "../config.js";
import { base64url, randomBytes, sha256Hex } from "../encoding.js";
import { BadRequest, oauthError, readForm, splitScope } from "../http.js";
import { agentCheckFailed, agentChecksBlocked } from "../limit.js";
import { tooManyAgentFetches } from "../oauth/authorize.js";
import { ClientAssertionError, verifyClientAssertion } from "../oauth/clientAssertion.js";
import { verifyPkceS256 } from "../oauth/pkce.js";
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
    const { clientId } = await verifyClientAssertion({
      assertionType: form.get("client_assertion_type") ?? "",
      assertion,
      issuer: ctx.issuer,
      fetchJson: ctx.agentFetch,
      allowLoopback: ctx.local,
      now: ctx.nowSeconds(),
    });
    const named = form.get("client_id");
    if (named && named !== clientId) return refused;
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
  // No `resource` asks for the default token. A sign-in that named a resource covers only that one.
  const audience = form.get("resource") || ctx.resource;
  if (!resources(ctx).includes(audience) || (grant.resource && grant.resource !== audience)) {
    return { refusal: oauthError("invalid_target", "resource is not served here or not covered by this grant.") };
  }
  const asked = narrowing ? splitScope(form.get("scope") ?? "") : [];
  if (asked.some((name) => !grant.scopes.includes(name))) {
    return { refusal: oauthError("invalid_scope", "scope exceeds what this refresh token was granted.") };
  }
  return { audience, scopes: asked.length > 0 ? asked : grant.scopes };
}

/** The locked key an agent carries after the first "." of its code or refresh token, if any. */
function carriedIn(value: string): string | undefined {
  const dot = value.indexOf(".");
  return dot === -1 ? undefined : value.slice(dot + 1);
}

async function issue(
  ctx: Context,
  grant: Grant,
  target: { audience: string; scopes: string[] },
  carried: string | undefined,
): Promise<Response> {
  const token = await issueAccessToken(
    ctx,
    { standard: "poppy", client: grant.clientId, person: grant.person.id },
    target.scopes,
    target.audience,
    carried,
  );
  // The new refresh token keeps everything that was granted, not what this one access token asked for.
  const refreshToken = base64url(randomBytes(32)) + (carried ? `.${carried}` : "");
  await ctx.storage.grants.createRefreshToken({
    tokenHash: await sha256Hex(refreshToken),
    issuer: ctx.issuer,
    clientId: grant.clientId,
    person: grant.person,
    scopes: grant.scopes,
    ...(grant.resource ? { resource: grant.resource } : {}),
    expiresAt: new Date(ctx.now().getTime() + ctx.lifetimes.refreshTokenSeconds * 1000),
  });
  return tokenResponse(token, { refresh_token: refreshToken });
}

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
  if (!row) return oauthError("invalid_grant", "The code is not valid or was already used.");
  if (row.expiresAt <= ctx.now()) return oauthError("invalid_grant", "The code has expired.");
  if (row.clientId !== clientId) return oauthError("invalid_grant", "The code was issued to another client.");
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

  // Each use replaces the token, so a stolen one shows up when the real agent next refreshes.
  const row = await ctx.storage.grants.takeRefreshToken(hash);
  if (!row) return oauthError("invalid_grant", "The refresh token is not valid or was revoked.");
  if (row.expiresAt <= ctx.now()) return oauthError("invalid_grant", "The refresh token has expired.");
  if (row.clientId !== clientId) return oauthError("invalid_grant", "The refresh token was issued to another client.");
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
  if (row?.clientId === client.clientId) await ctx.storage.grants.takeRefreshToken(hash);
  return new Response(null, { status: 200, headers: { "cache-control": "no-store" } });
}
