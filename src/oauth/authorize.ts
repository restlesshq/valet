import type { Context } from "../config.js";
import { sha256Hex } from "../encoding.js";
import { BadRequest, json, readForm, splitScope } from "../http.js";
import type { Person } from "../identity.js";
import { keyApprover, keySessionCookie, type KeyApprover } from "../keySession.js";
import { agentCheckFailed, agentChecksBlocked } from "../limit.js";
import { escapeHtml, keyField, notice, page, redirect, signedOut } from "../page.js";
import { resources } from "../token/accessToken.js";
import {
  KEY_INVALID,
  KEY_MISSING,
  KEY_CHECKS_LIMITED,
  KEY_NOT_CHECKED,
  KEY_NOT_CONNECTED,
  KEY_NOT_STORED,
  KEY_REJECTED,
  KEY_UNUSED,
  carryKey,
  connectKey,
  isSendable,
  keyGoesUnused,
  keySection,
  verifyPastedKey,
  type CarriedKey,
} from "../vault.js";
import { isAgentClientId, redirectUriAllowed, resolveAgentClient, type AgentClient } from "./agentClient.js";
import { cachedOnly } from "../poppy/agentIdentity.js";
import { isValidChallenge } from "./pkce.js";
import { currentGeneration, newFamily, newSecret } from "./signins.js";

const PARAMS = [
  "response_type",
  "client_id",
  "redirect_uri",
  "state",
  "code_challenge",
  "code_challenge_method",
  "scope",
  "resource",
] as const;

type AuthParams = Record<(typeof PARAMS)[number], string>;

function readParams(source: URLSearchParams): AuthParams {
  return Object.fromEntries(PARAMS.map((name) => [name, source.get(name) ?? ""])) as AuthParams;
}

/** The request's own parameters as a query string, to come back to after signing in. */
function queryOf(params: AuthParams): string {
  return new URLSearchParams(Object.entries(params).filter(([, value]) => value !== "")).toString();
}

/** Every redirect back carries our issuer (RFC 9207), on errors too. */
function redirectBack(ctx: Context, redirectUri: string, state: string, fields: Record<string, string>): Response {
  const destination = new URL(redirectUri);
  for (const [name, value] of Object.entries(fields)) destination.searchParams.set(name, value);
  if (state) destination.searchParams.set("state", state);
  destination.searchParams.set("iss", ctx.issuer);
  return redirect(destination.toString());
}

type Validated =
  | { ok: true; agent: AgentClient; scopes: string[] }
  | { ok: false; response: Response };

/** Before the redirect URI is confirmed, a failure is a page. After, it goes back to the agent. */
async function validate(ctx: Context, request: Request, params: AuthParams): Promise<Validated> {
  const refuse = (status: number, message: string) => ({
    ok: false as const,
    response: notice(status, "This sign-in cannot continue", message),
  });
  if (!isAgentClientId(params.client_id, ctx.local)) return refuse(400, "The client is not known here.");
  // Resolving an agent fetches a URL the caller chose.
  const blocked = await agentChecksBlocked(ctx, request);

  let agent: AgentClient;
  try {
    agent = await resolveAgentClient(params.client_id, blocked ? cachedOnly(ctx.agentFetch) : ctx.agentFetch);
  } catch (error) {
    if (blocked) return refuse(429, "Too many requests. Try again in a minute.");
    // What our fetch of the agent's URL saw goes to the owner, never to the page.
    ctx.emit({ type: "agent.refused", where: "authorize", detail: error instanceof Error ? error.message : "error" });
    await agentCheckFailed(ctx, request);
    return refuse(400, "This agent's client metadata could not be used.");
  }
  if (!params.redirect_uri || !redirectUriAllowed(agent, params.redirect_uri)) {
    return refuse(400, "The redirect address does not match the agent's metadata.");
  }

  const fail = (error: string, description: string) => ({
    ok: false as const,
    response: redirectBack(ctx, params.redirect_uri, params.state, { error, error_description: description }),
  });
  if (params.response_type !== "code") return fail("unsupported_response_type", "response_type must be code.");
  if (params.code_challenge_method !== "S256" || !isValidChallenge(params.code_challenge)) {
    return fail("invalid_request", "A PKCE S256 code_challenge is required.");
  }
  // An agent is granted only what it asks for and the person approves, so `scope` is required.
  const scopes = [...new Set(splitScope(params.scope))];
  if (scopes.length === 0 || !scopes.every((name) => ctx.scopeNames.has(name))) {
    return fail("invalid_scope", "scope is required and must name scopes this server offers.");
  }
  // A sign-in normally names no resource, and then covers every resource we offer.
  if (params.resource && !resources(ctx).includes(params.resource)) {
    return fail("invalid_target", "resource is not served here.");
  }
  return { ok: true, agent, scopes };
}

/** What the agent calls itself, or its domain when it gives no name. */
function agentName(agent: AgentClient): string {
  return agent.clientName || new URL(agent.clientId).hostname;
}

async function consentPage(
  ctx: Context,
  params: AuthParams,
  agent: AgentClient,
  scopes: string[],
  who: KeyApprover,
  error?: string,
): Promise<Response> {
  const { person } = who;
  // Under key sign-in the browser's cookie remembers the key. Otherwise it is looked up.
  const key = ctx.keySignIn ? keyField(ctx.name, who.key?.hint ?? null, "carried") : await keySection(ctx, person, scopes);
  const domain = new URL(agent.clientId).hostname;
  const name = agentName(agent);
  const hidden = Object.entries(params)
    .filter(([, value]) => value !== "")
    .map(([key, value]) => `<input type="hidden" name="${escapeHtml(key)}" value="${escapeHtml(value)}">`)
    .join("");
  // Viewing starts ticked. Making changes starts unticked, so it is always a choice.
  const rows = ctx.scopes
    .filter((scope) => scopes.includes(scope.name))
    .map(
      (scope) =>
        `<li><label><input type="checkbox" name="grant_scope" value="${escapeHtml(scope.name)}"${
          scope.write ? "" : " checked"
        }><span>${escapeHtml(scope.description)}</span></label></li>`,
    )
    .join("");
  const days = Math.round(ctx.lifetimes.refreshTokenSeconds / 86400);

  return page(
    error ? 400 : 200,
    `${name} wants to connect to your ${ctx.name} account`,
    // The name is what the agent calls itself. The domain is where its identity was fetched from.
    `${error ? `<p class="error" role="alert">${escapeHtml(error)}</p>` : ""}
<p><strong>${escapeHtml(name)}</strong>, an AI agent at <strong>${escapeHtml(domain)}</strong>, is asking for the access below.</p>
${ctx.keySignIn ? "" : `<p class="muted">You are signed in as ${escapeHtml(person.email ?? person.id)}.</p>`}
<form method="post" action="${escapeHtml(`${ctx.issuer}/oauth/authorize`)}">
${hidden}
<h2>Allow it to</h2>
<ul>${rows}</ul>
${key}
<div class="row">
<button class="quiet" type="submit" name="action" value="deny" formnovalidate>Deny</button>
<button type="submit" name="action" value="allow">Allow</button>
</div>
</form>
<p class="muted">Only continue if you just asked this agent to connect. Access lasts until the agent disconnects, or ${days} days without use.</p>`,
    // The post ends at the agent, which may redirect again to anywhere. A browser holds the whole
    // chain to `form-action`, so this one page goes without it.
    true,
  );
}

/** Who is approving: the signed-in person, or under key sign-in whoever this browser is. */
async function approver(ctx: Context, request: Request): Promise<KeyApprover | null> {
  if (!ctx.identity) return keyApprover(ctx, request);
  const person = await ctx.identity.current(request);
  return person ? { person, isNew: false } : null;
}

/** GET /oauth/authorize: check the request, make sure someone is signed in, and ask them. */
export async function authorizePage(ctx: Context, request: Request): Promise<Response> {
  if (!ctx.canSignIn) return notice(404, "Not found", "This page does not exist.");
  const params = readParams(new URL(request.url).searchParams);
  const checked = await validate(ctx, request, params);
  if (!checked.ok) return checked.response;

  const who = await approver(ctx, request);
  if (!who) return redirect(ctx.identity!.signInUrl(`${ctx.issuer}/oauth/authorize?${queryOf(params)}`));
  // Shown on every request. Remembering consent would let a forwarded link sign an agent in.
  return consentPage(ctx, params, checked.agent, checked.scopes, who);
}

/** POST /oauth/authorize: the person chose. Only this mints a code, so a silent grant is impossible. */
export async function authorizeDecision(ctx: Context, request: Request): Promise<Response> {
  if (!ctx.canSignIn) return notice(404, "Not found", "This page does not exist.");
  const site = request.headers.get("sec-fetch-site");
  if (request.headers.get("origin") !== new URL(ctx.issuer).origin || (site && site !== "same-origin")) {
    return notice(403, "This request was refused", "Approve or deny from the page your agent sent you to.");
  }

  let form: URLSearchParams;
  try {
    form = await readForm(request, ["grant_scope"]);
  } catch (error) {
    if (!(error instanceof BadRequest)) throw error;
    return notice(400, "This request was refused", error.description);
  }
  const params = readParams(form);
  const checked = await validate(ctx, request, params);
  if (!checked.ok) return checked.response;

  const who = await approver(ctx, request);
  if (!who) return signedOut(ctx.identity!.signInUrl(`${ctx.issuer}/oauth/authorize?${queryOf(params)}`));
  const { person } = who;

  // The agent gets the scopes it asked for that were left ticked. None ticked is a decline.
  const ticked = new Set(form.getAll("grant_scope"));
  const scopes = checked.scopes.filter((name) => ticked.has(name));
  if (form.get("action") !== "allow" || scopes.length === 0) {
    return redirectBack(ctx, params.redirect_uri, params.state, { error: "access_denied" });
  }

  const again = (why: string) => consentPage(ctx, params, checked.agent, checked.scopes, who, why);
  const pasted = (form.get("api_key") ?? "").trim();
  let carried: CarriedKey | undefined;
  if (ctx.keySignIn) {
    // Nothing is stored: the key is locked and handed to the agent to carry.
    if (pasted && !isSendable(pasted)) return again(KEY_INVALID);
    // Only a key pasted now is checked. One the browser remembers was checked when it was pasted.
    const verified = pasted ? await verifyPastedKey(ctx, person, pasted, request) : "ok";
    if (verified === "rejected") return again(KEY_REJECTED);
    if (verified === "limited") return notice(429, "Nothing was approved", KEY_CHECKS_LIMITED);
    if (verified === "unchecked") return notice(500, "Nothing was approved", KEY_NOT_CHECKED);
    try {
      carried = pasted ? await carryKey(ctx, person.id, pasted) : who.key;
    } catch (error) {
      // No encryption key, or it cannot be reached. The person gets a page and the owner the reason.
      ctx.onError(error);
      return notice(500, "Nothing was approved", KEY_NOT_STORED);
    }
    if (!carried) return again(KEY_MISSING);
  } else {
    // Said now, or the person would be told the agent was connected and their key would be nowhere.
    if (keyGoesUnused(ctx, pasted, checked.scopes, scopes)) return again(KEY_UNUSED);
    // The key is stored before the code exists, so no grant ever implies a key we failed to keep.
    const agent = { standard: "poppy" as const, clientId: checked.agent.clientId, name: agentName(checked.agent) };
    const connected = await connectKey(ctx, { person, pasted, scopes, request, agent });
    if (connected === "missing") return again(KEY_MISSING);
    if (connected === "invalid") return again(KEY_INVALID);
    if (connected === "rejected") return again(KEY_REJECTED);
    if (connected === "limited") return notice(429, "Nothing was approved", KEY_CHECKS_LIMITED);
    if (connected === "unchecked") return notice(500, "Nothing was approved", KEY_NOT_CHECKED);
    if (connected === "failed") return notice(500, "Nothing was approved", ctx.apiKeys ? KEY_NOT_CONNECTED : KEY_NOT_STORED);
  }

  // A carried key rides on the code itself. Only the hash of the whole value is kept.
  const family = newFamily();
  const code = newSecret(family, carried?.sealed);
  await ctx.storage.grants.createCode({
    codeHash: await sha256Hex(code),
    issuer: ctx.issuer,
    family,
    generation: await currentGeneration(ctx, person.id, checked.agent.clientId),
    clientId: checked.agent.clientId,
    person: { id: person.id, ...(person.email ? { email: person.email } : {}) },
    scopes,
    ...(params.resource ? { resource: params.resource } : {}),
    redirectUri: params.redirect_uri,
    codeChallenge: params.code_challenge,
    expiresAt: new Date(ctx.now().getTime() + ctx.lifetimes.authCodeSeconds * 1000),
  });
  ctx.emit({ type: "signin.approved", clientId: checked.agent.clientId, personId: person.id, scopes });
  const back = redirectBack(ctx, params.redirect_uri, params.state, { code });
  // The browser is remembered, with its locked key, so the key shows as connected next time.
  if (carried && (who.isNew || pasted)) back.headers.append("set-cookie", await keySessionCookie(ctx, person.id, carried));
  return back;
}

/** A 429 in the token endpoint's JSON shape, for the same limit. */
export function tooManyAgentFetches(): Response {
  return json(429, { error: "rate_limited" }, { "retry-after": "60" });
}
