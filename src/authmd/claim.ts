import type { ApprovedAgent, Context } from "../config.js";
import { safeEqual, sha256Hex } from "../encoding.js";
import { BadRequest, json, readForm, readJson } from "../http.js";
import type { Person } from "../identity.js";
import { StaleWrite, type ClaimAttempt, type Registration } from "../storage.js";
import { escapeHtml, notice, page, redirect, signedOut } from "../page.js";
import { KEY_CHECKS_LIMITED, KEY_INVALID, KEY_MISSING, KEY_NOT_CHECKED, KEY_NOT_CONNECTED, KEY_NOT_STORED, KEY_REJECTED, KEY_UNUSED, connectKey, isSendable, keyGoesUnused, keyHint, keySection, usesPastedKeys } from "../vault.js";
import { profileError } from "./register.js";
import { claimFor, codeHash, endpoints, isExpired, normalizeEmail, startAttempt } from "./registrations.js";

/** POST /agent/identity/claim: the agent asks for a link and code to hand to a person. */
export async function startClaim(ctx: Context, request: Request): Promise<Response> {
  let body: Record<string, unknown>;
  try {
    body = await readJson(request);
  } catch (error) {
    if (!(error instanceof BadRequest)) throw error;
    return profileError(400, "invalid_request", error.description);
  }
  if (typeof body.claim_token !== "string") return profileError(400, "invalid_request", "claim_token is required.");

  const registration = ctx.identity
    ? await ctx.storage.registrations.findByClaimToken(await sha256Hex(body.claim_token))
    : null;
  if (!registration) return profileError(400, "invalid_claim_token", "The claim_token is not known. Register again.");
  if (registration.claimedBy) {
    return profileError(409, "claimed_or_in_flight", "This registration has already been claimed.");
  }
  if (isExpired(ctx, registration) || registration.claimTokenExpiresAt! <= ctx.now()) {
    return profileError(410, "claim_expired", "The registration expired before it was claimed. Register again.");
  }

  const email = normalizeEmail(body.email);
  if (registration.kind === "anonymous") {
    // The email decides who may approve, so a stolen link and code are not enough.
    if (!email) return profileError(400, "invalid_request", "email is required, and must be an email address.");
    registration.claimEmail = email;
  } else if (body.email !== undefined && email !== registration.claimEmail) {
    return profileError(400, "invalid_request", "email must be the one this registration was made for.");
  }

  const claimAttempt = await startAttempt(ctx, registration);
  await ctx.storage.registrations.save(registration);
  ctx.emit({ type: "claim.requested", registrationId: registration.id });

  return json(200, {
    registration_id: registration.id,
    claim_attempt_id: registration.attempt!.id,
    status: "initiated",
    expires_at: registration.attempt!.expiresAt.toISOString(),
    claim_attempt: claimAttempt,
  });
}

type Open = { registration: Registration; attempt: ClaimAttempt };

/** The registration a claim link points at, while the link still works. */
async function openAttempt(ctx: Context, token: string | null): Promise<Open | null> {
  if (!token) return null;
  const registration = await ctx.storage.registrations.findByAttemptToken(await sha256Hex(token));
  const attempt = registration?.attempt;
  if (!registration || !attempt || registration.claimedBy) return null;
  if (isExpired(ctx, registration) || attempt.expiresAt <= ctx.now()) return null;
  return { registration, attempt };
}

const expiredLink = () =>
  notice(410, "This link has expired", "Ask your agent for a new link and code, then try again.");

const wrongAccount = (person: Person) =>
  notice(
    403,
    "This request is for a different account",
    `You are signed in as ${person.email ?? "an account with no email"}. Sign in with the account your agent named, then open the link again.`,
  );

function isIntendedPerson(person: Person, registration: Registration): boolean {
  if (!person.email || person.emailVerified !== true) return false;
  return normalizeEmail(person.email) === registration.claimEmail;
}

/** What the owner's `connect` is told about the agent. There is no client ID here, only the registration. */
function approvedAgent(registration: Registration): ApprovedAgent {
  return {
    standard: "auth.md",
    registrationId: registration.id,
    ...(registration.provider ? { providerIssuer: registration.provider.issuer } : {}),
  };
}

/** Built from our own issuer, so a forged Host header cannot steer the return. */
function claimUrl(ctx: Context, token: string): string {
  return `${endpoints(ctx).claimPage}?claim_attempt_token=${encodeURIComponent(token)}`;
}

async function claimForm(ctx: Context, open: Open, person: Person, token: string, error?: string): Promise<Response> {
  const provider = open.registration.provider
    ? await ctx.storage.providers.findByIssuer(open.registration.provider.issuer)
    : null;
  const api = escapeHtml(ctx.name);
  const key = await keySection(ctx, person, ctx.scopes.map((scope) => scope.name));
  const reads = ctx.scopes.filter((scope) => !scope.write);
  const writes = ctx.scopes.filter((scope) => scope.write);

  const asking = provider
    ? `<p><strong>${escapeHtml(provider.name)}</strong> is asking to link your ${api} account, so an agent it runs can act for you.</p>
<p class="muted">This is the first time ${escapeHtml(provider.name)} has asked to link this account.</p>`
    : `<p>An agent is asking to act for you at ${api}.</p>`;
  const readList = reads.length
    ? `<h2>It will be able to</h2><ul>${reads.map((scope) => `<li>${escapeHtml(scope.description)}</li>`).join("")}</ul>`
    : "";
  const writeList = writes.length
    ? `<h2>Also allow it to</h2><ul>${writes
        .map(
          (scope) =>
            `<li><label><input type="checkbox" name="scope" value="${escapeHtml(scope.name)}"><span>${escapeHtml(scope.description)}</span></label></li>`,
        )
        .join("")}</ul><p class="muted">These stay off unless you tick them.</p>`
    : "";

  return page(
    error ? 400 : 200,
    "Connect an agent",
    `${error ? `<p class="error" role="alert">${escapeHtml(error)}</p>` : ""}
${asking}
<p class="muted">You are signed in as ${escapeHtml(person.email ?? "")}.</p>
<form method="post" action="${escapeHtml(endpoints(ctx).claimComplete)}">
<input type="hidden" name="claim_attempt_token" value="${escapeHtml(token)}">
${readList}
${writeList}
${key}
<h2><label for="user_code">Code from your agent</label></h2>
<input type="text" id="user_code" name="user_code" inputmode="numeric" autocomplete="off" maxlength="12" required autofocus>
<button type="submit">Approve</button>
</form>
<p class="muted">Only approve if you asked an agent to do this. If you did not, close this page.</p>`,
  );
}

/** GET /claim: the page a person lands on from the link their agent gave them. */
export async function claimPage(ctx: Context, request: Request): Promise<Response> {
  if (!ctx.identity) return notice(404, "Not found", "This page does not exist.");
  const token = new URL(request.url).searchParams.get("claim_attempt_token");
  const open = await openAttempt(ctx, token);
  if (!open) return expiredLink();

  const person = await ctx.identity.current(request);
  if (!person) return redirect(ctx.identity.signInUrl(claimUrl(ctx, token!)));
  if (!isIntendedPerson(person, open.registration)) return wrongAccount(person);
  return claimForm(ctx, open, person, token!);
}

/** POST /agent/identity/claim/complete: the person submits the code. Agents never call this. */
export async function completeClaim(ctx: Context, request: Request): Promise<Response> {
  if (!ctx.identity) return notice(404, "Not found", "This page does not exist.");
  // The agent knows the link and the code, so it must not be able to post them for the person.
  if (request.headers.get("origin") !== new URL(ctx.issuer).origin) {
    return notice(403, "This request was refused", "Open the link from your agent and submit the form there.");
  }

  let form: URLSearchParams;
  try {
    form = await readForm(request, ["scope"]);
  } catch (error) {
    if (!(error instanceof BadRequest)) throw error;
    return notice(400, "This request was refused", error.description);
  }
  const token = form.get("claim_attempt_token");
  const open = await openAttempt(ctx, token);
  if (!open) return expiredLink();
  const { registration, attempt } = open;

  const person = await ctx.identity.current(request);
  if (!person) return signedOut(ctx.identity.signInUrl(claimUrl(ctx, token!)));
  if (!isIntendedPerson(person, registration)) return wrongAccount(person);

  // A missing key is asked for before the code is tried, so it does not cost one of the tries.
  const pastedKey = (form.get("api_key") ?? "").trim();
  if (usesPastedKeys(ctx)) {
    if (!pastedKey && !(await keyHint(ctx, person.id))) return claimForm(ctx, open, person, token!, KEY_MISSING);
  }
  if (pastedKey && (usesPastedKeys(ctx) || ctx.apiKeys) && !isSendable(pastedKey)) {
    return claimForm(ctx, open, person, token!, KEY_INVALID);
  }
  const ticked = new Set(form.getAll("scope"));
  const scopes = ctx.scopes.filter((scope) => !scope.write || ticked.has(scope.name)).map((scope) => scope.name);
  // Said now, or the person would be told the agent was connected and their key would be nowhere.
  if (keyGoesUnused(ctx, pastedKey, ctx.scopes.map((scope) => scope.name), scopes)) {
    return claimForm(ctx, open, person, token!, KEY_UNUSED);
  }

  // Every submission counts, right or wrong: six digits are only safe behind a lockout.
  const tries = await ctx.storage.counters.increment(`claim-tries:${attempt.id}`, attempt.expiresAt);
  if (tries > ctx.limits.userCodeAttempts) {
    return notice(429, "Too many tries", "Ask your agent for a new link and code, then try again.");
  }
  const code = (form.get("user_code") ?? "").replace(/\D/g, "");
  if (!safeEqual(await codeHash(attempt.id, code), attempt.codeHash)) {
    return claimForm(ctx, open, person, token!, "That code is not right. Check the code your agent gave you.");
  }

  // The owner's check of a pasted key runs here, after the code, unlike the checks above. It calls
  // the owner's API with whatever was typed, so it waits until the code shows this is the person the
  // agent spoke to, and the lockout caps how many calls one link can cause. The price is that a key
  // that does not work costs one of the tries.
  const connected = await connectKey(ctx, { person, pasted: pastedKey, scopes, request, agent: approvedAgent(registration) });
  if (connected === "rejected") return claimForm(ctx, open, person, token!, KEY_REJECTED);
  if (connected === "limited") return notice(429, "Nothing was approved", KEY_CHECKS_LIMITED);
  if (connected === "unchecked") return notice(500, "Nothing was approved", KEY_NOT_CHECKED);
  if (connected !== "ok") {
    return notice(500, "Nothing was approved", ctx.apiKeys ? KEY_NOT_CONNECTED : KEY_NOT_STORED);
  }
  registration.scopes = scopes;
  await claimFor(ctx, registration, { id: person.id, email: normalizeEmail(person.email)! });
  try {
    await ctx.storage.registrations.save(registration);
  } catch (error) {
    if (!(error instanceof StaleWrite)) throw error;
    // The agent asked for a new code, or registered again, while the person was approving.
    return notice(409, "That did not go through", "Something changed while you were approving. Ask your agent for a new link and code.");
  }
  ctx.emit({ type: "claim.confirmed", registrationId: registration.id, personId: person.id });

  return notice(200, "Agent connected", "You can close this page and go back to your agent.");
}
