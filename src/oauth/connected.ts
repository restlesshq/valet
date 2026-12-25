import type { Context } from "../config.js";
import { BadRequest, readForm } from "../http.js";
import { escapeHtml, notice, page, redirect, signedOut } from "../page.js";
import { cachedOnly, loadAgentIdentity } from "../poppy/agentIdentity.js";
import { endSignInOf, listSignIns, type SignIn } from "./signins.js";

const missing = () => notice(404, "Not found", "This page does not exist.");

const address = (ctx: Context) => `${ctx.issuer}/connected`;

/** The domain an agent's identity was fetched from, and the name it gives itself if that is at hand. */
async function describeAgent(ctx: Context, clientId: string): Promise<{ domain: string; name?: string }> {
  const domain = URL.canParse(clientId) ? new URL(clientId).hostname : clientId;
  try {
    // Only from what is already held. This page is opened by anyone with an account, as often as
    // they like, and must never be a way to make Valet fetch from an agent's host.
    const { clientName } = await loadAgentIdentity(clientId, cachedOnly(ctx.agentFetch));
    return { domain, ...(clientName ? { name: clientName } : {}) };
  } catch {
    return { domain };
  }
}

const day = (date: Date) =>
  date.toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });

async function entry(ctx: Context, signIn: SignIn): Promise<string> {
  const { domain, name } = await describeAgent(ctx, signIn.clientId);
  // As on the consent page: the name is the agent's own word, the domain is what was checked.
  const who = name
    ? `<strong>${escapeHtml(name)}</strong>, an AI agent at <strong>${escapeHtml(domain)}</strong>`
    : `An AI agent at <strong>${escapeHtml(domain)}</strong>`;
  const may = ctx.scopes
    .filter((scope) => signIn.scopes.includes(scope.name))
    .map((scope) => escapeHtml(scope.description))
    .join("<br>");
  return `<li>
<p>${who}</p>
${may ? `<p class="muted">${may}</p>` : ""}
<p class="muted">Stays connected until ${escapeHtml(day(signIn.expiresAt))}, and longer each time it is used.</p>
<form method="post" action="${escapeHtml(address(ctx))}">
<input type="hidden" name="sign_in" value="${escapeHtml(signIn.id)}">
<button class="quiet" type="submit" aria-label="${escapeHtml(`Disconnect ${name ?? domain}`)}">Disconnect</button>
</form>
</li>`;
}

/** GET /connected: the agents the signed-in person has connected, each with a way to end it. */
export async function connectedPage(ctx: Context, request: Request): Promise<Response> {
  // With no sign-in of the owner's there are no accounts, so there is nobody to list them for.
  if (!ctx.identity) return missing();
  const person = await ctx.identity.current(request);
  if (!person) return redirect(ctx.identity.signInUrl(address(ctx)));

  const signIns = await listSignIns(ctx, person.id);
  const rows = (await Promise.all(signIns.map((signIn) => entry(ctx, signIn)))).join("");
  const done = new URL(request.url).searchParams.has("disconnected");
  return page(
    200,
    `Agents connected to your ${ctx.name} account`,
    `${done ? `<p role="status">That agent was disconnected. It can no longer act for you.</p>` : ""}
<p class="muted">You are signed in as ${escapeHtml(person.email ?? person.id)}.</p>
${rows ? `<ul>${rows}</ul>` : "<p>No agents are connected.</p>"}`,
  );
}

/** POST /connected: the person disconnects one agent. Only ever one of their own. */
export async function disconnectAgent(ctx: Context, request: Request): Promise<Response> {
  if (!ctx.identity) return missing();
  // As for an approval: another site must not be able to post this form for the person.
  const site = request.headers.get("sec-fetch-site");
  if (request.headers.get("origin") !== new URL(ctx.issuer).origin || (site && site !== "same-origin")) {
    return notice(403, "This request was refused", "Disconnect an agent from the page that lists them.");
  }

  let form: URLSearchParams;
  try {
    form = await readForm(request);
  } catch (error) {
    if (!(error instanceof BadRequest)) throw error;
    return notice(400, "This request was refused", error.description);
  }
  const person = await ctx.identity.current(request);
  if (!person) return signedOut(ctx.identity.signInUrl(address(ctx)));

  const signIn = form.get("sign_in");
  // The same answer for one that never existed and one that is somebody else's.
  if (!signIn || !(await endSignInOf(ctx, person.id, signIn))) {
    return notice(404, "Nothing was disconnected", "That agent is not connected to your account. It may have been disconnected already.");
  }
  return redirect(`${address(ctx)}?disconnected`);
}
