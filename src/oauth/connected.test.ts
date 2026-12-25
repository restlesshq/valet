import { beforeAll, describe, expect, it } from "vitest";

import { sha256Base64url } from "../encoding.js";
import type { FetchAgentJson } from "../poppy/agentIdentity.js";
import { ALICE, ISSUER, MALLORY, body, setup, testIdentity, type Harness } from "../testing/harness.js";
import { makeTestAgent, serveAgents, type TestAgent } from "../testing/testAgent.js";

const VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const DAY = 24 * 3600;

let agent: TestAgent;
let other: TestAgent;
let challenge: string;
// The agents sign with the harness clock of whichever test is running.
let clock: Harness["clock"];

beforeAll(async () => {
  agent = await makeTestAgent({ audience: ISSUER, now: () => clock.seconds() });
  other = await makeTestAgent({ host: "other.example", audience: ISSUER, now: () => clock.seconds() });
  (other.documents[other.clientId] as Record<string, unknown>).client_name = `<script>alert("x")</script>`;
  challenge = await sha256Base64url(VERIFIER);
});

function start(options: Parameters<typeof setup>[0] = {}) {
  const agentFetch = serveAgents(agent, other);
  const t = setup({ identity: testIdentity, agentFetch, ...options });
  clock = t.clock;
  return { ...t, agentFetch };
}
type Started = ReturnType<typeof start>;

const as = (person: typeof ALICE) => ({ "x-test-person": JSON.stringify(person) });

/** Approve the agent as the person, redeem the code, and return what the agent was given. */
async function connect(t: Started, { who = agent, person = ALICE, scopes = ["api.read"] } = {}) {
  const form = new URLSearchParams({
    response_type: "code",
    client_id: who.clientId,
    redirect_uri: who.redirectUri,
    state: "s1",
    code_challenge: challenge,
    code_challenge_method: "S256",
    scope: "api.read api.write",
    action: "allow",
  });
  for (const name of scopes) form.append("grant_scope", name);
  const approved = await t.valet.handle(
    new Request(`${ISSUER}/oauth/authorize`, { method: "POST", headers: { origin: ISSUER, "sec-fetch-site": "same-origin", ...as(person) }, body: form }),
  );
  const code = new URL(approved.headers.get("location")!).searchParams.get("code")!;
  const issued = await t.token({
    grant_type: "authorization_code",
    code,
    redirect_uri: who.redirectUri,
    code_verifier: VERIFIER,
    ...(await who.assertion()),
  });
  return (await body(issued)) as { access_token: string; refresh_token: string };
}

const refresh = async (t: Started, token: string, who: TestAgent = agent) =>
  t.token({ grant_type: "refresh_token", refresh_token: token, ...(await who.assertion()) });

const view = (t: Started, person: typeof ALICE | null = ALICE, query = "") =>
  t.valet.handle(new Request(`${ISSUER}/connected${query}`, { headers: person ? as(person) : {} }));

function disconnect(t: Started, signIn: string | null, person: typeof ALICE | null = ALICE, headers: Record<string, string> = {}) {
  const all: Record<string, string> = { origin: ISSUER, "sec-fetch-site": "same-origin", ...(person ? as(person) : {}), ...headers };
  for (const [name, value] of Object.entries(all)) if (value === "") delete all[name];
  return t.valet.handle(
    new Request(`${ISSUER}/connected`, { method: "POST", headers: all, body: new URLSearchParams(signIn === null ? {} : { sign_in: signIn }) }),
  );
}

const idOf = async (t: Started, person = ALICE) => (await t.valet.signIns({ person: person.id }))[0]!.id;

describe("listing what a person has connected", () => {
  it("names each agent, what it may do, an ID for the sign-in and when it ends", async () => {
    const t = start();
    expect(await t.valet.signIns({ person: ALICE.id })).toEqual([]);
    await connect(t, { scopes: ["api.read", "api.write"] });
    await connect(t, { who: other });

    const signIns = await t.valet.signIns({ person: ALICE.id });
    expect(signIns).toEqual([
      { id: expect.any(String), clientId: agent.clientId, scopes: ["api.read", "api.write"], expiresAt: new Date(t.clock.ms + 30 * DAY * 1000) },
      { id: expect.any(String), clientId: other.clientId, scopes: ["api.read"], expiresAt: new Date(t.clock.ms + 30 * DAY * 1000) },
    ]);
    expect(signIns[0]!.id).not.toBe(signIns[1]!.id);
  });

  it("lists a sign-in once however often the agent refreshes, under the same ID", async () => {
    const t = start();
    const first = await connect(t);
    const id = await idOf(t);
    t.clock.advance(DAY);
    const second = await body(await refresh(t, first.refresh_token));
    await refresh(t, second.refresh_token);
    expect(await t.valet.signIns({ person: ALICE.id })).toEqual([
      { id, clientId: agent.clientId, scopes: ["api.read"], expiresAt: new Date(t.clock.ms + 30 * DAY * 1000) },
    ]);
  });

  it("lists two approvals of one agent as two sign-ins", async () => {
    const t = start();
    await connect(t);
    await connect(t);
    const signIns = await t.valet.signIns({ person: ALICE.id });
    expect(signIns.map((signIn) => signIn.clientId)).toEqual([agent.clientId, agent.clientId]);
    expect(new Set(signIns.map((signIn) => signIn.id)).size).toBe(2);
  });

  it("lists nothing of another person's", async () => {
    const t = start();
    await connect(t, { person: MALLORY });
    expect(await t.valet.signIns({ person: ALICE.id })).toEqual([]);
    expect(await t.valet.signIns({ person: MALLORY.id })).toHaveLength(1);
  });

  it("stops listing a sign-in that expired, that the agent ended, or that a sign-out everywhere ended", async () => {
    const t = start();
    await connect(t);
    t.clock.advance(31 * DAY);
    expect(await t.valet.signIns({ person: ALICE.id })).toEqual([]);

    const tokens = await connect(t);
    expect(await t.valet.signIns({ person: ALICE.id })).toHaveLength(1);
    await t.valet.handle(
      new Request(`${ISSUER}/oauth/revoke`, { method: "POST", body: new URLSearchParams({ token: tokens.refresh_token, ...(await agent.assertion()) }) }),
    );
    expect(await t.valet.signIns({ person: ALICE.id })).toEqual([]);

    await connect(t);
    await connect(t, { who: other });
    await t.valet.signOut({ client: other.clientId });
    expect((await t.valet.signIns({ person: ALICE.id })).map((signIn) => signIn.clientId)).toEqual([agent.clientId]);
    await t.valet.signOut({ person: ALICE.id });
    expect(await t.valet.signIns({ person: ALICE.id })).toEqual([]);
  });

  it("stops listing a sign-in that ended because its refresh token was used twice", async () => {
    const t = start();
    const tokens = await connect(t);
    await refresh(t, tokens.refresh_token);
    await refresh(t, tokens.refresh_token);
    expect(await t.valet.signIns({ person: ALICE.id })).toEqual([]);
  });

  it("refuses to be called with no person, instead of answering that nothing is connected", async () => {
    const t = start();
    const missing = (ALICE as unknown as Record<string, string>).userId;
    await expect(t.valet.signIns({ person: missing as never })).rejects.toThrow(/needs the ID of a person/);
    await expect(t.valet.signIns({ person: "" })).rejects.toThrow(/needs the ID of a person/);
    await expect(t.valet.signIns(undefined as never)).rejects.toThrow(/needs the ID of a person/);
  });

  it("lists nothing made under another issuer that shares the storage", async () => {
    const t = start();
    await connect(t);
    const elsewhere = setup({ identity: testIdentity, storage: t.storage, issuer: "https://other-valet.example" });
    expect(await elsewhere.valet.signIns({ person: ALICE.id })).toEqual([]);
    expect(await elsewhere.valet.endSignIn({ person: ALICE.id, signIn: await idOf(t) })).toBe(false);
    expect(await t.valet.signIns({ person: ALICE.id })).toHaveLength(1);
  });
});

describe("ending one sign-in", () => {
  it("stops that agent's refresh token and its pass, and leaves the person's other agents alone", async () => {
    const t = start();
    const mine = await connect(t);
    const kept = await connect(t, { who: other });
    const [first, second] = await t.valet.signIns({ person: ALICE.id });
    expect(await t.valet.verifyAccessToken(mine.access_token)).not.toBeNull();

    expect(await t.valet.endSignIn({ person: ALICE.id, signIn: first!.id })).toBe(true);
    expect(await t.valet.verifyAccessToken(mine.access_token)).toBeNull();
    const refused = await refresh(t, mine.refresh_token);
    expect(refused.status).toBe(400);
    expect((await body(refused)).error).toBe("invalid_grant");
    expect(await t.valet.signIns({ person: ALICE.id })).toEqual([second]);

    expect(await t.valet.verifyAccessToken(kept.access_token)).not.toBeNull();
    expect((await refresh(t, kept.refresh_token, other)).status).toBe(200);
    expect(t.events).toContainEqual({ type: "signin.ended", clientId: agent.clientId, personId: ALICE.id });
    expect(t.errors).toEqual([]);
  });

  it("lets the agent be connected again afterwards", async () => {
    const t = start();
    await connect(t);
    await t.valet.endSignIn({ person: ALICE.id, signIn: await idOf(t) });
    const again = await connect(t);
    expect((await refresh(t, again.refresh_token)).status).toBe(200);
    expect(await t.valet.signIns({ person: ALICE.id })).toHaveLength(1);
  });

  it("ends nothing when the sign-in is another person's, is unknown, or has ended already", async () => {
    const t = start();
    const tokens = await connect(t);
    const id = await idOf(t);
    expect(await t.valet.endSignIn({ person: MALLORY.id, signIn: id })).toBe(false);
    expect(await t.valet.endSignIn({ person: ALICE.id, signIn: "no-such-sign-in" })).toBe(false);
    expect(await t.valet.verifyAccessToken(tokens.access_token)).not.toBeNull();
    expect(t.events.some((event) => event.type === "signin.ended")).toBe(false);

    expect(await t.valet.endSignIn({ person: ALICE.id, signIn: id })).toBe(true);
    expect(await t.valet.endSignIn({ person: ALICE.id, signIn: id })).toBe(false);
  });

  it("refuses to be called with an ID missing, instead of looking as if it worked", async () => {
    const t = start();
    await connect(t);
    const id = await idOf(t);
    const missing = (ALICE as unknown as Record<string, string>).userId as never;
    await expect(t.valet.endSignIn({ person: missing, signIn: id })).rejects.toThrow(/needs the ID of a person/);
    await expect(t.valet.endSignIn({ person: ALICE.id, signIn: missing })).rejects.toThrow(/needs the ID of a sign-in/);
    await expect(t.valet.endSignIn({ person: ALICE.id, signIn: "" })).rejects.toThrow(/needs the ID of a sign-in/);
    expect(await t.valet.signIns({ person: ALICE.id })).toHaveLength(1);
  });
});

describe("the page of connected agents", () => {
  it("shows each agent's name and domain, what it may do, and a way to disconnect it", async () => {
    const t = start();
    await connect(t, { scopes: ["api.read", "api.write"] });
    const id = await idOf(t);
    const response = await view(t);
    expect(response.status).toBe(200);
    const html = await response.text();
    expect(html).toContain("Agents connected to your Example API account");
    expect(html).toContain("<strong>Example Agent</strong>, an AI agent at <strong>agent.example</strong>");
    expect(html).toContain("View your projects<br>Change your projects");
    expect(html).toContain("Stays connected until 18 January 2027");
    expect(html).toContain(`<form method="post" action="${ISSUER}/connected">`);
    expect(html).toContain(`<input type="hidden" name="sign_in" value="${id}">`);
    expect(html).toContain('aria-label="Disconnect Example Agent">Disconnect</button>');
    expect(html).toContain("alice@example.com");
    // No arrow glyphs, which fonts draw differently.
    expect(html).not.toMatch(/[\u2190-\u21ff\u27f0-\u27ff\u2900-\u297f]/);
    // Its form posts back here and nowhere else.
    expect(response.headers.get("content-security-policy")).toContain("form-action 'self'");
    expect(response.headers.get("cache-control")).toBe("no-store");
  });

  it("shows only the permissions the person allowed", async () => {
    const t = start();
    await connect(t);
    const html = await (await view(t)).text();
    expect(html).toContain("View your projects");
    expect(html).not.toContain("Change your projects");
  });

  it("says so when nothing is connected, and shows nobody another person's agents", async () => {
    const t = start();
    await connect(t, { person: MALLORY });
    const html = await (await view(t)).text();
    expect(html).toContain("No agents are connected.");
    expect(html).not.toContain("agent.example");
    expect(html).not.toContain('name="sign_in"');
  });

  it("escapes the name an agent gives itself", async () => {
    const t = start();
    await connect(t, { who: other });
    const html = await (await view(t)).text();
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;</strong>, an AI agent at <strong>other.example</strong>");
    expect(html).toContain('aria-label="Disconnect &lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;"');
  });

  it("never fetches an agent's documents, and shows the domain alone when the name is not at hand", async () => {
    const served = serveAgents(agent, other);
    // As on a server that has just started: it holds no agent's documents.
    let holding = true;
    const agentFetch: FetchAgentJson = (url, options) =>
      options?.cachedOnly && !holding ? Promise.reject(new Error("not fetched")) : served(url, options);
    const t = start({ agentFetch });
    await connect(t);
    const before = served.calls.length;

    const held = await (await view(t)).text();
    expect(held).toContain("<strong>Example Agent</strong>, an AI agent at <strong>agent.example</strong>");
    holding = false;
    const html = await (await view(t)).text();
    expect(html).toContain("<p>An AI agent at <strong>agent.example</strong></p>");
    expect(html).not.toContain("Example Agent");
    expect(html).toContain('aria-label="Disconnect agent.example"');
    expect(served.calls.length).toBe(before);
    expect(t.errors).toEqual([]);
  });

  it("sends a signed-out person to sign in, and back to this page", async () => {
    const t = start();
    const response = await view(t, null);
    expect(response.status).toBe(303);
    const destination = new URL(response.headers.get("location")!);
    expect(destination.origin).toBe("https://login.example");
    expect(destination.searchParams.get("return_to")).toBe(`${ISSUER}/connected`);
  });

  it("does not exist when the pasted key is the sign-in, since there are no accounts", async () => {
    const t = start({ identity: undefined, upstream: { url: "https://api.internal.example" } });
    expect((await view(t)).status).toBe(404);
    expect((await disconnect(t, "anything")).status).toBe(404);
  });

  it("is served under the path Valet is mounted at", async () => {
    const issuer = "https://example.com/valet";
    const t = start({ issuer });
    const response = await t.valet.handle(new Request(`${issuer}/connected`));
    expect(new URL(response.headers.get("location")!).searchParams.get("return_to")).toBe(`${issuer}/connected`);
  });
});

describe("disconnecting an agent from the page", () => {
  it("ends that sign-in: the refresh token and the pass stop working, and the page no longer lists it", async () => {
    const t = start();
    const tokens = await connect(t);
    const kept = await connect(t, { who: other });
    const response = await disconnect(t, await idOf(t));
    expect(response.status).toBe(303);
    expect(response.headers.get("location")).toBe(`${ISSUER}/connected?disconnected`);

    expect(await t.valet.verifyAccessToken(tokens.access_token)).toBeNull();
    expect((await refresh(t, tokens.refresh_token)).status).toBe(400);
    expect(await t.valet.verifyAccessToken(kept.access_token)).not.toBeNull();
    expect((await refresh(t, kept.refresh_token, other)).status).toBe(200);

    const html = await (await view(t, ALICE, "?disconnected")).text();
    expect(html).toContain("That agent was disconnected.");
    expect(html).not.toContain("<strong>agent.example</strong>");
    expect(html).toContain("<strong>other.example</strong>");
    expect(t.events).toContainEqual({ type: "signin.ended", clientId: agent.clientId, personId: ALICE.id });
  });

  it("will not disconnect another person's agent", async () => {
    const t = start();
    const tokens = await connect(t);
    const response = await disconnect(t, await idOf(t), MALLORY);
    expect(response.status).toBe(404);
    expect(await response.text()).toContain("Nothing was disconnected");
    expect(await t.valet.verifyAccessToken(tokens.access_token)).not.toBeNull();
    expect((await refresh(t, tokens.refresh_token)).status).toBe(200);
    expect(await t.valet.signIns({ person: ALICE.id })).toHaveLength(1);
  });

  it.each([
    ["from another site", { origin: "https://evil.example" }],
    ["with no origin", { origin: "" }],
    ["that the browser says came from another site", { "sec-fetch-site": "cross-site" }],
    ["that the browser says came from a sibling site", { "sec-fetch-site": "same-site" }],
  ])("refuses a post %s, and disconnects nothing", async (_name, headers) => {
    const t = start();
    const tokens = await connect(t);
    const response = await disconnect(t, await idOf(t), ALICE, headers);
    expect(response.status).toBe(403);
    expect(await t.valet.verifyAccessToken(tokens.access_token)).not.toBeNull();
    expect(await t.valet.signIns({ person: ALICE.id })).toHaveLength(1);
  });

  it("asks a person whose session ended to sign in again, and disconnects nothing", async () => {
    const t = start();
    const tokens = await connect(t);
    const response = await disconnect(t, await idOf(t), null);
    expect(response.status).toBe(401);
    expect(await response.text()).toContain(`return_to=${encodeURIComponent(`${ISSUER}/connected`)}`);
    expect(await t.valet.verifyAccessToken(tokens.access_token)).not.toBeNull();
  });

  it("says nothing was disconnected for a sign-in that is unknown, missing or already ended", async () => {
    const t = start();
    await connect(t);
    const id = await idOf(t);
    expect((await disconnect(t, "no-such-sign-in")).status).toBe(404);
    expect((await disconnect(t, null)).status).toBe(404);
    expect((await disconnect(t, id)).status).toBe(303);
    expect((await disconnect(t, id)).status).toBe(404);
    expect(t.errors).toEqual([]);
  });

  it("refuses a body that is not a form, or names the sign-in twice", async () => {
    const t = start();
    await connect(t);
    const id = await idOf(t);
    const headers = { origin: ISSUER, ...as(ALICE) };
    const json = await t.valet.handle(
      new Request(`${ISSUER}/connected`, { method: "POST", headers: { ...headers, "content-type": "application/json" }, body: JSON.stringify({ sign_in: id }) }),
    );
    expect(json.status).toBe(400);
    const twice = await t.valet.handle(
      new Request(`${ISSUER}/connected`, { method: "POST", headers, body: new URLSearchParams([["sign_in", "x"], ["sign_in", id]]) }),
    );
    expect(twice.status).toBe(400);
    expect(await t.valet.signIns({ person: ALICE.id })).toHaveLength(1);
  });
});
