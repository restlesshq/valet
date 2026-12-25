import { beforeAll, describe, expect, it, vi } from "vitest";

import type { ApiKeys, KeyApproval, KeyCheck } from "../config.js";
import { sha256Base64url } from "../encoding.js";
import { ALICE, ISSUER, RESOURCE, body, keys, setup, testIdentity, type Harness } from "../testing/harness.js";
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
  challenge = await sha256Base64url(VERIFIER);
});

function start(options: Parameters<typeof setup>[0] = {}) {
  const agentFetch = serveAgents(agent, other);
  const t = setup({ identity: testIdentity, agentFetch, ...options });
  clock = t.clock;
  return { ...t, agentFetch };
}
type Started = ReturnType<typeof start>;

const query = (over: Record<string, string> = {}) => ({
  response_type: "code",
  client_id: agent.clientId,
  redirect_uri: agent.redirectUri,
  state: "s1",
  code_challenge: challenge,
  code_challenge_method: "S256",
  scope: "api.read api.write",
  ...over,
});

const signedIn = { "x-test-person": JSON.stringify(ALICE) };

const get = (t: Started, over?: Record<string, string>, headers: Record<string, string> = signedIn) =>
  t.valet.handle(new Request(`${ISSUER}/oauth/authorize?${new URLSearchParams(query(over))}`, { headers }));

function post(t: Started, fields: [string, string][], over?: Record<string, string>, headers: Record<string, string> = {}) {
  const form = new URLSearchParams([...Object.entries(query(over)), ...fields]);
  return t.valet.handle(
    new Request(`${ISSUER}/oauth/authorize`, {
      method: "POST",
      headers: { origin: ISSUER, "sec-fetch-site": "same-origin", ...signedIn, ...headers },
      body: form,
    }),
  );
}

const location = (response: Response) => new URL(response.headers.get("location") ?? "");

/** Approve with the given scopes ticked, and return the code the agent is sent. */
async function approve(t: Started, scopes: string[], over?: Record<string, string>) {
  const response = await post(t, [["action", "allow"], ...scopes.map((name): [string, string] => ["grant_scope", name])], over);
  return location(response).searchParams.get("code")!;
}

const exchange = async (t: Started, code: string, fields: Record<string, string> = {}, as: TestAgent | null = agent) =>
  t.token({
    grant_type: "authorization_code",
    code,
    redirect_uri: agent.redirectUri,
    code_verifier: VERIFIER,
    ...(as ? await as.assertion() : {}),
    ...fields,
  });

const refresh = async (t: Started, refreshToken: string, fields: Record<string, string> = {}, as: TestAgent = agent) =>
  t.token({ grant_type: "refresh_token", refresh_token: refreshToken, ...(await as.assertion()), ...fields });

async function refusal(response: Response, status: number, error: string) {
  expect(response.status).toBe(status);
  expect((await body(response)).error).toBe(error);
}

describe("the consent page", () => {
  it("names the agent, the domain it was fetched from, and each scope it asked for", async () => {
    const t = start();
    const response = await get(t);
    expect(response.status).toBe(200);
    const html = await response.text();
    expect(html).toContain("Example Agent wants to connect to your Example API account");
    expect(html).toContain("<strong>agent.example</strong>");
    expect(html.match(/name="grant_scope"/g)).toHaveLength(2);
    // Viewing starts ticked. Making changes is a box the person has to tick.
    expect(html).toContain('name="grant_scope" value="api.read" checked>');
    expect(html).toContain('name="grant_scope" value="api.write">');
    expect(html).toContain("alice@example.com");
  });

  it("offers only what the agent asked for", async () => {
    const t = start();
    const html = await (await get(t, { scope: "api.read" })).text();
    expect(html.match(/name="grant_scope"/g)).toHaveLength(1);
    expect(html).not.toContain("Change your projects");
  });

  it("does not limit where its form may end, since the agent may redirect on again", async () => {
    // A browser holds every hop after the post to `form-action`, and the agent chooses those hops.
    const t = start();
    const policy = (await get(t)).headers.get("content-security-policy")!;
    expect(policy).not.toContain("form-action");
    expect(policy).toContain("frame-ancestors 'none'");
    expect(policy).toContain("default-src 'none'");
  });

  it("lets Deny be pressed with nothing filled in", async () => {
    const html = await (await get(start())).text();
    expect(html).toContain('name="action" value="deny" formnovalidate>');
  });

  it("sends a signed-out person to sign in, and back to the same request", async () => {
    const t = start();
    const response = await get(t, undefined, {});
    expect(response.status).toBe(303);
    const returnTo = new URL(location(response).searchParams.get("return_to")!);
    expect(returnTo.origin + returnTo.pathname).toBe(`${ISSUER}/oauth/authorize`);
    expect(Object.fromEntries(returnTo.searchParams)).toEqual(query());
  });

  it.each([
    ["no scope", { scope: "" }],
    ["a scope we do not offer", { scope: "api.read orders:write" }],
  ])("sends %s back as invalid_scope, with our issuer", async (_name, over) => {
    const destination = location(await get(start(), over));
    expect(destination.origin + destination.pathname).toBe(agent.redirectUri);
    expect(destination.searchParams.get("error")).toBe("invalid_scope");
    expect(destination.searchParams.get("state")).toBe("s1");
    expect(destination.searchParams.get("iss")).toBe(ISSUER);
  });

  it("sends back a resource we do not serve, a missing challenge and another response type", async () => {
    const t = start();
    const error = async (over: Record<string, string>) => location(await get(t, over)).searchParams.get("error");
    expect(await error({ resource: "https://other.example/api" })).toBe("invalid_target");
    expect(await error({ code_challenge: "" })).toBe("invalid_request");
    expect(await error({ code_challenge_method: "plain" })).toBe("invalid_request");
    expect(await error({ response_type: "token" })).toBe("unsupported_response_type");
  });

  it("refuses a redirect address the agent does not list, without redirecting to it", async () => {
    const response = await get(start(), { redirect_uri: "https://evil.example/callback" });
    expect(response.status).toBe(400);
    expect(response.headers.get("location")).toBeNull();
  });

  it("refuses a client that is not an agent's URL, or is a public client", async () => {
    const t = start();
    expect((await get(t, { client_id: "client_abc" })).status).toBe(400);
    expect(t.agentFetch.calls).toEqual([]);

    const publicAgent = { documents: { ...agent.documents, [agent.clientId]: { ...(agent.documents[agent.clientId] as object), token_endpoint_auth_method: "none" } } };
    const open = start({ agentFetch: serveAgents(publicAgent) });
    expect((await get(open)).status).toBe(400);
  });

  it("keeps what a failed fetch saw off the page, and gives it to the owner", async () => {
    const t = start({
      agentFetch: async () => {
        throw new Error("connect ECONNREFUSED 10.0.0.5:443");
      },
    });
    const response = await get(t);
    expect(response.status).toBe(400);
    expect(await response.text()).not.toContain("ECONNREFUSED");
    expect(t.events).toContainEqual({ type: "agent.refused", where: "authorize", detail: "connect ECONNREFUSED 10.0.0.5:443" });
  });

  it("does not exist when nobody can sign in", async () => {
    const t = start({ identity: undefined });
    expect((await get(t)).status).toBe(404);
    expect((await post(t, [["action", "allow"]])).status).toBe(404);
  });

  it("stops an address that keeps naming agents that do not check out from causing more fetches", async () => {
    const t = start({ clientIp: () => "203.0.113.9" });
    for (let i = 0; i < 40; i++) expect((await get(t)).status).toBe(200);

    for (let i = 0; i < 30; i++) {
      expect((await get(t, { client_id: `https://junk-${i}.example/agent.json` })).status).toBe(400);
    }
    const fetched = t.agentFetch.calls.length;
    expect((await get(t, { client_id: "https://one-more.example/agent.json" })).status).toBe(429);
    expect(t.agentFetch.calls).toHaveLength(fetched);
    // The agent whose documents are already held is still served. Others at that address are not locked out.
    expect((await get(t)).status).toBe(200);
    t.clock.advance(60);
    expect((await get(t, { client_id: "https://one-more.example/agent.json" })).status).toBe(400);
  });
});

describe("the person's decision", () => {
  it("grants only the scopes left ticked, and sends back a code, the state and our issuer", async () => {
    const t = start();
    const response = await post(t, [["action", "allow"], ["grant_scope", "api.read"]]);
    expect(response.status).toBe(303);
    const destination = location(response);
    expect(destination.origin + destination.pathname).toBe(agent.redirectUri);
    expect(destination.searchParams.get("state")).toBe("s1");
    expect(destination.searchParams.get("iss")).toBe(ISSUER);

    const token = await body(await exchange(t, destination.searchParams.get("code")!));
    expect(token.scope).toBe("api.read");
    expect(t.events).toContainEqual({
      type: "signin.approved",
      clientId: agent.clientId,
      personId: "user_alice",
      scopes: ["api.read"],
    });
  });

  it("never grants a scope the agent did not ask for, even if the form ticks it", async () => {
    const t = start();
    const code = await approve(t, ["api.read", "api.write"], { scope: "api.read" });
    expect((await body(await exchange(t, code))).scope).toBe("api.read");
  });

  it.each([
    ["Deny", [["action", "deny"], ["grant_scope", "api.read"]]],
    ["Allow with nothing ticked", [["action", "allow"]]],
  ] as [string, [string, string][]][])("treats %s as a decline, with our issuer", async (_name, fields) => {
    const destination = location(await post(start(), fields));
    expect(destination.searchParams.get("error")).toBe("access_denied");
    expect(destination.searchParams.get("code")).toBeNull();
    expect(destination.searchParams.get("iss")).toBe(ISSUER);
  });

  it("refuses a decision posted from another site", async () => {
    const t = start();
    const allow: [string, string][] = [["action", "allow"], ["grant_scope", "api.read"]];
    expect((await post(t, allow, undefined, { origin: "https://evil.example" })).status).toBe(403);
    expect((await post(t, allow, undefined, { "sec-fetch-site": "same-site" })).status).toBe(403);
    expect((await post(t, allow, undefined, { origin: "null" })).status).toBe(403);
  });

  it("asks a person whose session ended to sign in again, and grants nothing", async () => {
    const t = start();
    const response = await post(t, [["action", "allow"], ["grant_scope", "api.read"]], undefined, { "x-test-person": "" });
    expect(response.status).toBe(401);
    expect(response.headers.get("location")).toBeNull();
  });
});

describe("an API key the owner keeps", () => {
  const KEY = "sk_live_abcd1234";
  /** Settings that record what they were given. */
  function keeper(over: Partial<ApiKeys> = {}) {
    const given: KeyApproval[] = [];
    const apiKeys: ApiKeys = { scopes: ["api.write"], connect: async (approval) => void given.push(approval), ...over };
    return { given, apiKeys };
  }
  const allow = (t: Started, scopes: string[], key?: string) =>
    post(t, [["action", "allow"], ...scopes.map((name): [string, string] => ["grant_scope", name]), ...(key === undefined ? [] : [["api_key", key] as [string, string]])]);

  it("is asked for only when the agent wants a permission that uses it", async () => {
    const t = start({ apiKeys: keeper().apiKeys });
    const asked = await (await get(t)).text();
    expect(asked).toContain('name="api_key"');
    expect(asked).not.toMatch(/name="api_key"[^>]*required/);
    expect(asked).toContain("You can leave this blank");
    expect(await (await get(t, { scope: "api.read" })).text()).not.toContain("api_key");
  });

  it("is handed over with the person and their request, before the agent gets a code", async () => {
    const { given, apiKeys } = keeper();
    const t = start({ apiKeys });
    const response = await allow(t, ["api.write"], ` Bearer ${KEY} `);
    expect(location(response).searchParams.get("code")).toBeTruthy();
    expect(given).toHaveLength(1);
    expect(given[0]).toMatchObject({ person: ALICE, key: KEY });
    expect(given[0]!.agent).toEqual({ standard: "poppy", clientId: agent.clientId, name: "Example Agent" });
    expect(given[0]!.request.headers.get("x-test-person")).toBe(signedIn["x-test-person"]);
    // Valet keeps no copy.
    expect(await t.storage.credentials.find(ALICE.id)).toBeNull();
  });

  it("is not handed over when the permission that uses it was left unticked, or the person denied", async () => {
    const { given, apiKeys } = keeper();
    const t = start({ apiKeys });
    // Nobody is told an agent was connected while the key they pasted went nowhere.
    const unused = await allow(t, ["api.read"], KEY);
    expect(unused.status).toBe(400);
    const html = await unused.text();
    expect(html).toContain("allowed nothing that uses it");
    expect(html).not.toContain(KEY);
    // With the field cleared, the approval goes through as it was ticked.
    expect(location(await allow(t, ["api.read"], "")).searchParams.get("code")).toBeTruthy();
    const denied = await post(t, [["action", "deny"], ["grant_scope", "api.write"], ["api_key", KEY]]);
    expect(location(denied).searchParams.get("error")).toBe("access_denied");
    expect(given).toEqual([]);
  });

  it("is handed over with what was allowed, not what was asked for", async () => {
    const { given, apiKeys } = keeper();
    // The agent asks for both permissions. The person leaves viewing unticked.
    expect(location(await allow(start({ apiKeys }), ["api.write"], KEY)).searchParams.get("code")).toBeTruthy();
    expect(given.map(({ scopes }) => scopes)).toEqual([["api.write"]]);
  });

  it("names an agent that gives no name by its domain", async () => {
    const { given, apiKeys } = keeper();
    const documents = { ...agent.documents, [agent.clientId]: { ...(agent.documents[agent.clientId] as object), client_name: undefined } };
    const t = start({ apiKeys, agentFetch: serveAgents({ documents }) });
    expect(location(await allow(t, ["api.write"], KEY)).searchParams.get("code")).toBeTruthy();
    expect(given[0]!.agent).toEqual({ standard: "poppy", clientId: agent.clientId, name: new URL(agent.clientId).hostname });
  });

  it("may be left blank", async () => {
    const { given, apiKeys } = keeper();
    expect(location(await allow(start({ apiKeys }), ["api.write"], "")).searchParams.get("code")).toBeTruthy();
    expect(given).toEqual([]);
  });

  it("is asked for again when it cannot be a key", async () => {
    const { given, apiKeys } = keeper();
    const response = await allow(start({ apiKeys }), ["api.write"], "sk_live…1234");
    expect(response.status).toBe(400);
    expect(await response.text()).toContain("does not look like an API key");
    expect(given).toEqual([]);
  });

  it("stops the approval when it cannot be connected, and keeps the reason and the key off the page", async () => {
    const { apiKeys } = keeper({ connect: async () => Promise.reject(new Error("vault is down")) });
    const t = start({ apiKeys });
    const response = await allow(t, ["api.write"], KEY);
    expect(response.status).toBe(500);
    expect(response.headers.get("location")).toBeNull();
    const html = await response.text();
    expect(html).toContain("nothing was approved");
    expect(html).not.toMatch(/vault is down|sk_live/);
    expect(String(t.errors[0])).toContain("vault is down");
    expect(t.events.filter((event) => event.type === "signin.approved")).toEqual([]);
  });

  it("shows the end of the one already connected", async () => {
    const t = start({ apiKeys: keeper({ hint: async (person) => (person.id === ALICE.id ? "1234" : null) }).apiKeys });
    expect(await (await get(t)).text()).toContain("A key ending in <strong>1234</strong> is connected");
  });

  it.each([
    ["the whole key", async () => KEY],
    ["an error", async () => Promise.reject(new Error("vault is down"))],
  ])("shows the page, without a hint, when looking for one gives %s", async (_name, hint) => {
    const t = start({ apiKeys: keeper({ hint }).apiKeys });
    const response = await get(t);
    expect(response.status).toBe(200);
    const html = await response.text();
    expect(html).toContain('name="api_key"');
    expect(html).not.toMatch(/sk_live|is connected|vault is down/);
    expect(t.errors).toHaveLength(1);
    expect(String(t.errors[0])).not.toContain(KEY);
  });

  it("can be connected without the person, who is told so", async () => {
    const { given, apiKeys } = keeper({ automatic: "A key named <Agent> is made for you." });
    const t = start({ apiKeys });
    const html = await (await get(t)).text();
    expect(html).toContain("A key named &lt;Agent&gt; is made for you.");
    expect(html).not.toContain("api_key");
    // A key posted anyway is not the one that was promised.
    await allow(t, ["api.write"], KEY);
    expect(given.map(({ key }) => key)).toEqual([null]);
    await allow(t, ["api.read"]);
    expect(given).toHaveLength(1);
  });
});

describe("a pasted API key the owner can check", () => {
  const KEY = "sk_live_abcd1234";
  const UPSTREAM = { url: "https://api.internal.example" };
  const allow = (t: Started, scopes: string[], key?: string) =>
    post(t, [["action", "allow"], ...scopes.map((name): [string, string] => ["grant_scope", name]), ...(key === undefined ? [] : [["api_key", key] as [string, string]])]);
  /** A check that records what it was asked, and passes only the one good key. */
  function checker() {
    const asked: KeyCheck[] = [];
    const verifyKey = async (check: KeyCheck) => (asked.push(check), check.key === KEY);
    return { asked, verifyKey };
  }
  const approved = (t: Started) => t.events.filter((event) => event.type === "signin.approved");

  it("is stored once the check passes, which sees the key as it will be sent", async () => {
    const { asked, verifyKey } = checker();
    const t = start({ upstream: UPSTREAM, verifyKey });
    const response = await allow(t, ["api.read"], ` Bearer ${KEY} `);
    expect(location(response).searchParams.get("code")).toBeTruthy();
    expect(asked).toHaveLength(1);
    expect(asked[0]).toMatchObject({ person: ALICE, key: KEY });
    expect(asked[0]!.request.headers.get("x-test-person")).toBe(signedIn["x-test-person"]);
    expect((await t.storage.credentials.find(ALICE.id))?.hint).toBe("1234");
  });

  it("is asked for again when the check says it does not work, and nothing is approved or stored", async () => {
    const { asked, verifyKey } = checker();
    const t = start({ upstream: UPSTREAM, verifyKey });
    const response = await allow(t, ["api.read"], "sk_live_mistyped");
    expect(response.status).toBe(400);
    expect(response.headers.get("location")).toBeNull();
    const html = await response.text();
    expect(html).toContain("That API key did not work.");
    expect(html).toContain('name="api_key"');
    expect(html).not.toContain("sk_live");
    expect(asked).toHaveLength(1);
    expect(await t.storage.credentials.find(ALICE.id)).toBeNull();
    expect(approved(t)).toEqual([]);
    expect(t.errors).toEqual([]);
  });

  it("checks only so many keys a minute from one address, and approves nothing past that", async () => {
    const { asked, verifyKey } = checker();
    const t = start({ upstream: UPSTREAM, verifyKey, clientIp: () => "203.0.113.9", limits: { keyChecksPerMinutePerIp: 2 } });
    expect((await allow(t, ["api.read"], "sk_live_guess_1")).status).toBe(400);
    expect((await allow(t, ["api.read"], "sk_live_guess_2")).status).toBe(400);
    // Even the right key is not tried, or the limit would only slow a search down.
    const limited = await allow(t, ["api.read"], KEY);
    expect(limited.status).toBe(429);
    expect(await limited.text()).toContain("Too many API keys have been tried");
    expect(asked).toHaveLength(2);
    expect(await t.storage.credentials.find(ALICE.id)).toBeNull();
    expect(approved(t)).toEqual([]);
    t.clock.advance(60);
    expect(location(await allow(t, ["api.read"], KEY)).searchParams.get("code")).toBeTruthy();
  });

  it("still limits checks when it cannot see the caller's address", async () => {
    const { asked, verifyKey } = checker();
    // No clientIp, as behind a proxy nobody told Valet about.
    const t = start({ upstream: UPSTREAM, verifyKey, limits: { keyChecksPerMinute: 2 } });
    expect((await allow(t, ["api.read"], "sk_live_guess_1")).status).toBe(400);
    expect((await allow(t, ["api.read"], "sk_live_guess_2")).status).toBe(400);
    expect((await allow(t, ["api.read"], KEY)).status).toBe(429);
    expect(asked).toHaveLength(2);
    expect(approved(t)).toEqual([]);
  });

  it("gives up on a check that does not answer, and approves nothing", async () => {
    // Only the clock that the wait is measured on. The rest of the request runs as it does.
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      const t = start({ upstream: UPSTREAM, verifyKey: () => new Promise<boolean>(() => undefined) });
      let answered = false;
      const waiting = allow(t, ["api.read"], KEY).finally(() => (answered = true));
      // The wait starts partway through the request, so the clock is moved on until it has run out.
      for (let seconds = 0; !answered && seconds < 60; seconds++) {
        await vi.advanceTimersByTimeAsync(1000);
        await new Promise((resolve) => setImmediate(resolve));
      }
      const response = await waiting;
      expect(response.status).toBe(500);
      expect(await response.text()).toContain("could not be checked");
      expect(t.errors.map(String).join()).toContain("verifyKey did not answer within 10 seconds");
      expect(await t.storage.credentials.find(ALICE.id)).toBeNull();
      expect(approved(t)).toEqual([]);
    } finally {
      vi.useRealTimers();
    }
  });

  it("keeps the key already stored when a new one does not work", async () => {
    const { verifyKey } = checker();
    const t = start({ upstream: UPSTREAM, verifyKey });
    await allow(t, ["api.read"], KEY);
    expect((await allow(t, ["api.read"], "sk_live_mistyped")).status).toBe(400);
    expect((await t.storage.credentials.find(ALICE.id))?.hint).toBe("1234");
  });

  it("stops the approval when the check fails, and keeps the reason and the key off the page", async () => {
    const t = start({ upstream: UPSTREAM, verifyKey: async ({ key }) => Promise.reject(new Error(`api is down for ${key.length}`)) });
    const response = await allow(t, ["api.read"], KEY);
    expect(response.status).toBe(500);
    expect(response.headers.get("location")).toBeNull();
    const html = await response.text();
    expect(html).toContain("could not be checked, so nothing was approved");
    expect(html).not.toMatch(/api is down|sk_live/);
    expect(String(t.errors[0])).toContain("api is down");
    expect(await t.storage.credentials.find(ALICE.id)).toBeNull();
    expect(approved(t)).toEqual([]);
  });

  it("is not checked on Deny, or when the field is left blank to keep the stored key", async () => {
    const { asked, verifyKey } = checker();
    const t = start({ upstream: UPSTREAM, verifyKey });
    const denied = await post(t, [["action", "deny"], ["grant_scope", "api.read"], ["api_key", KEY]]);
    expect(location(denied).searchParams.get("error")).toBe("access_denied");
    // Nothing ticked is a decline too.
    await allow(t, [], KEY);
    // A value that could never be sent is turned away before anyone is asked about it.
    expect((await allow(t, ["api.read"], "sk_live\u20261234")).status).toBe(400);
    expect(asked).toEqual([]);

    await allow(t, ["api.read"], KEY);
    expect(location(await allow(t, ["api.read"], "")).searchParams.get("code")).toBeTruthy();
    expect(location(await allow(t, ["api.read"])).searchParams.get("code")).toBeTruthy();
    expect(asked).toHaveLength(1);
  });

  it("is checked before a key the owner keeps is handed over", async () => {
    const { asked, verifyKey } = checker();
    const given: KeyApproval[] = [];
    const apiKeys: ApiKeys = { scopes: ["api.write"], connect: async (approval) => void given.push(approval) };
    const t = start({ apiKeys, verifyKey });

    const rejected = await allow(t, ["api.write"], "sk_live_mistyped");
    expect(rejected.status).toBe(400);
    expect(await rejected.text()).toContain("That API key did not work.");
    expect(given).toEqual([]);
    expect(approved(t)).toEqual([]);

    expect(location(await allow(t, ["api.write"], KEY)).searchParams.get("code")).toBeTruthy();
    expect(given.map(({ key }) => key)).toEqual([KEY]);
    expect(asked).toHaveLength(2);
  });

  it("is not checked when the owner's key would go unused, was left blank, or the person denied", async () => {
    const { asked, verifyKey } = checker();
    const apiKeys: ApiKeys = { scopes: ["api.write"], connect: async () => {} };
    const t = start({ apiKeys, verifyKey });
    expect((await allow(t, ["api.read"], KEY)).status).toBe(400);
    expect(location(await allow(t, ["api.write"], "")).searchParams.get("code")).toBeTruthy();
    // The agent asked for nothing that uses the key, so no field was offered.
    await post(t, [["action", "allow"], ["grant_scope", "api.read"], ["api_key", KEY]], { scope: "api.read" });
    await post(t, [["action", "deny"], ["grant_scope", "api.write"], ["api_key", KEY]]);
    expect(asked).toEqual([]);
  });

  it("stops the approval, and hands nothing over, when the check of an owner-kept key fails", async () => {
    const given: KeyApproval[] = [];
    const apiKeys: ApiKeys = { scopes: ["api.write"], connect: async (approval) => void given.push(approval) };
    const t = start({ apiKeys, verifyKey: async () => Promise.reject(new Error("api is down")) });
    const response = await allow(t, ["api.write"], KEY);
    expect(response.status).toBe(500);
    expect(await response.text()).not.toMatch(/api is down|sk_live/);
    expect(String(t.errors[0])).toContain("api is down");
    expect(given).toEqual([]);
    expect(approved(t)).toEqual([]);
  });
});

describe("the code exchange", () => {
  it("gives a short-lived token that names the agent and the person, and a refresh token", async () => {
    const t = start();
    const response = await exchange(t, await approve(t, ["api.read", "api.write"]));
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    const token = await body(response);
    expect(token).toMatchObject({ token_type: "Bearer", expires_in: 300, scope: "api.read api.write" });
    expect(token.refresh_token).toEqual(expect.any(String));
    expect(await t.valet.verifyAccessToken(token.access_token)).toMatchObject({
      iss: ISSUER,
      aud: RESOURCE,
      sub: "person:user_alice",
      client_id: agent.clientId,
      valet: { standard: "poppy", client: agent.clientId, person: "user_alice" },
    });
  });

  it("issues the token for the resource the request names", async () => {
    const t = start();
    const token = await body(await exchange(t, await approve(t, ["api.read"]), { resource: ISSUER }));
    expect((await t.valet.verifyAccessToken(token.access_token))?.aud).toBe(ISSUER);
  });

  it("needs the agent's own assertion, though its client_id is public", async () => {
    const t = start();
    const code = await approve(t, ["api.read"]);
    await refusal(await exchange(t, code, { client_id: agent.clientId }, null), 401, "invalid_client");
    await refusal(await exchange(t, code, {}, other), 400, "invalid_grant");
  });

  it("answers a failed assertion with 401 invalid_client, and tells the owner why", async () => {
    const t = start();
    const code = await approve(t, ["api.read"]);
    const junk = { client_assertion_type: "x", client_assertion: "junk" };
    await refusal(await exchange(t, code, junk, null), 401, "invalid_client");
    await refusal(await exchange(t, code, { client_id: other.clientId }), 401, "invalid_client");
    const forged = await other.assertion({ iss: agent.clientId, sub: agent.clientId });
    await refusal(await exchange(t, code, forged, null), 401, "invalid_client");
    expect(t.events.filter((event) => event.type === "agent.refused")).toHaveLength(2);
    // None of that spent the code.
    expect((await exchange(t, code)).status).toBe(200);
  });

  it("stops an address that keeps sending assertions that fail, and still serves a working agent there", async () => {
    const t = start({ clientIp: () => "203.0.113.9" });
    for (let i = 0; i < 40; i++) expect((await exchange(t, await approve(t, ["api.read"]))).status).toBe(200);

    // Thrown out on sight, this costs no fetch and is not held against the address.
    const junk = { client_assertion_type: "x", client_assertion: "junk" };
    for (let i = 0; i < 40; i++) await refusal(await exchange(t, "c", junk, null), 401, "invalid_client");
    expect((await exchange(t, await approve(t, ["api.read"]))).status).toBe(200);

    // These look right until the agent's documents are fetched, and there are none.
    const stranger = async (n: number) => {
      const made = await makeTestAgent({ host: `stranger-${n}.example`, audience: ISSUER, now: () => clock.seconds() });
      return made.assertion();
    };
    for (let i = 0; i < 30; i++) await refusal(await exchange(t, "c", await stranger(i), null), 401, "invalid_client");
    await refusal(await exchange(t, "c", await stranger(99), null), 429, "rate_limited");
    expect((await exchange(t, await approve(t, ["api.read"]))).status).toBe(200);
  });

  it("takes each client assertion once", async () => {
    const t = start();
    const assertion = await agent.assertion();
    expect((await exchange(t, await approve(t, ["api.read"]), assertion, null)).status).toBe(200);
    await refusal(await exchange(t, await approve(t, ["api.read"]), assertion, null), 401, "invalid_client");
  });

  it("redeems a code once, and not after it expires", async () => {
    const t = start();
    const code = await approve(t, ["api.read"]);
    expect((await exchange(t, code)).status).toBe(200);
    await refusal(await exchange(t, code), 400, "invalid_grant");

    const late = await approve(t, ["api.read"]);
    t.clock.advance(61);
    await refusal(await exchange(t, late), 400, "invalid_grant");
  });

  it("checks the redirect address and the PKCE verifier", async () => {
    const t = start();
    const wrongRedirect = await exchange(t, await approve(t, ["api.read"]), { redirect_uri: "https://agent.example/other" });
    await refusal(wrongRedirect, 400, "invalid_grant");
    const wrongVerifier = await exchange(t, await approve(t, ["api.read"]), { code_verifier: "x".repeat(50) });
    await refusal(wrongVerifier, 400, "invalid_grant");
    await refusal(await exchange(t, ""), 400, "invalid_request");
  });

  it("refuses a resource we do not serve without spending the code", async () => {
    const t = start();
    const code = await approve(t, ["api.read"]);
    await refusal(await exchange(t, code, { resource: "https://other.example/api" }), 400, "invalid_target");
    expect((await exchange(t, code)).status).toBe(200);
  });
});

describe("refreshing", () => {
  const signIn = async (t: Started, scopes = ["api.read", "api.write"], over?: Record<string, string>) =>
    (await body(await exchange(t, await approve(t, scopes, over), over?.resource ? { resource: over.resource } : {})))
      .refresh_token as string;

  it("replaces the refresh token each time it is used", async () => {
    const t = start();
    const first = await signIn(t);
    const response = await refresh(t, first);
    expect(response.status).toBe(200);
    const next = await body(response);
    expect(next.refresh_token).not.toBe(first);
    expect((await refresh(t, next.refresh_token)).status).toBe(200);
  });

  it("ends the whole sign-in when a used refresh token comes back", async () => {
    const t = start();
    const first = await signIn(t);
    const next = await body(await refresh(t, first));
    // Two parties now hold this sign-in, and there is no telling which is the agent.
    await refusal(await refresh(t, first), 400, "invalid_grant");
    await refusal(await refresh(t, next.refresh_token), 400, "invalid_grant");
    // A token nobody ever issued is just wrong, and ends nothing.
    const other = await signIn(t);
    await refusal(await refresh(t, `${other.split("~")[0]}~made-up`), 400, "invalid_grant");
    expect((await refresh(t, other)).status).toBe(200);
  });

  it("ends what a code bought if the code is shown a second time", async () => {
    const t = start();
    const code = await approve(t, ["api.read"]);
    const tokens = await body(await exchange(t, code));
    await refusal(await exchange(t, code), 400, "invalid_grant");
    await refusal(await refresh(t, tokens.refresh_token), 400, "invalid_grant");
  });

  it("does not cost the agent its sign-in when signing fails", async () => {
    const t = start();
    const token = await signIn(t);
    // The signing service is briefly down, as a throttled key service would be.
    const signJwt = keys.signJwt;
    keys.signJwt = async () => {
      throw new Error("ThrottlingException");
    };
    const failed = await refresh(t, token);
    keys.signJwt = signJwt;
    expect(failed.status).toBe(500);
    // The same refresh token still works, because it was not spent before the new pass was signed.
    expect((await refresh(t, token)).status).toBe(200);
  });

  it("narrows one access token and keeps the full grant on the new refresh token", async () => {
    const t = start();
    const narrowed = await body(await refresh(t, await signIn(t), { scope: "api.read" }));
    expect(narrowed.scope).toBe("api.read");
    expect((await t.valet.verifyAccessToken(narrowed.access_token))?.scope).toBe("api.read");
    expect((await body(await refresh(t, narrowed.refresh_token))).scope).toBe("api.read api.write");
  });

  it("never widens, and a refused request does not cost the agent its sign-in", async () => {
    const t = start();
    const token = await signIn(t, ["api.read"]);
    await refusal(await refresh(t, token, { scope: "api.read api.write" }), 400, "invalid_scope");
    await refusal(await refresh(t, token, { resource: "https://other.example/api" }), 400, "invalid_target");
    expect((await refresh(t, token)).status).toBe(200);
  });

  it("keeps a sign-in that named one resource to that resource", async () => {
    const t = start();
    const token = await signIn(t, ["api.read"], { resource: ISSUER });
    await refusal(await refresh(t, token, { resource: RESOURCE }), 400, "invalid_target");
    // Naming none asks for the default token, which for this sign-in is the one resource it named.
    const kept = await body(await refresh(t, token));
    expect((await t.valet.verifyAccessToken(kept.access_token))?.aud).toBe(ISSUER);
  });

  it("belongs to the agent that signed in", async () => {
    const t = start();
    const token = await signIn(t);
    await refusal(await refresh(t, token, {}, other), 400, "invalid_grant");
  });

  it("ends after thirty days without use", async () => {
    const t = start();
    const token = await signIn(t);
    t.clock.advance(29 * DAY);
    const used = await body(await refresh(t, token));
    t.clock.advance(29 * DAY);
    const again = await body(await refresh(t, used.refresh_token));
    t.clock.advance(31 * DAY);
    await refusal(await refresh(t, again.refresh_token), 400, "invalid_grant");
  });
});

describe("signing out everywhere", () => {
  const signIn = async (t: Started) => (await body(await exchange(t, await approve(t, ["api.read"])))).refresh_token as string;

  it("ends every sign-in of a person, and lets them sign in again", async () => {
    const t = start();
    const [one, two] = [await signIn(t), await signIn(t)];
    await t.valet.signOut({ person: "user_alice" });
    await refusal(await refresh(t, one), 400, "invalid_grant");
    await refusal(await refresh(t, two), 400, "invalid_grant");
    expect((await refresh(t, await signIn(t))).status).toBe(200);
  });

  it("stops the passes already issued, and the public check says so too", async () => {
    const t = start();
    const tokens = await body(await exchange(t, await approve(t, ["api.read"])));
    expect(await t.valet.verifyAccessToken(tokens.access_token)).not.toBeNull();
    await t.valet.signOut({ person: "user_alice" });
    expect(await t.valet.verifyAccessToken(tokens.access_token)).toBeNull();
  });

  it("refuses a pass from before sign-outs were tracked, without failing", async () => {
    const t = start();
    // As an older version signed it: no sign-in and no generation to check a sign-out against.
    const now = t.clock.seconds();
    const old = await keys.signJwt(
      {
        iss: ISSUER,
        aud: RESOURCE,
        sub: "person:user_alice",
        client_id: agent.clientId,
        scope: "api.read",
        iat: now,
        exp: now + 300,
        jti: "old-1",
        valet: { standard: "poppy", client: agent.clientId, person: "user_alice" },
      },
      { typ: "at+jwt" },
    );
    expect(await t.valet.verifyAccessToken(old)).toBeNull();
    const session = await agent.sessionJwt({ method: "GET", url: `${ISSUER}/api/projects`, accessToken: old });
    const call = await t.valet.handle(
      new Request(`${ISSUER}/api/projects`, { headers: { authorization: `Bearer ${old}`, "poppy-session": session, "poppy-version": "1.0" } }),
    );
    expect(call.status).not.toBe(500);
  });

  it("makes the public check refuse a pass whose agent has signed out", async () => {
    const t = start();
    const tokens = await body(await exchange(t, await approve(t, ["api.read"])));
    await t.valet.handle(
      new Request(`${ISSUER}/oauth/revoke`, { method: "POST", body: new URLSearchParams({ token: tokens.refresh_token, ...(await agent.assertion()) }) }),
    );
    expect(await t.valet.verifyAccessToken(tokens.access_token)).toBeNull();
  });

  it("ends every sign-in of an agent, such as one whose key leaked", async () => {
    const t = start();
    const token = await signIn(t);
    await t.valet.signOut({ client: other.clientId });
    expect((await refresh(t, token)).status).toBe(200);
    const next = await signIn(t);
    await t.valet.signOut({ client: agent.clientId });
    await refusal(await refresh(t, next), 400, "invalid_grant");
  });

  it("fails loudly when told to sign out nobody", async () => {
    const t = start();
    const missing = undefined as unknown as string;
    await expect(t.valet.signOut({})).rejects.toThrow(/needs the ID/);
    await expect(t.valet.signOut({ person: missing })).rejects.toThrow(/needs the ID/);
    await expect(t.valet.signOut({ person: "" })).rejects.toThrow(/needs the ID/);
  });

  it("stops a code approved before the sign-out from being redeemed after it", async () => {
    const t = start();
    const code = await approve(t, ["api.read"]);
    await t.valet.signOut({ person: "user_alice" });
    await refusal(await exchange(t, code), 400, "invalid_grant");
  });
});

describe("revocation", () => {
  const revoke = async (t: Started, token: string, as: TestAgent | null = agent, fields: Record<string, string> = {}) =>
    t.valet.handle(
      new Request(`${ISSUER}/oauth/revoke`, {
        method: "POST",
        body: new URLSearchParams({ token, ...(as ? await as.assertion() : {}), ...fields }),
      }),
    );
  const signIn = async (t: Started) =>
    (await body(await exchange(t, await approve(t, ["api.read"])))).refresh_token as string;

  it("ends an agent's sign-in for its own assertion", async () => {
    const t = start();
    const token = await signIn(t);
    const response = await revoke(t, token);
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("");
    await refusal(await refresh(t, token), 400, "invalid_grant");
  });

  it("leaves a token alone for another agent, and still answers 200", async () => {
    const t = start();
    const token = await signIn(t);
    expect((await revoke(t, token, other)).status).toBe(200);
    expect((await revoke(t, "made-up")).status).toBe(200);
    expect((await refresh(t, token)).status).toBe(200);
  });

  it("needs the agent's assertion", async () => {
    const t = start();
    const token = await signIn(t);
    await refusal(await revoke(t, token, null, { client_id: agent.clientId }), 401, "invalid_client");
    await refusal(await revoke(t, ""), 400, "invalid_request");
    expect((await refresh(t, token)).status).toBe(200);
  });

  it("ends one pass for the agent it was issued to, and leaves the sign-in standing", async () => {
    const t = start();
    const tokens = await body(await exchange(t, await approve(t, ["api.read"])));
    expect((await revoke(t, tokens.access_token)).status).toBe(200);
    expect(await t.valet.verifyAccessToken(tokens.access_token)).toBeNull();

    const next = await refresh(t, tokens.refresh_token);
    expect(next.status).toBe(200);
    expect(await t.valet.verifyAccessToken((await body(next)).access_token)).not.toBeNull();
  });

  it("will not end a Personal Agent's pass for another agent, or for nobody", async () => {
    const t = start();
    const tokens = await body(await exchange(t, await approve(t, ["api.read"])));
    expect((await revoke(t, tokens.access_token, other)).status).toBe(200);
    await refusal(await revoke(t, tokens.access_token, null), 401, "invalid_client");
    expect(await t.valet.verifyAccessToken(tokens.access_token)).not.toBeNull();
  });
});
