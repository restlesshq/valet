import { beforeAll, describe, expect, it } from "vitest";

import type { Limits } from "../config.js";
import { sha256Base64url } from "../encoding.js";
import type { Person } from "../identity.js";
import {
  ALICE,
  CLAIM_GRANT,
  ISSUER,
  JWT_BEARER,
  MALLORY,
  body,
  makeSigner,
  setup,
  testIdentity,
  type Signer,
} from "../testing/harness.js";
import { makeTestAgent, serveAgents, type TestAgent } from "../testing/testAgent.js";

const PLATFORM = "https://acme.agents.platform.example";
const VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

let acme: Signer;
let agent: TestAgent;
let other: TestAgent;
let clock: ReturnType<typeof setup>["clock"];

beforeAll(async () => {
  acme = await makeSigner(PLATFORM);
  agent = await makeTestAgent({ audience: ISSUER, now: () => clock.seconds() });
  other = await makeTestAgent({ host: "other-agent.example", audience: ISSUER, now: () => clock.seconds() });
});

function start(limits: Partial<Limits> | undefined, respond: () => Response = () => Response.json({ ok: true })) {
  const calls: string[] = [];
  const t = setup({
    upstream: { url: "https://api.internal.example/v1" },
    upstreamFetch: (async (_input: RequestInfo | URL, init: RequestInit = {}) => {
      calls.push(init.method ?? "GET");
      return respond();
    }) as typeof fetch,
    platforms: [{ id: "acme", issuer: PLATFORM, keys: { jwks: acme.jwks }, scopes: ["api.read", "api.write"] }],
    agentFetch: serveAgents(agent, other),
    identity: testIdentity,
    anonymous: { scopes: ["api.read"] },
    credential: async () => "sk_owner_key",
    ...(limits ? { limits } : {}),
  });
  clock = t.clock;

  // Every counter Valet touches, by the key it is kept under.
  const counted: string[] = [];
  const increment = t.storage.counters.increment.bind(t.storage.counters);
  t.storage.counters.increment = async (key, expiresAt) => {
    counted.push(key);
    return increment(key, expiresAt);
  };

  const call = (method: string, path: string, token?: string, headers: Record<string, string> = {}) =>
    t.valet.handle(
      new Request(`${ISSUER}/api${path}`, {
        method,
        headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers },
        ...(method === "GET" || method === "HEAD" ? {} : { body: "{}" }),
      }),
    );

  /** A token for one agent of the platform (WAG). */
  const workloadToken = async (sub = "agent-1", scope = "api.read api.write") => {
    const now = t.clock.seconds();
    const assertion = await acme.sign({ iss: PLATFORM, sub, aud: ISSUER, iat: now, exp: now + 300, jti: crypto.randomUUID(), scope });
    return (await body(await t.token({ grant_type: JWT_BEARER, assertion }))).access_token as string;
  };

  /** Sign a person in to a Personal Agent through the consent page (Poppy). */
  const signIn = async (as: TestAgent, person: Person) => {
    const form = new URLSearchParams({
      response_type: "code",
      client_id: as.clientId,
      redirect_uri: as.redirectUri,
      code_challenge: await sha256Base64url(VERIFIER),
      code_challenge_method: "S256",
      scope: "api.read api.write",
      action: "allow",
    });
    for (const scope of ["api.read", "api.write"]) form.append("grant_scope", scope);
    const decision = await t.valet.handle(
      new Request(`${ISSUER}/oauth/authorize`, {
        method: "POST",
        headers: { origin: ISSUER, "x-test-person": JSON.stringify(person) },
        body: form,
      }),
    );
    const code = new URL(decision.headers.get("location")!).searchParams.get("code")!;
    const tokens = await body(
      await t.token({ grant_type: "authorization_code", code, redirect_uri: as.redirectUri, code_verifier: VERIFIER, ...(await as.assertion()) }),
    );
    return { token: tokens.access_token as string, refreshToken: tokens.refresh_token as string };
  };

  /** Call as a Personal Agent would: the token, and a Session header signed for this request. */
  const callAs = async (as: TestAgent, method: string, path: string, token: string) => {
    const session = await as.sessionJwt({ method, url: `${ISSUER}/api${path}`, accessToken: token });
    return call(method, path, token, { "poppy-session": session, "poppy-version": "1.0" });
  };

  /** The counters kept for these limits. Storage puts a tag for the issuer in front of each key. */
  const limitKeys = () => counted.filter((key) => /:limit:(calls|writes):/.test(key));

  return { ...t, calls, limitKeys, call, workloadToken, signIn, callAs };
}

/** The status of each of `count` calls, made one after another. */
async function statuses(count: number, send: () => Promise<Response>): Promise<number[]> {
  const seen: number[] = [];
  for (let i = 0; i < count; i++) seen.push((await send()).status);
  return seen;
}

describe("limits on forwarded calls", () => {
  it("are off until the owner sets them, and then nothing is counted", async () => {
    const t = start(undefined);
    const token = await t.workloadToken();
    expect(await statuses(40, () => t.call("POST", "/projects", token))).toEqual(Array(40).fill(200));
    expect(t.limitKeys()).toEqual([]);
  });

  it("hold one caller to so many calls a minute, and say when to come back", async () => {
    const t = start({ callsPerMinutePerCaller: 3 });
    t.clock.advance(20);
    const token = await t.workloadToken();
    expect(await statuses(3, () => t.call("GET", "/projects", token))).toEqual([200, 200, 200]);

    const refused = await t.call("POST", "/projects", token);
    expect(refused.status).toBe(429);
    // Twenty seconds into the minute, so forty are left of it.
    expect(refused.headers.get("retry-after")).toBe("40");
    expect(refused.headers.get("content-type")).toContain("application/json");
    expect(await body(refused)).toEqual({ error: "rate_limited", error_description: expect.stringContaining("too many calls") });
    // The API never saw the fourth.
    expect(t.calls).toHaveLength(3);
    expect(t.events).toContainEqual({
      type: "call.limited",
      subject: "agent:acme:agent-1",
      clientId: "agent:acme:agent-1",
      limit: "callsPerMinutePerCaller",
      method: "POST",
      path: "/projects",
    });

    t.clock.advance(39);
    expect((await t.call("GET", "/projects", token)).headers.get("retry-after")).toBe("1");
    t.clock.advance(1);
    expect(await statuses(3, () => t.call("GET", "/projects", token))).toEqual([200, 200, 200]);
    expect((await t.call("GET", "/projects", token)).status).toBe(429);
  });

  it("hold one caller to so many changes a day, and never count a read as one", async () => {
    const t = start({ writesPerDayPerCaller: 2 });
    const token = await t.workloadToken();
    expect(await statuses(5, () => t.call("GET", "/projects", token))).toEqual(Array(5).fill(200));
    expect((await t.call("POST", "/projects", token)).status).toBe(200);
    expect((await t.call("DELETE", "/projects/1", token)).status).toBe(200);

    const refused = await t.call("PUT", "/projects/1", token);
    expect(refused.status).toBe(429);
    // The test clock starts at noon, and the day ends at midnight UTC.
    expect(refused.headers.get("retry-after")).toBe("43200");
    expect((await body(refused)).error_description).toContain("too many changes today");
    expect(t.events.at(-1)).toMatchObject({ type: "call.limited", limit: "writesPerDayPerCaller", method: "PUT" });
    expect(t.calls).toHaveLength(7);

    // Reading goes on, and costs one counter where a change costs two.
    expect((await t.call("GET", "/projects", token)).status).toBe(200);
    expect((await t.call("HEAD", "/projects", token)).status).toBe(200);

    t.clock.advance(43_199);
    expect((await t.call("POST", "/projects", await t.workloadToken())).status).toBe(429);
    t.clock.advance(1);
    expect((await t.call("POST", "/projects", await t.workloadToken())).status).toBe(200);
  });

  it("apply together, and a call refused for the minute uses up none of the day", async () => {
    const t = start({ callsPerMinutePerCaller: 2, writesPerDayPerCaller: 3 });
    const token = await t.workloadToken();
    expect(await statuses(4, () => t.call("POST", "/projects", token))).toEqual([200, 200, 429, 429]);
    t.clock.advance(60);
    // Two changes were made, so one is left today. Had the refused calls counted, none would be.
    expect((await t.call("POST", "/projects", await t.workloadToken())).status).toBe(200);
    const refused = await t.call("POST", "/projects", await t.workloadToken());
    expect(refused.status).toBe(429);
    expect(t.events.at(-1)).toMatchObject({ type: "call.limited", limit: "writesPerDayPerCaller" });
  });

  it("add one counter to a read and two to a change, and none when only changes are limited", async () => {
    const both = start({ callsPerMinutePerCaller: 10, writesPerDayPerCaller: 10 });
    const token = await both.workloadToken();
    await both.call("GET", "/projects", token);
    expect(both.limitKeys()).toHaveLength(1);
    await both.call("POST", "/projects", token);
    expect(both.limitKeys()).toHaveLength(3);

    const writes = start({ writesPerDayPerCaller: 10 });
    await writes.call("GET", "/projects", await writes.workloadToken());
    expect(writes.limitKeys()).toEqual([]);
  });

  it("do not count a call Valet itself refuses", async () => {
    const t = start({ callsPerMinutePerCaller: 2, writesPerDayPerCaller: 2 });
    const token = await t.workloadToken();
    const readOnly = await t.workloadToken("agent-1", "api.read");

    expect((await t.call("POST", "/projects")).status).toBe(401);
    expect((await t.call("POST", "/projects", "not-a-token")).status).toBe(401);
    expect((await t.call("POST", "/projects", `${token}x`)).status).toBe(401);
    // The same agent, with a pass that may not make changes.
    expect(await statuses(5, () => t.call("POST", "/projects", readOnly))).toEqual(Array(5).fill(403));
    expect(await statuses(5, () => t.call("POST", "/a/..%2f..%2fadmin", token))).toEqual(Array(5).fill(400));
    expect(t.limitKeys()).toEqual([]);
    expect(t.calls).toEqual([]);

    expect(await statuses(3, () => t.call("POST", "/projects", token))).toEqual([200, 200, 429]);
  });

  it("do not count a call from a pass that was revoked", async () => {
    const t = start({ callsPerMinutePerCaller: 1 });
    const token = await t.workloadToken();
    const revoked = await t.valet.handle(new Request(`${ISSUER}/oauth/revoke`, { method: "POST", body: new URLSearchParams({ token }) }));
    expect(revoked.status).toBe(200);
    expect(await statuses(3, () => t.call("GET", "/projects", token))).toEqual([401, 401, 401]);
    expect((await t.call("GET", "/projects", await t.workloadToken())).status).toBe(200);
  });

  it("count a call the API turns down, because the API still had to answer it", async () => {
    const t = start({ callsPerMinutePerCaller: 2 }, () => new Response("no", { status: 500 }));
    const token = await t.workloadToken();
    expect(await statuses(3, () => t.call("GET", "/projects", token))).toEqual([500, 500, 429]);
    expect(t.calls).toHaveLength(2);
  });

  it("let the call through, and tell the owner, when the counters cannot be reached", async () => {
    const t = start({ callsPerMinutePerCaller: 1, writesPerDayPerCaller: 1 });
    const token = await t.workloadToken();
    const increment = t.storage.counters.increment;
    t.storage.counters.increment = async (key, expiresAt) => {
      if (key.includes("limit:")) throw new Error("counters are down");
      return increment(key, expiresAt);
    };
    expect(await statuses(3, () => t.call("POST", "/projects", token))).toEqual([200, 200, 200]);
    expect(t.errors).toHaveLength(3);
    expect(String(t.errors[0])).toContain("counters are down");
    expect(t.calls).toHaveLength(3);
  });

  it("keep no agent, person or registration in a counter's name", async () => {
    const t = start({ callsPerMinutePerCaller: 5, writesPerDayPerCaller: 5 });
    await t.call("POST", "/projects", await t.workloadToken());
    const { token } = await t.signIn(agent, ALICE);
    await t.callAs(agent, "POST", "/projects", token);
    const registration = await body(await t.postJson("/agent/identity", { type: "anonymous" }));
    const pass = (await body(await t.token({ grant_type: JWT_BEARER, assertion: registration.identity_assertion }))).access_token;
    await t.call("GET", "/projects", pass);

    const keys = t.limitKeys();
    expect(keys).toHaveLength(5);
    for (const key of keys) expect(key).toMatch(/limit:(calls|writes):\d+:caller:[0-9a-f]{64}$/);
    const all = keys.join(" ");
    for (const raw of ["agent-1", "acme", ALICE.id, agent.clientId, "agent.example", registration.registration_id]) {
      expect(all).not.toContain(raw);
    }
  });
});

describe("one caller, for a limit on forwarded calls", () => {
  it("is one agent of one platform, however many passes it holds (WAG)", async () => {
    const t = start({ callsPerMinutePerCaller: 2 });
    const first = await t.workloadToken("agent-1");
    expect(await statuses(2, () => t.call("GET", "/projects", first))).toEqual([200, 200]);
    // A new pass for the same agent is the same caller.
    expect((await t.call("GET", "/projects", await t.workloadToken("agent-1"))).status).toBe(429);
    // Another agent of the platform has its own allowance.
    const second = await t.workloadToken("agent-2");
    expect(await statuses(3, () => t.call("GET", "/projects", second))).toEqual([200, 200, 429]);
  });

  it("is one agent acting for one person (Poppy)", async () => {
    const t = start({ callsPerMinutePerCaller: 2 });
    const alice = await t.signIn(agent, ALICE);
    expect(await statuses(3, () => t.callAs(agent, "GET", "/projects", alice.token))).toEqual([200, 200, 429]);
    expect(t.events.at(-1)).toEqual({
      type: "call.limited",
      subject: `person:${ALICE.id}`,
      clientId: agent.clientId,
      limit: "callsPerMinutePerCaller",
      method: "GET",
      path: "/projects",
    });

    // Another agent of the same person is another caller.
    const aliceOther = await t.signIn(other, ALICE);
    expect(await statuses(3, () => t.callAs(other, "GET", "/projects", aliceOther.token))).toEqual([200, 200, 429]);
    // And so is the same agent acting for someone else.
    const mallory = await t.signIn(agent, MALLORY);
    expect(await statuses(3, () => t.callAs(agent, "GET", "/projects", mallory.token))).toEqual([200, 200, 429]);
    expect(t.calls).toHaveLength(6);
  });

  it("is not made new by refreshing the token or signing in again (Poppy)", async () => {
    const t = start({ callsPerMinutePerCaller: 2, writesPerDayPerCaller: 3 });
    const first = await t.signIn(agent, ALICE);
    expect(await statuses(3, () => t.callAs(agent, "POST", "/projects", first.token))).toEqual([200, 200, 429]);

    const refreshed = await body(
      await t.token({ grant_type: "refresh_token", refresh_token: first.refreshToken, ...(await agent.assertion()) }),
    );
    expect(refreshed.access_token).toEqual(expect.any(String));
    expect((await t.callAs(agent, "POST", "/projects", refreshed.access_token)).status).toBe(429);

    const again = await t.signIn(agent, ALICE);
    expect((await t.callAs(agent, "POST", "/projects", again.token)).status).toBe(429);

    // The next minute it may call again, and the two changes made earlier still count today.
    t.clock.advance(60);
    const later = await t.signIn(agent, ALICE);
    expect(await statuses(2, () => t.callAs(agent, "POST", "/projects", later.token))).toEqual([200, 429]);
    expect(t.events.at(-1)).toMatchObject({ type: "call.limited", limit: "writesPerDayPerCaller" });
  });

  it("is not charged for a replayed or missing session (Poppy)", async () => {
    const t = start({ callsPerMinutePerCaller: 2 });
    const { token } = await t.signIn(agent, ALICE);
    const session = await agent.sessionJwt({ method: "GET", url: `${ISSUER}/api/projects`, accessToken: token });
    const send = () => t.call("GET", "/projects", token, { "poppy-session": session, "poppy-version": "1.0" });
    expect((await send()).status).toBe(200);
    // Someone who copied the token and a used header gets nowhere, and costs the agent nothing.
    expect(await statuses(5, send)).toEqual(Array(5).fill(400));
    expect(await statuses(5, () => t.call("GET", "/projects", token))).toEqual(Array(5).fill(400));
    expect(await statuses(2, () => t.callAs(agent, "GET", "/projects", token))).toEqual([200, 429]);
  });

  it("is one registration, before and after a person claims it (auth.md)", async () => {
    const t = start({ callsPerMinutePerCaller: 2 });
    const registration = await body(await t.postJson("/agent/identity", { type: "anonymous" }));
    const pass = async () =>
      (await body(await t.token({ grant_type: JWT_BEARER, assertion: registration.identity_assertion }))).access_token as string;
    const early = await pass();
    expect((await t.call("GET", "/projects", early)).status).toBe(200);
    // A second pass for the same registration draws on the same allowance.
    expect(await statuses(2, async () => t.call("GET", "/projects", await pass()))).toEqual([200, 429]);

    // Another registration is another caller.
    const second = await body(await t.postJson("/agent/identity", { type: "anonymous" }));
    const secondPass = (await body(await t.token({ grant_type: JWT_BEARER, assertion: second.identity_assertion }))).access_token;
    expect(await statuses(3, () => t.call("GET", "/projects", secondPass))).toEqual([200, 200, 429]);

    // A claim ends the earlier passes and issues new ones. The count carries over.
    const claim = await body(await t.postJson("/agent/identity/claim", { claim_token: registration.claim_token, email: ALICE.email }));
    await t.approve(claim.claim_attempt, ALICE);
    expect((await t.call("GET", "/projects", early)).status).toBe(401);
    const claimed = (await body(await t.token({ grant_type: CLAIM_GRANT, claim_token: registration.claim_token }))).access_token;
    expect(claimed).toEqual(expect.any(String));
    expect((await t.call("GET", "/projects", claimed)).status).toBe(429);
    t.clock.advance(60);
    expect((await t.call("GET", "/projects", claimed)).status).toBe(200);
  });
});
