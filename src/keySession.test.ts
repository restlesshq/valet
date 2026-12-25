import { decodeJwt } from "jose";
import { beforeAll, describe, expect, it } from "vitest";

import { sha256Base64url } from "./encoding.js";
import { ISSUER, JWT_BEARER, body, keys, setup } from "./testing/harness.js";
import { makeTestAgent, serveAgents, type TestAgent } from "./testing/testAgent.js";

const VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

let agent: TestAgent;
let clock: ReturnType<typeof setup>["clock"];

beforeAll(async () => {
  agent = await makeTestAgent({ audience: ISSUER, now: () => clock.seconds() });
});

/** The smallest useful setup: an API to forward to, and nothing else. No sign-in is configured. */
function start(options: Parameters<typeof setup>[0] = {}) {
  const seen: string[] = [];
  const t = setup({
    upstream: { url: "https://api.internal.example" },
    upstreamFetch: (async (_input: RequestInfo | URL, init: RequestInit = {}) => {
      seen.push(new Headers(init.headers).get("authorization") ?? "");
      return Response.json({ ok: true });
    }) as typeof fetch,
    agentFetch: serveAgents(agent),
    ...options,
  });
  clock = t.clock;
  return { ...t, seen };
}
type Started = ReturnType<typeof start>;

async function params(extra: Record<string, string> = {}) {
  return new URLSearchParams({
    response_type: "code",
    client_id: agent.clientId,
    redirect_uri: agent.redirectUri,
    code_challenge: await sha256Base64url(VERIFIER),
    code_challenge_method: "S256",
    scope: "api.read",
    ...extra,
  });
}

const consent = async (t: Started, cookie?: string) =>
  t.valet.handle(new Request(`${ISSUER}/oauth/authorize?${await params()}`, { headers: cookie ? { cookie } : {} }));

async function decide(t: Started, fields: Record<string, string>, cookie?: string) {
  return t.valet.handle(
    new Request(`${ISSUER}/oauth/authorize`, {
      method: "POST",
      headers: { origin: ISSUER, ...(cookie ? { cookie } : {}) },
      body: await params({ action: "allow", grant_scope: "api.read", ...fields }),
    }),
  );
}

/** The `name=value` part of a Set-Cookie header: what a browser would send back. */
const cookiePair = (response: Response) => response.headers.get("set-cookie")!.split(";")[0]!;

async function tokensFrom(t: Started, decision: Response) {
  const code = new URL(decision.headers.get("location")!).searchParams.get("code")!;
  const exchanged = await t.token({
    grant_type: "authorization_code",
    code,
    redirect_uri: agent.redirectUri,
    code_verifier: VERIFIER,
    ...(await agent.assertion()),
  });
  return (await body(exchanged)) as { access_token: string; refresh_token: string };
}

const tokenFrom = async (t: Started, decision: Response) => (await tokensFrom(t, decision)).access_token;

async function callApi(t: Started, token: string) {
  const session = await agent.sessionJwt({ method: "GET", url: `${ISSUER}/api/projects`, accessToken: token });
  return t.valet.handle(
    new Request(`${ISSUER}/api/projects`, {
      headers: { authorization: `Bearer ${token}`, "poppy-session": session, "poppy-version": "1.0" },
    }),
  );
}

describe("sign-in with no sign-in configured: the pasted key is the identity", () => {
  it("asks whoever opens the page for their key, with no sign-in step", async () => {
    const t = start();
    const response = await consent(t);
    expect(response.status).toBe(200);
    const html = await response.text();
    expect(html).toContain('name="api_key" autocomplete="off" required');
    expect(html).not.toContain("You are signed in as");
    // Nothing is stored in this mode, and the page must not say otherwise.
    expect(html).toContain("It is locked before the agent carries it, not stored,");
    expect(html).not.toContain("stored encrypted");
  });

  it("approves nothing without a key", async () => {
    const t = start();
    const response = await decide(t, {});
    expect(response.status).toBe(400);
    expect(response.headers.get("set-cookie")).toBeNull();
    expect(await response.text()).toContain("Paste your API key to continue.");
  });

  it("lets the agent call the API with the pasted key, and remembers the browser", async () => {
    const t = start();
    const decision = await decide(t, { api_key: "sk_first_key" });
    expect(decision.status).toBe(303);
    const cookie = decision.headers.get("set-cookie")!;
    // `__Host-` is what stops a sibling site planting a cookie of its own here.
    expect(cookie).toMatch(/^__Host-valet_session=/);
    expect(cookie).not.toContain("Domain");
    for (const attribute of ["HttpOnly", "Secure", "SameSite=Lax", "Path=/", "Max-Age=2592000"]) {
      expect(cookie).toContain(attribute);
    }

    const token = await tokenFrom(t, decision);
    expect((await callApi(t, token)).status).toBe(200);
    expect(t.seen).toEqual(["Bearer sk_first_key"]);
    expect((await t.valet.verifyAccessToken(token))?.sub).toMatch(/^person:key_/);
  });

  it("stores the key nowhere: the agent carries it, locked, and cannot read it", async () => {
    const t = start();
    const decision = await decide(t, { api_key: "sk_first_key" });
    const tokens = await tokensFrom(t, decision);
    const claims = decodeJwt(tokens.access_token);
    const person = (claims.valet as { person: string }).person;

    expect(await t.storage.credentials.find(person)).toBeNull();
    expect(claims.valet_key).toEqual(expect.any(String));
    // Everything the agent or the browser holds, and none of it shows the key.
    const held = [decision.headers.get("location"), decision.headers.get("set-cookie"), tokens.refresh_token, JSON.stringify(claims)];
    expect(held.join(" ")).not.toContain("sk_first");
    expect((await callApi(t, tokens.access_token)).status).toBe(200);
    expect(t.seen).toEqual(["Bearer sk_first_key"]);
  });

  it("keeps the key with the agent through each refresh", async () => {
    const t = start();
    const first = await tokensFrom(t, await decide(t, { api_key: "sk_first_key" }));
    const refreshed = await body(
      await t.token({ grant_type: "refresh_token", refresh_token: first.refresh_token, ...(await agent.assertion()) }),
    );
    const again = await body(
      await t.token({ grant_type: "refresh_token", refresh_token: refreshed.refresh_token, ...(await agent.assertion()) }),
    );
    expect((await callApi(t, again.access_token)).status).toBe(200);
    expect(t.seen).toEqual(["Bearer sk_first_key"]);
  });

  it("shows a page, not raw JSON, when the key cannot be locked", async () => {
    const t = start();
    const seal = keys.seal;
    keys.seal = async () => {
      throw new Error("localKeys: encryptionSecret is not set");
    };
    try {
      const response = await decide(t, { api_key: "sk_first_key" });
      expect(response.status).toBe(500);
      expect(response.headers.get("content-type")).toContain("text/html");
      const html = await response.text();
      expect(html).toContain("Your API key could not be protected, so nothing was approved.");
      expect(html).not.toContain("encryptionSecret");
      expect(String(t.errors[0])).toContain("encryptionSecret");
    } finally {
      keys.seal = seal;
    }
  });

  it("tells the owner when a carried key will not open, and the agent only that none is connected", async () => {
    const t = start();
    const token = await tokenFrom(t, await decide(t, { api_key: "sk_first_key" }));
    // Stands in for a KMS outage or a missing permission.
    const open = keys.open;
    keys.open = async () => {
      throw new Error("AccessDeniedException");
    };
    try {
      const response = await callApi(t, token);
      expect(response.status).toBe(403);
      expect(await response.text()).not.toContain("AccessDenied");
      expect(String(t.errors[0])).toContain("AccessDeniedException");
    } finally {
      keys.open = open;
    }
  });

  it("refuses a refresh token whose carried key was swapped for another", async () => {
    const t = start();
    const mine = await tokensFrom(t, await decide(t, { api_key: "sk_first_key" }));
    const theirs = await tokensFrom(t, await decide(t, { api_key: "sk_second_key" }));
    const swapped = `${mine.refresh_token.split(".")[0]}.${theirs.refresh_token.slice(theirs.refresh_token.indexOf(".") + 1)}`;
    const response = await t.token({ grant_type: "refresh_token", refresh_token: swapped, ...(await agent.assertion()) });
    expect((await body(response)).error).toBe("invalid_grant");
  });

  it("lets a returning browser replace its key, which later sign-ins then use", async () => {
    const t = start();
    const first = await decide(t, { api_key: "sk_first_key" });
    const replaced = await decide(t, { api_key: "sk_newer_key" }, cookiePair(first));
    expect(await (await consent(t, cookiePair(replaced))).text()).toContain("A key ending in <strong>_key</strong> is connected");

    await callApi(t, await tokenFrom(t, await decide(t, {}, cookiePair(replaced))));
    // An agent that signed in earlier keeps the key it was given.
    await callApi(t, await tokenFrom(t, first));
    expect(t.seen).toEqual(["Bearer sk_newer_key", "Bearer sk_first_key"]);
  });

  it("shows a returning browser its key as connected, and keeps it when the field is blank", async () => {
    const t = start();
    const cookie = cookiePair(await decide(t, { api_key: "sk_first_key" }));

    expect(await (await consent(t, cookie)).text()).toContain("A key ending in <strong>_key</strong> is connected");
    const again = await decide(t, {}, cookie);
    expect(again.status).toBe(303);
    // Already remembered, so no new cookie is set.
    expect(again.headers.get("set-cookie")).toBeNull();
    await callApi(t, await tokenFrom(t, again));
    expect(t.seen).toEqual(["Bearer sk_first_key"]);
  });

  it("keeps two browsers' keys apart", async () => {
    const t = start();
    const first = await decide(t, { api_key: "sk_first_key" });
    const second = await decide(t, { api_key: "sk_second_key" });
    await callApi(t, await tokenFrom(t, first));
    await callApi(t, await tokenFrom(t, second));
    expect(t.seen).toEqual(["Bearer sk_first_key", "Bearer sk_second_key"]);
  });

  it("uses neither cookie when a browser sends two, since one of them was planted", async () => {
    const t = start();
    const mine = cookiePair(await decide(t, { api_key: "sk_first_key" }));
    const theirs = cookiePair(await decide(t, { api_key: "sk_second_key" }));
    expect(await (await consent(t, `${theirs}; ${mine}`)).text()).not.toContain("is connected");
    expect((await decide(t, {}, `${theirs}; ${mine}`)).status).toBe(400);
  });

  it("refuses a pasted value that could not be sent as a key", async () => {
    const t = start();
    for (const pasted of ["sk_a\nb", "sk_abc\u2026", "sk_\u200babc"]) {
      const response = await decide(t, { api_key: pasted });
      expect(response.status).toBe(400);
      expect(await response.text()).toContain("That does not look like an API key.");
    }
  });

  it("asks the owner's check about a pasted key, and not about the one the browser remembers", async () => {
    const asked: string[] = [];
    const t = start({ verifyKey: async ({ person, key }) => (asked.push(`${person.id.slice(0, 4)}${key}`), key === "sk_first_key") });
    const rejected = await decide(t, { api_key: "sk_mistyped" });
    expect(rejected.status).toBe(400);
    expect(rejected.headers.get("set-cookie")).toBeNull();
    const html = await rejected.text();
    expect(html).toContain("That API key did not work.");
    expect(html).not.toContain("sk_mistyped");

    const decision = await decide(t, { api_key: "sk_first_key" });
    expect(decision.status).toBe(303);
    expect((await decide(t, {}, cookiePair(decision))).status).toBe(303);
    expect(asked).toEqual(["key_sk_mistyped", "key_sk_first_key"]);
  });

  it("approves nothing when the owner's check fails", async () => {
    const t = start({ verifyKey: async () => Promise.reject(new Error("api is down")) });
    const response = await decide(t, { api_key: "sk_first_key" });
    expect(response.status).toBe(500);
    expect(response.headers.get("set-cookie")).toBeNull();
    expect(await response.text()).not.toMatch(/api is down|sk_first/);
    expect(String(t.errors[0])).toContain("api is down");
  });

  it("treats a forged or expired cookie as a new browser", async () => {
    const t = start();
    const cookie = cookiePair(await decide(t, { api_key: "sk_first_key" }));
    const forged = `${cookie.slice(0, -4)}AAAA`;
    expect(await (await consent(t, forged)).text()).not.toContain("is connected");
    expect((await decide(t, {}, forged)).status).toBe(400);

    t.clock.advance(31 * 24 * 3600);
    expect(await (await consent(t, cookie)).text()).not.toContain("is connected");
  });

  it("does not take one of its own tokens for the cookie, or the cookie for a token", async () => {
    const t = start();
    const decision = await decide(t, { api_key: "sk_first_key" });
    const token = await tokenFrom(t, decision);
    const asCookie = `__Host-valet_session=${token}`;
    expect(await (await consent(t, asCookie)).text()).not.toContain("is connected");

    const session = cookiePair(decision).split("=")[1]!;
    expect(await t.valet.verifyAccessToken(session)).toBeNull();
    const asAssertion = await t.token({ grant_type: JWT_BEARER, assertion: session });
    expect((await body(asAssertion)).error).toBe("invalid_grant");
  });

  it("leaves auth.md's email flows off, since nobody's email is verified", async () => {
    const t = start();
    const registration = await t.postJson("/agent/identity", { type: "service_auth", login_hint: "alice@example.com" });
    expect((await body(registration)).error).toBe("service_auth_not_enabled");
    const metadata = t.valet.metadata();
    expect(metadata.authorization_endpoint).toBe(`${ISSUER}/oauth/authorize`);
    expect(metadata.grant_types_supported).toEqual([JWT_BEARER, "authorization_code", "refresh_token"]);
    expect(metadata.agent_auth).toBeUndefined();
  });

  it("is not used when the owner supplies the credential, or on a plain http issuer's cookie", async () => {
    const owned = start({ credential: async () => "sk_owner_key" });
    expect((await consent(owned)).status).toBe(404);

    const local = start({ issuer: "http://localhost:4000" });
    const decision = await local.valet.handle(
      new Request("http://localhost:4000/oauth/authorize", {
        method: "POST",
        headers: { origin: "http://localhost:4000" },
        body: await params({ action: "allow", grant_scope: "api.read", api_key: "sk_first_key" }),
      }),
    );
    expect(decision.headers.get("set-cookie")).toMatch(/^valet_session=/);
    expect(decision.headers.get("set-cookie")).not.toContain("Secure");
  });
});
