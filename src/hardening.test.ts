import { createServer } from "node:http";
import type { AddressInfo } from "node:net";

import { createLocalJWKSet, decodeJwt, jwtVerify } from "jose";
import { beforeAll, describe, expect, it } from "vitest";

import { memoryStorage } from "./adapters/memoryStorage.js";
import { sha256Base64url } from "./encoding.js";
import { nodeListener } from "./node.js";
import {
  ALICE,
  CLAIM_GRANT,
  Clock,
  ISSUER,
  JWT_BEARER,
  RESOURCE,
  SCOPES,
  body,
  keys,
  makeSigner,
  setup,
  testIdentity,
  type Signer,
} from "./testing/harness.js";
import { makeTestAgent, serveAgents, type TestAgent } from "./testing/testAgent.js";
import { createValet } from "./valet.js";

const OTHER = "https://other-valet.example";
const VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PLATFORM = "https://acme.agents.platform.example";

let acme: Signer;
let clock: Clock;
let agentHere: TestAgent;
/** The same agent, with the same keys, addressing the other issuer. */
const assertionThere = () => agentHere.assertion({ aud: OTHER });

beforeAll(async () => {
  acme = await makeSigner(PLATFORM);
  agentHere = await makeTestAgent({ audience: ISSUER, now: () => clock.seconds() });
});

describe("two issuers that share one storage and one set of keys", () => {
  /** A mistake in a deployment, not a supported setup. Nothing made at one may work at the other. */
  function pair() {
    clock = new Clock();
    const storage = memoryStorage({ now: clock.now });
    const make = (issuer: string) =>
      createValet({
        issuer,
        name: "Example API",
        scopes: SCOPES,
        storage,
        keys,
        identity: testIdentity,
        anonymous: { scopes: ["api.read"] },
        upstream: { url: "https://api.internal.example" },
        upstreamFetch: (async () => Response.json({ ok: true })) as typeof fetch,
        agentFetch: serveAgents(agentHere),
        now: clock.now,
      });
    return { here: make(ISSUER), there: make(OTHER), storage };
  }
  const post = (valet: ReturnType<typeof createValet>, url: string, form: Record<string, string>, headers: Record<string, string> = {}) =>
    valet.handle(new Request(url, { method: "POST", headers, body: new URLSearchParams(form) }));
  const signedIn = { "x-test-person": JSON.stringify(ALICE) };

  async function codeFrom(valet: ReturnType<typeof createValet>, issuer: string) {
    const decision = await post(
      valet,
      `${issuer}/oauth/authorize`,
      {
        response_type: "code",
        client_id: agentHere.clientId,
        redirect_uri: agentHere.redirectUri,
        code_challenge: await sha256Base64url(VERIFIER),
        code_challenge_method: "S256",
        scope: "api.read",
        action: "allow",
        grant_scope: "api.read",
        api_key: "sk_alice_key",
      },
      { origin: issuer, ...signedIn },
    );
    return new URL(decision.headers.get("location")!).searchParams.get("code")!;
  }
  const exchange = (code: string) => ({
    grant_type: "authorization_code",
    code,
    redirect_uri: agentHere.redirectUri,
    code_verifier: VERIFIER,
  });

  it("will not redeem one issuer's code or refresh token at the other", async () => {
    const { here, there } = pair();
    const code = await codeFrom(here, ISSUER);
    const elsewhere = await post(there, `${OTHER}/oauth/token`, { ...exchange(code), ...(await assertionThere()) });
    expect((await body(elsewhere)).error).toBe("invalid_grant");

    // The attempt at the wrong issuer did not spend the code.
    const tokens = await body(await post(here, `${ISSUER}/oauth/token`, { ...exchange(code), ...(await agentHere.assertion()) }));
    expect(tokens.access_token).toEqual(expect.any(String));
    const refresh = { grant_type: "refresh_token", refresh_token: tokens.refresh_token };
    expect((await body(await post(there, `${OTHER}/oauth/token`, { ...refresh, ...(await assertionThere()) }))).error).toBe("invalid_grant");
    expect((await post(here, `${ISSUER}/oauth/token`, { ...refresh, ...(await agentHere.assertion()) })).status).toBe(200);
  });

  it("will not open one issuer's stored key at the other", async () => {
    const { here, there } = pair();
    await codeFrom(here, ISSUER);
    // Alice approves at the other issuer with the field blank: her key from the first is not offered.
    const blank = await post(
      there,
      `${OTHER}/oauth/authorize`,
      {
        response_type: "code",
        client_id: agentHere.clientId,
        redirect_uri: agentHere.redirectUri,
        code_challenge: await sha256Base64url(VERIFIER),
        code_challenge_method: "S256",
        scope: "api.read",
        action: "allow",
        grant_scope: "api.read",
      },
      { origin: OTHER, ...signedIn },
    );
    expect(blank.status).toBe(400);
    expect(await blank.text()).toContain("Paste your API key to continue.");
  });

  it("cannot open a stored key that was moved to it from the other issuer", async () => {
    const { here, there, storage } = pair();
    await codeFrom(here, ISSUER);
    // Someone with write access to storage relabels the row. The lock on the key still names where it was made.
    const row = (await storage.credentials.find("user_alice"))!;
    await storage.credentials.save({ ...row, issuer: OTHER });

    // The relabeled row looks connected, so a blank approval goes through. The key still will not open.
    const blank = await post(
      there,
      `${OTHER}/oauth/authorize`,
      {
        response_type: "code",
        client_id: agentHere.clientId,
        redirect_uri: agentHere.redirectUri,
        code_challenge: await sha256Base64url(VERIFIER),
        code_challenge_method: "S256",
        scope: "api.read",
        action: "allow",
        grant_scope: "api.read",
      },
      { origin: OTHER, ...signedIn },
    );
    const blankCode = new URL(blank.headers.get("location")!).searchParams.get("code")!;
    const tokens = await body(await post(there, `${OTHER}/oauth/token`, { ...exchange(blankCode), ...(await assertionThere()) }));
    const session = await agentHere.sessionJwt(
      { method: "GET", url: `${OTHER}/api/projects`, accessToken: tokens.access_token },
      { aud: OTHER },
    );
    const call = await there.handle(
      new Request(`${OTHER}/api/projects`, {
        headers: { authorization: `Bearer ${tokens.access_token}`, "poppy-session": session, "poppy-version": "1.0" },
      }),
    );
    expect(call.status).toBe(403);
    expect((await body(call)).error).toBe("credential_required");
  });

  it("will not honor one issuer's registration, claim token or assertion at the other", async () => {
    const { here, there } = pair();
    const registered = await body(
      await here.handle(
        new Request(`${ISSUER}/agent/identity`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ type: "anonymous" }),
        }),
      ),
    );
    const forged = { grant_type: JWT_BEARER, assertion: registered.identity_assertion };
    expect((await post(here, `${ISSUER}/oauth/token`, forged)).status).toBe(200);
    expect((await post(there, `${OTHER}/oauth/token`, forged)).status).toBe(400);
    const claim = await body(await post(there, `${OTHER}/oauth/token`, { grant_type: CLAIM_GRANT, claim_token: registered.claim_token }));
    expect(claim.error).toBe("expired_token");
  });
});

describe("what a verifier that only checks the issuer, audience and expiry would accept", () => {
  /** An API gateway's JWT check: it knows nothing of `typ`. */
  async function gatewayAccepts(jwt: string, t: ReturnType<typeof setup>): Promise<boolean> {
    try {
      await jwtVerify(jwt, createLocalJWKSet(await keys.jwks()), {
        issuer: ISSUER,
        audience: [ISSUER, RESOURCE],
        currentDate: t.clock.now(),
      });
      return true;
    } catch {
      return false;
    }
  }

  it("takes a pass, and neither an identity assertion nor the sign-in cookie", async () => {
    const t = setup({ anonymous: { scopes: ["api.read"] } });
    const registered = await body(await t.postJson("/agent/identity", { type: "anonymous" }));
    const { access_token } = await body(await t.token({ grant_type: JWT_BEARER, assertion: registered.identity_assertion }));
    expect(await gatewayAccepts(access_token, t)).toBe(true);
    expect(decodeJwt(registered.identity_assertion).aud).toBe(`${ISSUER}/oauth/token`);
    expect(await gatewayAccepts(registered.identity_assertion, t)).toBe(false);

    clock = new Clock();
    const agent = await makeTestAgent({ audience: ISSUER, now: () => clock.seconds() });
    const k = setup({ upstream: { url: "https://api.internal.example" }, agentFetch: serveAgents(agent) });
    const decision = await k.valet.handle(
      new Request(`${ISSUER}/oauth/authorize`, {
        method: "POST",
        headers: { origin: ISSUER },
        body: new URLSearchParams({
          response_type: "code",
          client_id: agent.clientId,
          redirect_uri: agent.redirectUri,
          code_challenge: await sha256Base64url(VERIFIER),
          code_challenge_method: "S256",
          scope: "api.read",
          action: "allow",
          grant_scope: "api.read",
          api_key: "sk_first_key",
        }),
      }),
    );
    const cookie = decision.headers.get("set-cookie")!.split(";")[0]!.split("=")[1]!;
    expect(decodeJwt(cookie).aud).toBe(`${ISSUER}/oauth/authorize`);
    expect(await gatewayAccepts(cookie, k)).toBe(false);
  });
});

describe("emails", () => {
  it("does not treat a look-alike address as the same mailbox", async () => {
    const t = setup({ identity: testIdentity });
    // The Kelvin sign lower-cases to a plain "k" under full Unicode folding. It is another mailbox.
    const registered = await body(await t.postJson("/agent/identity", { type: "service_auth", login_hint: "Karen@example.com" }));
    const karen = { id: "user_karen", email: "karen@example.com", emailVerified: true };
    expect((await t.claimPage(registered.claim, karen)).status).toBe(403);
    expect((await t.approve(registered.claim, karen)).status).toBe(403);
  });

  it("still ignores the case of plain letters, and refuses control characters", async () => {
    const t = setup({ identity: testIdentity });
    const registered = await body(await t.postJson("/agent/identity", { type: "service_auth", login_hint: "ALICE@Example.COM" }));
    expect((await t.approve(registered.claim, ALICE)).status).toBe(200);
    const odd = await t.postJson("/agent/identity", { type: "service_auth", login_hint: "ali\u0000ce@example.com" });
    expect((await body(odd)).error).toBe("invalid_login_hint");
  });
});

describe("identifiers from outside", () => {
  it("refuses a WAG subject or jti too long to store and log sanely", async () => {
    const t = setup({ platforms: [{ id: "acme", issuer: PLATFORM, keys: { jwks: acme.jwks }, scopes: ["api.read"] }] });
    const now = t.clock.seconds();
    const claims = { iss: PLATFORM, aud: ISSUER, iat: now, exp: now + 300 };
    const longSubject = await acme.sign({ ...claims, sub: "a".repeat(513), jti: "j1" });
    const longJti = await acme.sign({ ...claims, sub: "a1", jti: "j".repeat(513) });
    const fine = await acme.sign({ ...claims, sub: "a".repeat(512), jti: "j2" });
    expect((await body(await t.token({ grant_type: JWT_BEARER, assertion: longSubject }))).error).toBe("invalid_grant");
    expect((await body(await t.token({ grant_type: JWT_BEARER, assertion: longJti }))).error).toBe("invalid_grant");
    expect((await t.token({ grant_type: JWT_BEARER, assertion: fine })).status).toBe(200);
  });
});

describe("fetching a trusted issuer's keys, with the default fetch", () => {
  it.each(["https://10.0.0.5/keys.json", "https://169.254.169.254/latest/meta-data", "https://[::1]/keys.json", "https://localhost/keys.json"])(
    "refuses the private address %s without connecting",
    async (jwksUri) => {
      const t = setup({ platforms: [{ id: "acme", issuer: PLATFORM, keys: { jwksUri }, scopes: ["api.read"] }], fetch: undefined });
      const now = t.clock.seconds();
      const assertion = await acme.sign({ iss: PLATFORM, sub: "a1", aud: ISSUER, iat: now, exp: now + 300, jti: crypto.randomUUID() });
      const response = await t.token({ grant_type: JWT_BEARER, assertion });
      expect(response.status).toBe(503);
      expect(await response.text()).not.toMatch(/10\.0\.0\.5|169\.254|private|loopback/i);
    },
  );
});

describe("answers in JSON", () => {
  it("are marked so a browser never guesses them into something else", async () => {
    const t = setup();
    const response = await t.token({ grant_type: "nope" });
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
  });
});

describe("per-address limits behind the built-in listener", () => {
  async function listening(options: { clientIpHeader?: string }) {
    const t = setup({ anonymous: { scopes: ["api.read"] }, clientIp: undefined });
    const server = createServer(nodeListener(t.valet, { origin: ISSUER, ...options }));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/agent/identity`;
    const register = (forwardedFor: string) =>
      fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json", "x-forwarded-for": forwardedFor, "x-real-ip": "203.0.113.1" },
        body: JSON.stringify({ type: "anonymous" }),
      });
    return { register, close: () => new Promise<void>((resolve) => server.close(() => resolve())) };
  }

  it("apply by the address the proxy reported, whatever the caller put in front of it", async () => {
    const { register, close } = await listening({ clientIpHeader: "x-forwarded-for" });
    try {
      for (let i = 0; i < 5; i++) expect((await register(`10.9.9.${i}, 198.51.100.7`)).status).toBe(200);
      expect((await register("10.9.9.99, 198.51.100.7")).status).toBe(429);
      expect((await register("198.51.100.8")).status).toBe(200);
    } finally {
      await close();
    }
  });

  it("are off behind a proxy until told its header, so one caller cannot use them up for everyone", async () => {
    const { register, close } = await listening({});
    try {
      for (let i = 0; i < 8; i++) expect((await register("198.51.100.7")).status).toBe(200);
    } finally {
      await close();
    }
  });
});
