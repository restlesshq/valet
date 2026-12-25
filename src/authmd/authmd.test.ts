import { decodeJwt, decodeProtectedHeader } from "jose";
import { beforeAll, describe, expect, it } from "vitest";

import type { CredentialRequest, KeyApproval } from "../config.js";
import type { Identity, NewPerson } from "../identity.js";
import { StaleWrite, type Platform, type Provider } from "../storage.js";
import {
  ALICE,
  CLAIM_GRANT,
  ISSUER,
  JWT_BEARER,
  MALLORY,
  RESOURCE,
  body,
  makeSigner,
  setup,
  testIdentity,
  type ClaimBlock,
  type Harness,
  type Signer,
} from "../testing/harness.js";

const PROVIDER = "https://provider.example";
const ID_JAG = "urn:ietf:params:oauth:token-type:id-jag";

let provider: Signer;
let stranger: Signer;

beforeAll(async () => {
  provider = await makeSigner(PROVIDER);
  stranger = await makeSigner(PROVIDER);
});

const trusted = (): Provider[] => [{ issuer: PROVIDER, name: "Acme Assistant", keys: { jwks: provider.jwks } }];

const exchange = (t: Harness, assertion: string, extra: Record<string, string> = {}) =>
  t.token({ grant_type: JWT_BEARER, assertion, ...extra });
const poll = (t: Harness, claimToken: string) => t.token({ grant_type: CLAIM_GRANT, claim_token: claimToken });
const register = (t: Harness, payload: unknown, headers?: Record<string, string>) =>
  t.postJson("/agent/identity", payload, headers);

async function refused(response: Response, status: number, error: string) {
  expect(response.status).toBe(status);
  const json = await body(response);
  expect(json.error).toBe(error);
  return json;
}

describe("anonymous registration", () => {
  it("is off unless the owner turns it on", async () => {
    const t = setup();
    await refused(await register(t, { type: "anonymous" }), 400, "anonymous_not_enabled");
  });

  it("gives an assertion that exchanges for the pre-claim scopes", async () => {
    const t = setup({ anonymous: { scopes: ["api.read"] } });
    const registration = await body(await register(t, { type: "anonymous" }));
    expect(registration).toMatchObject({ registration_type: "anonymous", pre_claim_scopes: ["api.read"] });
    expect(registration.registration_id).toMatch(/^reg_/);
    // Nobody can sign in, so no claim is offered.
    expect(registration.claim_token).toBeUndefined();
    expect(decodeProtectedHeader(registration.identity_assertion).typ).toBe("oauth-id-jag+jwt");

    const response = await exchange(t, registration.identity_assertion, { resource: RESOURCE });
    expect(response.status).toBe(200);
    const token = await body(response);
    expect(token).toMatchObject({ token_type: "Bearer", scope: "api.read", expires_in: 300 });
    expect(token.refresh_token).toBeUndefined();
    expect(await t.valet.verifyAccessToken(token.access_token)).toMatchObject({
      sub: registration.registration_id,
      aud: RESOURCE,
      valet: { standard: "auth.md", registration: registration.registration_id, epoch: 0 },
    });

    // The same assertion is good again: this is how an agent refreshes.
    expect((await exchange(t, registration.identity_assertion)).status).toBe(200);
  });

  it("will not exchange for more than the registration holds", async () => {
    const t = setup({ anonymous: { scopes: ["api.read"] } });
    const { identity_assertion } = await body(await register(t, { type: "anonymous" }));
    await refused(await exchange(t, identity_assertion, { scope: "api.write" }), 400, "invalid_scope");
    await refused(await exchange(t, identity_assertion, { resource: "https://other.example/" }), 400, "invalid_target");
  });

  it("stops exchanging once the assertion expires", async () => {
    const t = setup({ anonymous: { scopes: ["api.read"] } });
    const { identity_assertion } = await body(await register(t, { type: "anonymous" }));
    t.clock.advance(3600 + 120);
    await refused(await exchange(t, identity_assertion), 400, "invalid_grant");
  });

  it("refuses write scopes for agents with no person behind them", () => {
    expect(() => setup({ anonymous: { scopes: ["api.write"] } })).toThrow(/write scope/);
  });

  it("limits registrations from one address", async () => {
    const t = setup({ anonymous: { scopes: ["api.read"] }, clientIp: (request) => request.headers.get("x-ip") ?? undefined });
    for (let i = 0; i < 5; i++) {
      expect((await register(t, { type: "anonymous" }, { "x-ip": "203.0.113.9" })).status).toBe(200);
    }
    const limited = await refused(await register(t, { type: "anonymous" }, { "x-ip": "203.0.113.9" }), 429, "rate_limited");
    expect(limited.identity_assertion).toBeUndefined();
    expect((await register(t, { type: "anonymous" }, { "x-ip": "203.0.113.10" })).status).toBe(200);

    t.clock.advance(3600);
    expect((await register(t, { type: "anonymous" }, { "x-ip": "203.0.113.9" })).status).toBe(200);
  });
});

describe("claiming an anonymous registration", () => {
  const start = async () => {
    const t = setup({ anonymous: { scopes: ["api.read"] }, identity: testIdentity });
    const registration = await body(await register(t, { type: "anonymous" }));
    const claim = await body(
      await t.postJson("/agent/identity/claim", { claim_token: registration.claim_token, email: "Alice@Example.com" }),
    );
    return { t, registration, claim, block: claim.claim_attempt as ClaimBlock };
  };

  it("hands the agent a link and a six-digit code", async () => {
    const { registration, claim, block } = await start();
    expect(registration.post_claim_scopes).toEqual(["api.read", "api.write"]);
    expect(claim).toMatchObject({ registration_id: registration.registration_id, status: "initiated" });
    expect(block.user_code).toMatch(/^\d{6}$/);
    expect(block).toMatchObject({ expires_in: 600, interval: 5 });
    expect(block.verification_uri).toMatch(new RegExp(`^${ISSUER}/claim\\?claim_attempt_token=cat_`));
    // The link must not carry the code: the person types it.
    expect(block.verification_uri).not.toContain(block.user_code);
  });

  it("sends a signed-out person to sign in, and back to the same link", async () => {
    const { t, block } = await start();
    const response = await t.claimPage(block);
    expect(response.status).toBe(303);
    const location = new URL(response.headers.get("location")!);
    expect(location.origin).toBe("https://login.example");
    expect(location.searchParams.get("return_to")).toBe(block.verification_uri);
  });

  it("shows the form to the person the agent named, with writes unticked", async () => {
    const { t, block } = await start();
    const response = await t.claimPage(block, ALICE);
    expect(response.status).toBe(200);
    expect(response.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    expect(response.headers.get("content-security-policy")).toContain("form-action 'self';");
    // Under "no-referrer" a browser posts the form with "Origin: null", and it is refused.
    expect(response.headers.get("referrer-policy")).toBe("same-origin");
    const html = await response.text();
    expect(html).toContain("View your projects");
    expect(html).toContain('<input type="checkbox" name="scope" value="api.write">');
    expect(html).not.toMatch(/<input[^>]*\schecked/);
    expect(html).toContain("alice@example.com");
    expect(html).not.toContain(block.user_code);
    expect(html).not.toMatch(/border-radius: (?!0)/);
  });

  it("turns away anyone else, even with the right code", async () => {
    const { t, registration, block } = await start();
    expect((await t.claimPage(block, MALLORY)).status).toBe(403);
    expect((await t.approve(block, MALLORY)).status).toBe(403);
    expect((await t.approve(block, { ...ALICE, emailVerified: false })).status).toBe(403);
    expect((await t.approve(block, null)).status).toBe(401);
    await refused(await poll(t, registration.claim_token), 400, "authorization_pending");
  });

  it("refuses a form posted from another site", async () => {
    const { t, registration, block } = await start();
    expect((await t.approve(block, ALICE, { origin: "https://evil.example" })).status).toBe(403);
    expect((await t.approve(block, ALICE, { origin: null })).status).toBe(403);
    await refused(await poll(t, registration.claim_token), 400, "authorization_pending");
  });

  it("connects a key the owner keeps, only when a permission that uses it is ticked and the code is right", async () => {
    const given: (string | null)[] = [];
    const approvals: KeyApproval[] = [];
    let down = false;
    const connect = async (approval: KeyApproval) => {
      if (down) throw new Error("vault is down");
      given.push(approval.key);
      approvals.push(approval);
    };
    const t = setup({ identity: testIdentity, apiKeys: { scopes: ["api.write"], connect } });
    let registrationId = "";
    const claim = async () => {
      const registered = await body(await register(t, { type: "service_auth", login_hint: ALICE.email }));
      registrationId = registered.registration_id;
      return registered.claim as ClaimBlock;
    };
    const submit = (block: ClaimBlock, fields: Record<string, string>) =>
      t.valet.handle(
        new Request(`${ISSUER}/agent/identity/claim/complete`, {
          method: "POST",
          headers: { origin: ISSUER, "x-test-person": JSON.stringify(ALICE) },
          body: new URLSearchParams({
            claim_attempt_token: new URL(block.verification_uri).searchParams.get("claim_attempt_token")!,
            user_code: block.user_code,
            api_key: "sk_live_1234",
            ...fields,
          }),
        }),
      );
    const first = await claim();
    expect(await (await t.claimPage(first, ALICE)).text()).toContain('name="api_key"');
    expect((await submit(first, { scope: "api.write", user_code: "wrong" })).status).toBe(400);
    expect((await submit(first, { scope: "api.write", api_key: "sk…1234" })).status).toBe(400);
    // A key with nothing allowed that uses it is said so, and does not cost one of the tries at the code.
    const unused = await submit(first, {});
    expect(unused.status).toBe(400);
    expect(await unused.text()).toContain("allowed nothing that uses it");
    expect((await submit(first, { api_key: "" })).status).toBe(200);
    expect(given).toEqual([]);

    const second = await claim();
    down = true;
    expect((await submit(second, { scope: "api.write" })).status).toBe(500);
    down = false;
    expect((await submit(second, { scope: "api.write" })).status).toBe(200);
    expect(given).toEqual(["sk_live_1234"]);
    // It is told what was allowed, and which registration for. Nobody vouched, so no provider is named.
    expect(approvals[0]).toMatchObject({ person: ALICE, scopes: ["api.read", "api.write"] });
    expect(approvals[0]!.agent).toEqual({ standard: "auth.md", registrationId });
  });

  describe("with a check of the pasted key", () => {
    const KEY = "sk_live_abcd1234";
    const stored = (over: Parameters<typeof setup>[0] = {}) => {
      const asked: string[] = [];
      const t = setup({
        identity: testIdentity,
        upstream: { url: "https://api.internal.example" },
        verifyKey: async ({ key }) => (asked.push(key), key === KEY),
        ...over,
      });
      return { t, asked };
    };
    const claim = async (t: Harness) => {
      const registration = await body(await register(t, { type: "service_auth", login_hint: ALICE.email }));
      return { registration, block: registration.claim as ClaimBlock };
    };
    const submit = (t: Harness, block: ClaimBlock, fields: Record<string, string>) =>
      t.valet.handle(
        new Request(`${ISSUER}/agent/identity/claim/complete`, {
          method: "POST",
          headers: { origin: ISSUER, "x-test-person": JSON.stringify(ALICE) },
          body: new URLSearchParams({
            claim_attempt_token: new URL(block.verification_uri).searchParams.get("claim_attempt_token")!,
            user_code: block.user_code,
            ...fields,
          }),
        }),
      );

    it("stores a key that passes, and connects the agent", async () => {
      const { t, asked } = stored();
      const { registration, block } = await claim(t);
      expect((await submit(t, block, { api_key: ` Bearer ${KEY} ` })).status).toBe(200);
      expect(asked).toEqual([KEY]);
      expect((await t.storage.credentials.find(ALICE.id))?.hint).toBe("1234");
      expect((await poll(t, registration.claim_token)).status).toBe(200);
    });

    it("asks again for a key that does not work, and approves and stores nothing", async () => {
      const { t, asked } = stored();
      const { registration, block } = await claim(t);
      const response = await submit(t, block, { api_key: "sk_live_mistyped" });
      expect(response.status).toBe(400);
      const html = await response.text();
      expect(html).toContain("That API key did not work.");
      expect(html).toContain('name="api_key"');
      expect(html).not.toContain("sk_live");
      expect(await t.storage.credentials.find(ALICE.id)).toBeNull();
      await refused(await poll(t, registration.claim_token), 400, "authorization_pending");
      expect(t.events.filter((event) => event.type === "claim.confirmed")).toEqual([]);
      // The same link still works with the right key.
      expect((await submit(t, block, { api_key: KEY })).status).toBe(200);
      expect(asked).toEqual(["sk_live_mistyped", KEY]);
    });

    it("asks the owner only once the code is right, so a link cannot be used to try keys", async () => {
      const { t, asked } = stored();
      const { block } = await claim(t);
      for (let i = 0; i < 5; i++) expect((await submit(t, block, { api_key: KEY, user_code: "000000" })).status).toBe(400);
      // The link is locked out now, and still nobody was asked.
      expect((await submit(t, block, { api_key: KEY })).status).toBe(429);
      expect(asked).toEqual([]);
    });

    it("is not asked when the field is left blank to keep the stored key", async () => {
      const { t, asked } = stored();
      expect((await submit(t, (await claim(t)).block, { api_key: KEY })).status).toBe(200);
      expect((await submit(t, (await claim(t)).block, { api_key: "" })).status).toBe(200);
      expect((await submit(t, (await claim(t)).block, {})).status).toBe(200);
      expect(asked).toEqual([KEY]);
    });

    it("approves nothing when the check fails, and keeps the reason and the key off the page", async () => {
      const { t } = stored({ verifyKey: async () => Promise.reject(new Error("api is down")) });
      const { registration, block } = await claim(t);
      const response = await submit(t, block, { api_key: KEY });
      expect(response.status).toBe(500);
      const html = await response.text();
      expect(html).toContain("could not be checked, so nothing was approved");
      expect(html).not.toMatch(/api is down|sk_live/);
      expect(String(t.errors[0])).toContain("api is down");
      expect(await t.storage.credentials.find(ALICE.id)).toBeNull();
      await refused(await poll(t, registration.claim_token), 400, "authorization_pending");
    });

    it("checks a key the owner keeps before handing it over, and only when it would be used", async () => {
      const given: (string | null)[] = [];
      const { t, asked } = stored({ upstream: undefined, apiKeys: { scopes: ["api.write"], connect: async ({ key }) => void given.push(key) } });
      const first = (await claim(t)).block;
      // Pasted with nothing allowed that uses it, then left blank: nobody is asked either time.
      expect((await submit(t, first, { api_key: KEY })).status).toBe(400);
      expect((await submit(t, first, { api_key: "" })).status).toBe(200);
      expect(asked).toEqual([]);

      const second = (await claim(t)).block;
      const rejected = await submit(t, second, { scope: "api.write", api_key: "sk_live_mistyped" });
      expect(rejected.status).toBe(400);
      expect(await rejected.text()).toContain("That API key did not work.");
      expect(given).toEqual([]);
      expect((await submit(t, second, { scope: "api.write", api_key: KEY })).status).toBe(200);
      expect(given).toEqual([KEY]);
    });
  });

  it("moves the agent to the scopes the person granted", async () => {
    const { t, registration, block } = await start();
    const before = await body(await exchange(t, registration.identity_assertion));
    expect(before.scope).toBe("api.read");

    const approved = await t.approve(block, ALICE, { scopes: ["api.write"] });
    expect(approved.status).toBe(200);
    expect(await approved.text()).toContain("Agent connected");
    expect(t.events).toContainEqual({
      type: "claim.confirmed",
      registrationId: registration.registration_id,
      personId: "user_alice",
    });

    const after = await body(await poll(t, registration.claim_token));
    expect(after).toMatchObject({ token_type: "Bearer", scope: "api.read api.write" });
    expect(decodeJwt(after.identity_assertion)).toMatchObject({
      sub: registration.registration_id,
      email: "alice@example.com",
      email_verified: true,
    });
    expect(await t.valet.verifyAccessToken(after.access_token)).toMatchObject({
      valet: { standard: "auth.md", epoch: 1 },
    });

    // The assertion from before the claim must not inherit what the person granted.
    await refused(await exchange(t, registration.identity_assertion), 400, "invalid_grant");
    const refreshed = await body(await exchange(t, after.identity_assertion));
    expect(refreshed.scope).toBe("api.read api.write");
  });

  it("leaves writes off when the person does not tick them", async () => {
    const { t, registration, block } = await start();
    await t.approve(block, ALICE);
    expect((await body(await poll(t, registration.claim_token))).scope).toBe("api.read");
  });

  it("ignores a ticked scope that does not exist", async () => {
    const { t, registration, block } = await start();
    await t.approve(block, ALICE, { scopes: ["admin"] });
    expect((await body(await poll(t, registration.claim_token))).scope).toBe("api.read");
  });

  it("keeps the form open after a wrong code, then locks the link", async () => {
    const { t, registration, block } = await start();
    const wrong = block.user_code === "000000" ? "111111" : "000000";
    for (let i = 0; i < 5; i++) {
      const response = await t.approve(block, ALICE, { code: wrong });
      expect(response.status).toBe(400);
      expect(await response.text()).toContain("That code is not right");
    }
    // Five tries are spent, so even the right code is refused now.
    expect((await t.approve(block, ALICE)).status).toBe(429);
    await refused(await poll(t, registration.claim_token), 400, "authorization_pending");
  });

  it("accepts a code typed with spaces", async () => {
    const { t, block } = await start();
    const spaced = `${block.user_code.slice(0, 3)} ${block.user_code.slice(3)}`;
    expect((await t.approve(block, ALICE, { code: spaced })).status).toBe(200);
  });

  it("does not report success when the agent restarted the claim in the same moment", async () => {
    const { t, registration, block } = await start();
    // The save loses to a newer copy of the registration, as it would if the agent had just asked again.
    const save = t.storage.registrations.save;
    t.storage.registrations.save = async () => {
      throw new StaleWrite();
    };
    const response = await t.approve(block, ALICE);
    expect(response.status).toBe(409);
    expect(await response.text()).not.toContain("Agent connected");
    t.storage.registrations.save = save;
    await refused(await poll(t, registration.claim_token), 400, "authorization_pending");
  });

  it("asks the agent to send again when its request lost a race over the registration", async () => {
    const { t, registration } = await start();
    const save = t.storage.registrations.save;
    t.storage.registrations.save = async () => {
      throw new StaleWrite();
    };
    const response = await t.postJson("/agent/identity/claim", { claim_token: registration.claim_token, email: ALICE.email });
    // A 503, which auth.md agents retry, and nothing for the owner to chase.
    expect(response.status).toBe(503);
    expect(response.headers.get("retry-after")).toBe("1");
    expect(t.errors).toEqual([]);
    t.storage.registrations.save = save;
    expect((await t.postJson("/agent/identity/claim", { claim_token: registration.claim_token, email: ALICE.email })).status).toBe(200);
  });

  it("cannot be claimed twice", async () => {
    const { t, registration, block } = await start();
    await t.approve(block, ALICE);
    expect((await t.approve(block, ALICE)).status).toBe(410);
    const again = await t.postJson("/agent/identity/claim", { claim_token: registration.claim_token, email: ALICE.email });
    await refused(again, 409, "claimed_or_in_flight");
  });

  it("needs an email to bind the claim to", async () => {
    const t = setup({ anonymous: { scopes: ["api.read"] }, identity: testIdentity });
    const { claim_token } = await body(await register(t, { type: "anonymous" }));
    await refused(await t.postJson("/agent/identity/claim", { claim_token }), 400, "invalid_request");
    await refused(await t.postJson("/agent/identity/claim", { claim_token: "clm_nope", email: ALICE.email }), 400, "invalid_claim_token");
  });
});

describe("polling for a claim", () => {
  const start = async () => {
    const t = setup({ identity: testIdentity });
    const registration = await body(await register(t, { type: "service_auth", login_hint: "alice@example.com" }));
    return { t, registration, block: registration.claim as ClaimBlock };
  };

  it("says pending, and slows down an agent that polls too fast", async () => {
    const { t, registration } = await start();
    await refused(await poll(t, registration.claim_token), 400, "authorization_pending");
    await refused(await poll(t, registration.claim_token), 400, "slow_down");
    t.clock.advance(5);
    await refused(await poll(t, registration.claim_token), 400, "authorization_pending");
  });

  it("reports an expired code, and a new attempt replaces the old link", async () => {
    const { t, registration, block } = await start();
    t.clock.advance(601);
    await refused(await poll(t, registration.claim_token), 400, "expired_token");
    expect((await t.claimPage(block, ALICE)).status).toBe(410);

    const renewed = await body(
      await t.postJson("/agent/identity/claim", { claim_token: registration.claim_token, email: "alice@example.com" }),
    );
    const fresh = renewed.claim_attempt as ClaimBlock;
    expect(fresh.verification_uri).not.toBe(block.verification_uri);
    expect((await t.approve(block, ALICE, { code: fresh.user_code })).status).toBe(410);
    expect((await t.approve(fresh, ALICE)).status).toBe(200);
    expect((await poll(t, registration.claim_token)).status).toBe(200);
  });

  it("ends when the claim window closes", async () => {
    const { t, registration } = await start();
    t.clock.advance(24 * 3600 + 1);
    await refused(await poll(t, registration.claim_token), 400, "expired_token");
    const renewed = await t.postJson("/agent/identity/claim", { claim_token: registration.claim_token });
    await refused(renewed, 410, "claim_expired");
  });

  it("knows nothing of a made-up claim token", async () => {
    const { t } = await start();
    await refused(await poll(t, "clm_made_up"), 400, "expired_token");
    await refused(await t.token({ grant_type: CLAIM_GRANT }), 400, "invalid_request");
  });
});

describe("service_auth registration", () => {
  it("is off when nobody can sign in", async () => {
    const t = setup();
    await refused(await register(t, { type: "service_auth", login_hint: "alice@example.com" }), 400, "service_auth_not_enabled");
  });

  it("wants an email as the hint", async () => {
    const t = setup({ identity: testIdentity });
    await refused(await register(t, { type: "service_auth", login_hint: "alice" }), 400, "invalid_login_hint");
    await refused(await register(t, { type: "service_auth" }), 400, "invalid_login_hint");
  });

  it("issues nothing until the named person approves", async () => {
    const t = setup({ identity: testIdentity });
    const registration = await body(await register(t, { type: "service_auth", login_hint: "alice@example.com" }));
    expect(registration).toMatchObject({ registration_type: "service_auth", post_claim_scopes: ["api.read", "api.write"] });
    expect(registration.identity_assertion).toBeUndefined();
    expect(registration.claim_url).toBe(`${ISSUER}/agent/identity/claim`);

    expect((await t.approve(registration.claim, MALLORY)).status).toBe(403);
    expect((await t.approve(registration.claim, ALICE)).status).toBe(200);
    const token = await body(await poll(t, registration.claim_token));
    expect(token.scope).toBe("api.read");
    expect((await exchange(t, token.identity_assertion)).status).toBe(200);
  });

  it("will not restart a claim for a different email", async () => {
    const t = setup({ identity: testIdentity });
    const { claim_token } = await body(await register(t, { type: "service_auth", login_hint: "alice@example.com" }));
    const moved = await t.postJson("/agent/identity/claim", { claim_token, email: "mallory@example.com" });
    await refused(moved, 400, "invalid_request");
  });
});

describe("ID-JAG registration", () => {
  const idJag = (t: Harness, overrides: Record<string, unknown> = {}, signer = provider) =>
    signer.sign(
      {
        iss: PROVIDER,
        sub: "provider-user-1",
        aud: RESOURCE,
        iat: t.clock.seconds(),
        exp: t.clock.seconds() + 300,
        jti: crypto.randomUUID(),
        auth_time: t.clock.seconds() - 60,
        email: "alice@example.com",
        email_verified: true,
        ...overrides,
      },
      { typ: "oauth-id-jag+jwt" },
    );

  const present = (t: Harness, assertion: string) =>
    register(t, { type: "identity_assertion", assertion_type: ID_JAG, assertion });

  const start = () => setup({ identity: testIdentity, providers: trusted() });

  it("refuses a provider that is not on the list", async () => {
    const t = setup({ identity: testIdentity });
    await refused(await present(t, await idJag(t)), 400, "issuer_not_enabled");
  });

  it("asks the person to confirm the first link, then trusts the pair", async () => {
    const t = start();
    const response = await present(t, await idJag(t));
    const stepUp = await refused(response, 401, "interaction_required");
    expect(response.headers.get("www-authenticate")).toMatch(/^AgentAuth error="interaction_required"/);
    expect(stepUp).toMatchObject({ registration_type: "identity_assertion", post_claim_scopes: ["api.read", "api.write"] });
    expect(stepUp.identity_assertion).toBeUndefined();

    // The page names the provider with the owner's label for it.
    const html = await (await t.claimPage(stepUp.claim, ALICE)).text();
    expect(html).toContain("<strong>Acme Assistant</strong>");

    expect((await t.approve(stepUp.claim, MALLORY)).status).toBe(403);
    expect((await t.approve(stepUp.claim, ALICE, { scopes: ["api.write"] })).status).toBe(200);
    const token = await body(await poll(t, stepUp.claim_token));
    expect(token.scope).toBe("api.read api.write");

    const next = await present(t, await idJag(t));
    expect(next.status).toBe(200);
    const linked = await body(next);
    expect(linked).toMatchObject({
      registration_id: stepUp.registration_id,
      registration_type: "identity_assertion",
      scopes: ["api.read", "api.write"],
    });
    expect((await body(await exchange(t, linked.identity_assertion))).scope).toBe("api.read api.write");
  });

  it("tells an owner who keeps the keys which provider the registration came through", async () => {
    const approvals: KeyApproval[] = [];
    const connect = async (approval: KeyApproval) => void approvals.push(approval);
    const t = setup({ identity: testIdentity, providers: trusted(), apiKeys: { scopes: ["api.write"], automatic: "A key is made for you.", connect } });
    const stepUp = await refused(await present(t, await idJag(t)), 401, "interaction_required");
    expect((await t.approve(stepUp.claim, ALICE, { scopes: ["api.write"] })).status).toBe(200);
    expect(approvals.map(({ agent }) => agent)).toEqual([
      { standard: "auth.md", registrationId: stepUp.registration_id, providerIssuer: PROVIDER },
    ]);
  });

  it("reuses one registration while the link is unconfirmed", async () => {
    const t = start();
    const first = await body(await present(t, await idJag(t)));
    const second = await body(await present(t, await idJag(t)));
    expect(second.registration_id).toBe(first.registration_id);
    // The newer ceremony replaces the older one.
    expect((await t.claimPage(first.claim, ALICE)).status).toBe(410);
    await refused(await poll(t, first.claim_token), 400, "expired_token");
    expect((await t.approve(second.claim, ALICE)).status).toBe(200);
  });

  it("makes one registration when two first requests for one person arrive together", async () => {
    const t = start();
    const [first, second] = await Promise.all([present(t, await idJag(t)), present(t, await idJag(t))]);
    const bodies = [await body(first), await body(second)];
    const made = bodies.filter((answer) => answer.registration_id);
    // Either both saw the one registration, or the loser was told to send again.
    expect(new Set(made.map((answer) => answer.registration_id)).size).toBe(1);
    for (const response of [first, second]) expect([401, 503]).toContain(response.status);
    const again = await body(await present(t, await idJag(t)));
    expect(again.registration_id).toBe(made[0]!.registration_id);
  });

  it("keeps the same provider subject apart from another provider's", async () => {
    const elsewhere = await makeSigner("https://other-provider.example");
    const t = setup({
      identity: testIdentity,
      providers: [...trusted(), { issuer: elsewhere.issuer, name: "Other", keys: { jwks: elsewhere.jwks } }],
    });
    const stepUp = await body(await present(t, await idJag(t)));
    await t.approve(stepUp.claim, ALICE);

    const sameSubject = await present(t, await idJag(t, { iss: elsewhere.issuer }, elsewhere));
    await refused(sameSubject, 401, "interaction_required");
  });

  it("sends the agent back to its provider when the sign-in is stale", async () => {
    const t = start();
    const now = t.clock.seconds();
    for (const auth_time of [undefined, now - 2 * 3600, now + 600]) {
      const response = await present(t, await idJag(t, { auth_time }));
      const json = await refused(response, 401, "login_required");
      expect(json.max_age).toBe(3600);
      expect(response.headers.get("www-authenticate")).toContain('max_age="3600"');
    }
  });

  it("refuses an ID-JAG whose sign-in is later than the ID-JAG itself", async () => {
    const t = start();
    const now = t.clock.seconds();
    const impossible = await idJag(t, { iat: now - 200, auth_time: now - 30 });
    const json = await refused(await present(t, impossible), 400, "invalid_request");
    expect(json.error_description).toMatch(/auth_time is later than the ID-JAG itself/);
    // Within the allowance for two clocks that disagree, it is taken.
    await refused(await present(t, await idJag(t, { iat: now - 60, auth_time: now - 30 })), 401, "interaction_required");
  });

  it("checks freshness even for a pair it already trusts", async () => {
    const t = start();
    const stepUp = await body(await present(t, await idJag(t)));
    await t.approve(stepUp.claim, ALICE);
    await refused(await present(t, await idJag(t, { auth_time: t.clock.seconds() - 2 * 3600 })), 401, "login_required");
  });

  it("refuses an ID-JAG that is unsigned by the provider, unverified, misaddressed or mistyped", async () => {
    const t = start();
    await refused(await present(t, await idJag(t, {}, stranger)), 400, "invalid_request");
    await refused(await present(t, await idJag(t, { email_verified: false })), 400, "invalid_request");
    await refused(await present(t, await idJag(t, { email: undefined })), 400, "invalid_request");
    await refused(await present(t, await idJag(t, { aud: "https://elsewhere.example" })), 400, "invalid_request");
    await refused(await present(t, await idJag(t, { exp: t.clock.seconds() - 120 })), 400, "invalid_request");
    const untyped = await provider.sign({ iss: PROVIDER, sub: "x", aud: RESOURCE, iat: 1, exp: 9e9, jti: "j" });
    await refused(await present(t, untyped), 400, "invalid_request");
    await refused(await register(t, { type: "identity_assertion", assertion_type: "verified_email", assertion: "x" }), 400, "invalid_request");
    await refused(await present(t, "not-a-jwt"), 400, "invalid_request");
  });

  it("refuses an ID-JAG addressed to another service as well", async () => {
    const t = start();
    const shared = await idJag(t, { aud: ["https://other-service.example", RESOURCE] });
    await refused(await present(t, shared), 400, "invalid_request");
  });

  it("answers 503 when the provider's keys do not load", async () => {
    const t = setup({
      identity: testIdentity,
      providers: [{ issuer: PROVIDER, name: "Acme Assistant", keys: { jwksUri: `${PROVIDER}/keys.json` } }],
      fetch: (async () => new Response("down", { status: 503 })) as typeof fetch,
    });
    await refused(await present(t, await idJag(t)), 503, "temporarily_unavailable");
  });

  it("accepts an ID-JAG once", async () => {
    const t = start();
    const assertion = await idJag(t);
    await refused(await present(t, assertion), 401, "interaction_required");
    await refused(await present(t, assertion), 400, "invalid_request");
  });

  describe("when the owner lets a provider's word create an account", () => {
    /** A sign-in system with accounts that can be looked up and created. */
    function accounts(existing: string[] = []) {
      const created: NewPerson[] = [];
      const emails = new Set(existing);
      const identity: Identity = {
        ...testIdentity,
        findByEmail: async (email) => (emails.has(email) ? { id: `user_${email}`, email, emailVerified: true } : null),
        create: async (person) => {
          created.push(person);
          emails.add(person.email);
          return { id: `new_${person.email}`, email: person.email, emailVerified: true };
        },
      };
      return { identity, created };
    }
    const withAccounts = (existing?: string[], options: Parameters<typeof setup>[0] = {}) => {
      const { identity, created } = accounts(existing);
      return { t: setup({ identity, providers: trusted(), ...options }), created };
    };

    it("creates one for an email nobody has, and lets the agent straight in", async () => {
      const { t, created } = withAccounts();
      const response = await present(t, await idJag(t, { email: "New.Person@Example.com", name: "New Person" }));
      expect(response.status).toBe(200);
      const registered = await body(response);
      expect(registered).toMatchObject({ registration_type: "identity_assertion", scopes: ["api.read", "api.write"] });
      expect(registered.claim).toBeUndefined();
      expect(created).toEqual([
        {
          email: "new.person@example.com",
          name: "New Person",
          provider: { issuer: PROVIDER, name: "Acme Assistant", subject: "provider-user-1" },
        },
      ]);
      expect(t.events).toContainEqual({
        type: "account.created",
        registrationId: registered.registration_id,
        personId: "new_new.person@example.com",
      });

      const token = await body(await exchange(t, registered.identity_assertion));
      expect(token.scope).toBe("api.read api.write");
    });

    it("hands the new person to the owner's credential function when the agent calls the API", async () => {
      const asked: CredentialRequest[] = [];
      const { t } = withAccounts([], {
        upstream: { url: "https://api.internal.example" },
        upstreamFetch: (async () => Response.json({ ok: true })) as typeof fetch,
        credential: async (request) => (asked.push(request), "sk_for_new_account"),
      });
      const { identity_assertion } = await body(await present(t, await idJag(t, { email: "new@example.com" })));
      const { access_token } = await body(await exchange(t, identity_assertion));
      const call = await t.valet.handle(new Request(`${ISSUER}/api/projects`, { headers: { authorization: `Bearer ${access_token}` } }));
      expect(call.status).toBe(200);
      expect(asked[0]!.person).toEqual({ id: "new_new@example.com", email: "new@example.com" });
    });

    it("creates it once: the next ID-JAG for the same person finds the link", async () => {
      const { t, created } = withAccounts();
      const first = await body(await present(t, await idJag(t, { email: "new@example.com" })));
      const second = await body(await present(t, await idJag(t, { email: "new@example.com" })));
      expect(second.registration_id).toBe(first.registration_id);
      expect(created).toHaveLength(1);
    });

    it("still asks the person to confirm when the email already has an account", async () => {
      const { t, created } = withAccounts(["alice@example.com"]);
      await refused(await present(t, await idJag(t)), 401, "interaction_required");
      expect(created).toEqual([]);
    });

    it("creates nothing for an ID-JAG that fails any check", async () => {
      const { t, created } = withAccounts();
      await present(t, await idJag(t, { email: "new@example.com", email_verified: false }));
      await present(t, await idJag(t, { email: "new@example.com", auth_time: t.clock.seconds() - 7200 }));
      await present(t, await idJag(t, { email: "new@example.com" }, stranger));
      const used = await idJag(t, { sub: "someone-else" });
      await present(t, used);
      await present(t, await idJag(t, { email: "new@example.com", jti: (await import("jose")).decodeJwt(used).jti }));
      expect(created.map((person) => person.email)).toEqual(["alice@example.com"]);
    });

    it("will not start with only one of the two halves, which would do nothing", () => {
      const { identity } = accounts();
      const { create: _create, ...lookupOnly } = identity;
      const { findByEmail: _find, ...createOnly } = identity;
      expect(() => setup({ identity: lookupOnly, providers: trusted() })).toThrow(/only work together/);
      expect(() => setup({ identity: createOnly, providers: trusted() })).toThrow(/only work together/);
    });

    it("issues nothing when the owner's function fails", async () => {
      const { identity } = accounts();
      const failing: Identity = { ...identity, create: async () => { throw new Error("signups are closed"); } };
      const t = setup({ identity: failing, providers: trusted() });
      const response = await present(t, await idJag(t, { email: "new@example.com" }));
      expect(response.status).toBe(500);
      expect(await response.text()).not.toContain("signups are closed");
      expect(await t.storage.registrations.findByProvider(PROVIDER, "provider-user-1")).toBeNull();
    });
  });

  describe("an issuer that is both a provider and a WAG platform", () => {
    const both = () => {
      const platform: Platform = { id: "acme", issuer: PROVIDER, keys: { jwks: provider.jwks }, scopes: ["api.read", "api.write"] };
      return setup({ identity: testIdentity, providers: trusted(), platforms: [platform] });
    };

    it("cannot pass an ID-JAG off as a workload grant", async () => {
      const t = both();
      const response = await exchange(t, await idJag(t, { aud: ISSUER }));
      await refused(response, 400, "invalid_grant");
    });

    it("cannot pass a workload grant off as an ID-JAG", async () => {
      const t = both();
      const wag = await provider.sign({
        iss: PROVIDER,
        sub: "agent-1",
        aud: ISSUER,
        iat: t.clock.seconds(),
        exp: t.clock.seconds() + 300,
        jti: "wag-1",
        email: "alice@example.com",
        email_verified: true,
        auth_time: t.clock.seconds(),
      });
      await refused(await present(t, wag), 400, "invalid_request");
    });
  });
});

describe("signing a person out of everything", () => {
  const claimed = async () => {
    const t = setup({ identity: testIdentity, providers: trusted() });
    const registered = await body(await register(t, { type: "service_auth", login_hint: "alice@example.com" }));
    await t.approve(registered.claim, ALICE, { scopes: ["api.write"] });
    const tokens = await body(await poll(t, registered.claim_token));
    return { t, registered, tokens };
  };

  it("ends an agent they claimed: its assertion, its claim token and the pass it holds", async () => {
    const { t, registered, tokens } = await claimed();
    expect(await t.valet.verifyAccessToken(tokens.access_token)).not.toBeNull();

    await t.valet.signOut({ person: "user_alice" });
    expect(await t.valet.verifyAccessToken(tokens.access_token)).toBeNull();
    await refused(await exchange(t, tokens.identity_assertion), 400, "invalid_grant");
    await refused(await poll(t, registered.claim_token), 400, "expired_token");
  });

  it("leaves other people's agents alone, and lets the person approve an agent again", async () => {
    const { t, tokens } = await claimed();
    await t.valet.signOut({ person: "user_mallory" });
    expect((await exchange(t, tokens.identity_assertion)).status).toBe(200);

    await t.valet.signOut({ person: "user_alice" });
    const again = await body(await register(t, { type: "service_auth", login_hint: "alice@example.com" }));
    await t.approve(again.claim, ALICE);
    expect((await poll(t, again.claim_token)).status).toBe(200);
  });

  it("makes a provider's link count for nothing until the person confirms it again", async () => {
    const t = setup({ identity: testIdentity, providers: trusted() });
    const idJag = (jti: string) =>
      provider.sign(
        {
          iss: PROVIDER,
          sub: "provider-user-1",
          aud: RESOURCE,
          iat: t.clock.seconds(),
          exp: t.clock.seconds() + 300,
          jti,
          auth_time: t.clock.seconds() - 60,
          email: "alice@example.com",
          email_verified: true,
        },
        { typ: "oauth-id-jag+jwt" },
      );
    const present = async (jti: string) => register(t, { type: "identity_assertion", assertion_type: ID_JAG, assertion: await idJag(jti) });

    const first = await body(await present("j1"));
    await t.approve(first.claim, ALICE);
    expect((await present("j2")).status).toBe(200);

    const linked = await body(await present("j2b"));
    const pass = (await body(await exchange(t, linked.identity_assertion))).access_token;
    expect(await t.valet.verifyAccessToken(pass)).not.toBeNull();

    await t.valet.signOut({ person: "user_alice" });
    expect(await t.valet.verifyAccessToken(pass)).toBeNull();
    const after = await present("j3");
    await refused(after, 401, "interaction_required");
    // Asking again must not bring back what the sign-out ended: neither the pass nor the assertion.
    expect(await t.valet.verifyAccessToken(pass)).toBeNull();
    await refused(await exchange(t, linked.identity_assertion), 400, "invalid_grant");
  });

  it("refuses a pass for a registration that needs a person and has none", async () => {
    const { t, registered, tokens } = await claimed();
    // The record loses its person some other way, a bad write for one, with the epoch unchanged.
    const row = (await t.storage.registrations.find(registered.registration_id))!;
    const { claimedBy: _gone, claimedGeneration: _generation, ...unclaimed } = row;
    await t.storage.registrations.save(unclaimed);
    expect(await t.valet.verifyAccessToken(tokens.access_token)).toBeNull();
  });
});

describe("assertions in our own name", () => {
  it("must be signed by our key", async () => {
    const t = setup({ anonymous: { scopes: ["api.read"] } });
    const { registration_id } = await body(await register(t, { type: "anonymous" }));
    const forger = await makeSigner(ISSUER);
    const forged = await forger.sign(
      { iss: ISSUER, aud: ISSUER, sub: registration_id, iat: t.clock.seconds(), exp: t.clock.seconds() + 300, jti: "j", epoch: 0 },
      { typ: "oauth-id-jag+jwt" },
    );
    await refused(await exchange(t, forged), 400, "invalid_grant");
  });

  it("cannot be an access token played back", async () => {
    const t = setup({ anonymous: { scopes: ["api.read"] } });
    const { identity_assertion } = await body(await register(t, { type: "anonymous" }));
    const { access_token } = await body(await exchange(t, identity_assertion));
    await refused(await exchange(t, access_token), 400, "invalid_grant");
    // And an identity assertion is not an access token.
    expect(await t.valet.verifyAccessToken(identity_assertion)).toBeNull();
  });
});

describe("revoking a pass", () => {
  const revoke = (t: Harness, fields: Record<string, string>) =>
    t.valet.handle(new Request(`${ISSUER}/oauth/revoke`, { method: "POST", body: new URLSearchParams(fields) }));

  const withPass = async () => {
    const t = setup({ anonymous: { scopes: ["api.read"] } });
    const registration = await body(await register(t, { type: "anonymous" }));
    const pass = (await body(await exchange(t, registration.identity_assertion))).access_token as string;
    return { t, registration, pass };
  };

  it("ends the one pass, and leaves the agent able to get another", async () => {
    const { t, registration, pass } = await withPass();
    const other = (await body(await exchange(t, registration.identity_assertion))).access_token as string;

    const response = await revoke(t, { token: pass, token_type_hint: "access_token" });
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("");
    expect(await t.valet.verifyAccessToken(pass)).toBeNull();
    expect(await t.valet.verifyAccessToken(other)).not.toBeNull();
    expect(t.events).toContainEqual({ type: "token.revoked", standard: "auth.md", subject: registration.registration_id });

    // Only the pass ended. The assertion still exchanges, as the standard has it.
    const next = (await body(await exchange(t, registration.identity_assertion))).access_token as string;
    expect(await t.valet.verifyAccessToken(next)).not.toBeNull();
  });

  it("answers 200 when asked twice, and for a token it never issued", async () => {
    const { t, pass } = await withPass();
    expect((await revoke(t, { token: pass })).status).toBe(200);
    expect((await revoke(t, { token: pass })).status).toBe(200);
    expect((await revoke(t, { token: "made-up" })).status).toBe(200);

    const forged = await provider.sign({ ...decodeJwt(pass), jti: "forged" }, { typ: "at+jwt" });
    expect((await revoke(t, { token: forged })).status).toBe(200);
    expect(t.events.filter((event) => event.type === "token.revoked")).toHaveLength(2);
  });

  it("does nothing for a pass that has already expired", async () => {
    const { t, pass } = await withPass();
    t.clock.advance(301);
    expect((await revoke(t, { token: pass })).status).toBe(200);
    expect(t.events.filter((event) => event.type === "token.revoked")).toEqual([]);
  });

  it("remembers a revoked pass only until it would have expired", async () => {
    const { t, pass } = await withPass();
    const kept: [string, Date][] = [];
    const increment = t.storage.counters.increment;
    t.storage.counters.increment = (key, expiresAt) => {
      kept.push([key, expiresAt]);
      return increment(key, expiresAt);
    };
    await revoke(t, { token: pass });

    const { jti, exp } = decodeJwt(pass);
    expect(kept).toHaveLength(1);
    expect(kept[0]![0]).toMatch(new RegExp(`:pass-revoked:${jti}$`));
    // A minute past the pass's own end, so one checked in its last second is still refused.
    expect(kept[0]![1]).toEqual(new Date((exp! + 60) * 1000));
    t.clock.advance(400);
    expect(await t.storage.counters.read(kept[0]![0])).toBe(0);
  });

  it("refuses a request with no token, or in the wrong form", async () => {
    const { t, pass } = await withPass();
    await refused(await revoke(t, {}), 400, "invalid_request");
    await refused(await t.postJson("/oauth/revoke", { token: pass }), 400, "invalid_request");
    expect(await t.valet.verifyAccessToken(pass)).not.toBeNull();
  });
});

describe("a provider's security events", () => {
  const REVOKED = "https://schemas.workos.com/events/agent/auth/identity/assertion/revoked";

  const idJag = (t: Harness, overrides: Record<string, unknown> = {}) =>
    provider.sign(
      {
        iss: PROVIDER,
        sub: "provider-user-1",
        aud: RESOURCE,
        iat: t.clock.seconds(),
        exp: t.clock.seconds() + 300,
        jti: crypto.randomUUID(),
        auth_time: t.clock.seconds() - 60,
        email: "alice@example.com",
        email_verified: true,
        ...overrides,
      },
      { typ: "oauth-id-jag+jwt" },
    );
  const present = async (t: Harness, assertion?: string) =>
    register(t, { type: "identity_assertion", assertion_type: ID_JAG, assertion: assertion ?? (await idJag(t)) });

  /** A Security Event Token. Pass `undefined` to leave a claim out. */
  const event = (t: Harness, overrides: Record<string, unknown> = {}, signer = provider, typ = "secevent+jwt") =>
    signer.sign(
      { iss: PROVIDER, sub: "provider-user-1", aud: ISSUER, iat: t.clock.seconds(), jti: crypto.randomUUID(), events: { [REVOKED]: {} }, ...overrides },
      { typ },
    );
  const notify = (t: Harness, token: string, type = "application/secevent+jwt") =>
    t.valet.handle(new Request(`${ISSUER}/agent/event/notify`, { method: "POST", headers: { "content-type": type }, body: token }));

  /** A person has confirmed the link, and the agent holds a pass, an assertion and a claim token. */
  const linked = async () => {
    const t = setup({ identity: testIdentity, providers: trusted() });
    const first = await body(await present(t));
    await t.approve(first.claim, ALICE, { scopes: ["api.write"] });
    const tokens = await body(await poll(t, first.claim_token));
    expect(await t.valet.verifyAccessToken(tokens.access_token)).not.toBeNull();
    return { t, first, tokens };
  };

  async function turnedAway(response: Response, err: string) {
    expect(response.status).toBe(400);
    expect(response.headers.get("content-language")).toBe("en");
    expect(response.headers.get("content-type")).toBe("application/json");
    const json = await body(response);
    expect(json.err).toBe(err);
    expect(typeof json.description).toBe("string");
    return json.description as string;
  }

  it("ends the assertion, every pass from it, and the claim token that would hand out more", async () => {
    const { t, first, tokens } = await linked();
    t.clock.advance(5);
    const response = await notify(t, await event(t));
    expect(response.status).toBe(202);
    expect(await response.text()).toBe("");

    expect(await t.valet.verifyAccessToken(tokens.access_token)).toBeNull();
    await refused(await exchange(t, tokens.identity_assertion), 400, "invalid_grant");
    await refused(await poll(t, first.claim_token), 400, "expired_token");
    expect(t.events).toContainEqual({ type: "registration.revoked", registrationId: first.registration_id, issuer: PROVIDER });
  });

  it("lets the agent back in on an ID-JAG minted afterwards, with nobody asked again", async () => {
    const { t, first } = await linked();
    t.clock.advance(5);
    await notify(t, await event(t));
    t.clock.advance(5);

    const again = await present(t);
    expect(again.status).toBe(200);
    const fresh = await body(again);
    expect(fresh).toMatchObject({ registration_id: first.registration_id, scopes: ["api.read", "api.write"] });
    expect((await exchange(t, fresh.identity_assertion)).status).toBe(200);
  });

  it("refuses an ID-JAG minted before the revocation, which would undo it", async () => {
    const { t } = await linked();
    t.clock.advance(5);
    const early = await idJag(t);
    const sameSecond = await idJag(t);
    await notify(t, await event(t));
    t.clock.advance(5);

    const json = await refused(await present(t, early), 400, "invalid_request");
    expect(json.error_description).toMatch(/before the provider revoked/);
    await refused(await present(t, sameSecond), 400, "invalid_request");
  });

  it("does the work once when the provider sends the same event again", async () => {
    const { t } = await linked();
    t.clock.advance(5);
    const sent = await event(t);
    const earlier = await event(t, { iat: t.clock.seconds() - 3 });
    expect((await notify(t, sent)).status).toBe(202);
    t.clock.advance(5);
    const fresh = await body(await present(t));

    // The provider never saw our answer and tries again. What was issued since is left alone.
    expect((await notify(t, sent)).status).toBe(202);
    // So is it when a different event arrives late that speaks of an earlier moment.
    expect((await notify(t, earlier)).status).toBe(202);
    expect((await exchange(t, fresh.identity_assertion)).status).toBe(200);
    expect(t.events.filter((seen) => seen.type === "registration.revoked")).toHaveLength(1);
  });

  it("remembers a revocation for someone it has never met, so an ID-JAG from before it is refused", async () => {
    const t = setup({ identity: testIdentity, providers: trusted() });
    const early = await idJag(t);
    t.clock.advance(5);
    expect((await notify(t, await event(t))).status).toBe(202);
    expect(t.events).toEqual([]);

    const json = await refused(await present(t, early), 400, "invalid_request");
    expect(json.error_description).toMatch(/before the provider revoked/);

    // One the provider mints afterwards starts the usual confirmation, and counts as a new registration.
    t.clock.advance(5);
    const pending = await body(await present(t));
    expect(pending.error).toBe("interaction_required");
    expect(t.events.filter((seen) => seen.type === "registration.created")).toHaveLength(1);
    expect((await t.approve(pending.claim, ALICE)).status).toBe(200);
    expect((await poll(t, pending.claim_token)).status).toBe(200);
  });

  it("keeps a revocation at least as long as an ID-JAG from before it could still be presented", async () => {
    // A claim window far shorter than the hour an ID-JAG's sign-in may be old.
    const t = setup({ identity: testIdentity, providers: trusted(), lifetimes: { claimWindowSeconds: 900, userCodeSeconds: 600 } });
    const at = t.clock.seconds();
    const outlasts = new Date((at + 3600) * 1000);

    // For someone never met: the empty registration.
    await notify(t, await event(t, { sub: "provider-user-9" }));
    const marker = await t.storage.registrations.findByProvider(PROVIDER, "provider-user-9");
    expect(marker!.expiresAt!.getTime()).toBeGreaterThan(outlasts.getTime());

    // For a confirmation under way, whose own window closes in minutes.
    const pending = await body(await present(t));
    await notify(t, await event(t));
    const stored = await t.storage.registrations.find(pending.registration_id);
    expect(stored!.expiresAt!.getTime()).toBeGreaterThan(outlasts.getTime());

    // A new ID-JAG starts the confirmation again. Its short window must not bring the end forward.
    t.clock.advance(5);
    const again = await body(await present(t));
    expect(again.error).toBe("interaction_required");
    const restarted = await t.storage.registrations.find(pending.registration_id);
    expect(restarted!.expiresAt!.getTime()).toBeGreaterThan(outlasts.getTime());
    // The claim itself still ends when the short window does.
    expect(Date.parse(again.claim_token_expires)).toBe((t.clock.seconds() + 900) * 1000);

    // Once claimed a registration is kept for good, so there is nothing to push back.
    const { t: other, first } = await linked();
    await notify(other, await event(other));
    expect((await other.storage.registrations.find(first.registration_id))!.expiresAt).toBeUndefined();
  });

  it("tells the owner nothing about a record that only ever held a revocation", async () => {
    const t = setup({ identity: testIdentity, providers: trusted() });
    await notify(t, await event(t));
    t.clock.advance(5);
    const second = await event(t);
    await notify(t, second);
    expect(t.events).toEqual([]);
    const marker = await t.storage.registrations.findByProvider(PROVIDER, "provider-user-1");
    expect(marker).toMatchObject({ epoch: 0, revokedAt: new Date(t.clock.seconds() * 1000) });
  });

  it("will not let an ID-JAG from before a revocation create an account, where the owner allows that", async () => {
    const people: string[] = [];
    const identity: Identity = {
      ...testIdentity,
      findByEmail: async (email) => (people.includes(email) ? { id: `user_${email}`, email, emailVerified: true } : null),
      create: async ({ email }) => {
        people.push(email);
        return { id: `user_${email}`, email, emailVerified: true };
      },
    };
    const t = setup({ identity, providers: trusted() });
    const early = await idJag(t, { email: "new@example.com" });
    t.clock.advance(5);
    await notify(t, await event(t));

    await refused(await present(t, early), 400, "invalid_request");
    expect(people).toEqual([]);
    t.clock.advance(5);
    expect((await present(t, await idJag(t, { email: "new@example.com" }))).status).toBe(200);
    expect(people).toEqual(["new@example.com"]);
  });

  it("does not let an event sent again reach a registration made since", async () => {
    const t = setup({ identity: testIdentity, providers: trusted() });
    const sent = await event(t);
    expect((await notify(t, sent)).status).toBe(202);
    t.clock.advance(5);
    const pending = await body(await present(t));

    expect((await notify(t, sent)).status).toBe(202);
    expect((await t.approve(pending.claim, ALICE)).status).toBe(200);
    expect((await poll(t, pending.claim_token)).status).toBe(200);
  });

  it("does the work when an event is sent again after a write that lost a race", async () => {
    const { t, first, tokens } = await linked();
    const save = t.storage.registrations.save;
    t.storage.registrations.save = async () => {
      throw new StaleWrite();
    };
    const sent = await event(t);
    expect((await notify(t, sent)).status).toBe(503);
    expect(await t.valet.verifyAccessToken(tokens.access_token)).not.toBeNull();

    t.storage.registrations.save = save;
    expect((await notify(t, sent)).status).toBe(202);
    expect(await t.valet.verifyAccessToken(tokens.access_token)).toBeNull();
    expect(first.registration_id).toMatch(/^reg_/);
  });

  it("stops a confirmation that was still under way", async () => {
    const t = setup({ identity: testIdentity, providers: trusted() });
    const pending = await body(await present(t));
    expect((await notify(t, await event(t))).status).toBe(202);

    expect((await t.approve(pending.claim, ALICE)).status).not.toBe(200);
    await refused(await poll(t, pending.claim_token), 400, "expired_token");
    expect((await t.storage.registrations.find(pending.registration_id))?.claimedBy).toBeUndefined();
  });

  it("leaves everyone else alone, and takes an event about someone it has never met", async () => {
    const { t, tokens } = await linked();
    expect((await notify(t, await event(t, { sub: "provider-user-2" }))).status).toBe(202);
    expect(await t.valet.verifyAccessToken(tokens.access_token)).not.toBeNull();
    expect(t.events.filter((seen) => seen.type === "registration.revoked")).toEqual([]);
  });

  it("accepts a kind of event it has nothing to do for", async () => {
    const { t, tokens } = await linked();
    const other = await event(t, { events: { "https://schemas.openid.net/secevent/risc/event-type/account-enabled": {} } });
    expect((await notify(t, other)).status).toBe(202);
    expect(await t.valet.verifyAccessToken(tokens.access_token)).not.toBeNull();
  });

  it("accepts an event addressed to several services, and one addressed to the API", async () => {
    const { t, tokens } = await linked();
    expect((await notify(t, await event(t, { aud: RESOURCE, sub: "nobody" }))).status).toBe(202);
    expect((await notify(t, await event(t, { aud: ["https://other-service.example", ISSUER] }))).status).toBe(202);
    expect(await t.valet.verifyAccessToken(tokens.access_token)).toBeNull();
  });

  it("refuses an event it cannot trust, in the shape the standard gives", async () => {
    const { t, tokens } = await linked();
    const now = t.clock.seconds();
    const cases: [string, string | Promise<string>, string][] = [
      ["signed by someone else", event(t, {}, stranger), "authentication_failed"],
      ["past its own expiry", event(t, { exp: now - 3600 }), "authentication_failed"],
      ["addressed to another service", event(t, { aud: "https://other-service.example" }), "invalid_audience"],
      ["typed as a plain JWT", event(t, {}, provider, "JWT"), "invalid_request"],
      ["typed as an ID-JAG", event(t, {}, provider, "oauth-id-jag+jwt"), "invalid_request"],
      ["with no events", event(t, { events: undefined }), "invalid_request"],
      ["with an empty events object", event(t, { events: {} }), "invalid_request"],
      ["with events as a list", event(t, { events: [REVOKED] }), "invalid_request"],
      ["with no subject", event(t, { sub: undefined }), "invalid_request"],
      ["with no ID", event(t, { jti: undefined }), "invalid_request"],
      ["with no issue time", event(t, { iat: undefined }), "invalid_request"],
      ["issued in the future", event(t, { iat: now + 3600 }), "invalid_request"],
      ["issued more than a day ago", event(t, { iat: now - 25 * 3600 }), "invalid_request"],
      ["that is not a JWT", "nope", "invalid_request"],
      ["that is empty", "", "invalid_request"],
    ];
    for (const [name, token, err] of cases) {
      const description = await turnedAway(await notify(t, await token), err);
      expect(description, name).not.toContain("provider-user-1");
    }
    await turnedAway(await notify(t, await event(t), "application/jwt"), "invalid_request");
    await turnedAway(await notify(t, await event(t, { iss: "https://unknown.example" })), "invalid_issuer");
    expect(await t.valet.verifyAccessToken(tokens.access_token)).not.toBeNull();
  });

  it("takes events from nobody when no one can sign in", async () => {
    const t = setup({ providers: trusted(), anonymous: { scopes: ["api.read"] } });
    await turnedAway(await notify(t, await event(t)), "invalid_issuer");
  });

  it("asks the provider to send again when its keys do not load", async () => {
    const t = setup({
      identity: testIdentity,
      providers: [{ issuer: PROVIDER, name: "Acme Assistant", keys: { jwksUri: `${PROVIDER}/keys.json` } }],
      fetch: (async () => new Response("down", { status: 503 })) as typeof fetch,
    });
    const response = await notify(t, await event(t));
    expect(response.status).toBe(503);
    expect(response.headers.get("retry-after")).toBe("30");
  });

  it("answers only a POST", async () => {
    const t = setup({ identity: testIdentity, providers: trusted() });
    expect((await t.valet.handle(new Request(`${ISSUER}/agent/event/notify`))).status).toBe(405);
  });
});
