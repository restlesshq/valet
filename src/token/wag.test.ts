import { SignJWT, createLocalJWKSet, decodeJwt, decodeProtectedHeader, jwtVerify } from "jose";
import { beforeAll, describe, expect, it } from "vitest";

import type { Platform } from "../storage.js";
import { ISSUER, JWT_BEARER, RESOURCE, body, makeSigner, setup, type Harness, type Signer } from "../testing/harness.js";

const PLATFORM = "https://acme.agents.platform.example";

let acme: Signer;
let other: Signer;

beforeAll(async () => {
  acme = await makeSigner(PLATFORM);
  other = await makeSigner(PLATFORM);
});

const platform = (overrides: Partial<Platform> = {}): Platform => ({
  id: "acme",
  issuer: PLATFORM,
  keys: { jwks: acme.jwks },
  scopes: ["api.read", "api.write"],
  ...overrides,
});

/** The claims of a valid grant. Pass `undefined` to leave one out. */
function claims(t: Harness, overrides: Record<string, unknown> = {}) {
  return {
    iss: PLATFORM,
    sub: "agent/7f3d9as3",
    aud: ISSUER,
    iat: t.clock.seconds(),
    exp: t.clock.seconds() + 300,
    jti: crypto.randomUUID(),
    ...overrides,
  };
}

const grant = (t: Harness, assertion: string, extra: Record<string, string> = {}) =>
  t.token({ grant_type: JWT_BEARER, assertion, ...extra });

async function refusal(response: Response, error: string) {
  expect(response.status).toBe(400);
  const json = await body(response);
  expect(json.error).toBe(error);
  expect(json.access_token).toBeUndefined();
  return json.error_description as string;
}

describe("the workload authorization grant", () => {
  it("issues a token to an agent it has never seen", async () => {
    const t = setup({ platforms: [platform()] });
    const response = await grant(t, await acme.sign(claims(t)));

    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    const json = await body(response);
    expect(json).toMatchObject({ token_type: "Bearer", expires_in: 300, scope: "api.read api.write" });
    expect(json.refresh_token).toBeUndefined();

    const verified = await t.valet.verifyAccessToken(json.access_token);
    expect(verified).toMatchObject({
      iss: ISSUER,
      aud: RESOURCE,
      sub: "agent:acme:agent/7f3d9as3",
      scope: "api.read api.write",
      exp: t.clock.seconds() + 300,
      valet: { standard: "wag", platform: "acme", agent: "agent/7f3d9as3" },
    });
    expect(await t.storage.agents.find("acme", "agent/7f3d9as3")).not.toBeNull();
    expect(t.events).toContainEqual({
      type: "token.issued",
      standard: "wag",
      subject: "agent:acme:agent/7f3d9as3",
      scopes: ["api.read", "api.write"],
    });
  });

  it("signs tokens anyone can check with the published keys", async () => {
    const t = setup({ platforms: [platform()] });
    const { access_token } = await body(await grant(t, await acme.sign(claims(t))));
    const jwks = await body(await t.valet.handle(new Request(`${ISSUER}/.well-known/jwks.json`)));

    expect(decodeProtectedHeader(access_token)).toMatchObject({ alg: "RS256", typ: "at+jwt", kid: jwks.keys[0].kid });
    expect(jwks.keys[0].d).toBeUndefined();
    const { payload } = await jwtVerify(access_token, createLocalJWKSet(jwks as never), {
      issuer: ISSUER,
      audience: RESOURCE,
      currentDate: t.clock.now(),
    });
    expect(payload.sub).toBe("agent:acme:agent/7f3d9as3");
  });

  it("refuses a platform nobody registered, and says an administrator must act", async () => {
    const t = setup();
    const description = await refusal(await grant(t, await acme.sign(claims(t))), "invalid_grant");
    expect(description).toMatch(/administrator/i);
  });

  it("checks the signature under the registered keys only", async () => {
    const t = setup({ platforms: [platform()] });
    // The forger offers its own key in the header and by URL. Neither is looked at.
    const forged = await other.sign(claims(t), { jwk: other.jwks.keys[0], jku: "https://evil.example/jwks.json" });
    const description = await refusal(await grant(t, forged), "invalid_grant");
    expect(description).toMatch(/platform must/i);
    expect(await t.storage.agents.count("acme")).toBe(0);
  });

  it("refuses a symmetric signature", async () => {
    const t = setup({ platforms: [platform()] });
    const secret = new TextEncoder().encode(JSON.stringify(acme.jwks.keys[0]));
    const forged = await new SignJWT(claims(t)).setProtectedHeader({ alg: "HS256", kid: "key-1" }).sign(secret);
    await refusal(await grant(t, forged), "invalid_grant");
  });

  it("wants `aud` to be our issuer as one exact string", async () => {
    const t = setup({ platforms: [platform()] });
    for (const aud of [`${ISSUER}/oauth/token`, [ISSUER], [ISSUER, "https://elsewhere.example"], `${ISSUER}/`]) {
      await refusal(await grant(t, await acme.sign(claims(t, { aud }))), "invalid_grant");
    }
  });

  it("refuses an assertion that is expired, early, long-lived or missing a claim", async () => {
    const t = setup({ platforms: [platform()] });
    const now = t.clock.seconds();
    const bad: Record<string, unknown>[] = [
      { exp: now - 120 },
      { iat: now + 600 },
      { exp: now + 24 * 3600 },
      { jti: undefined },
      { sub: undefined },
      { iat: undefined },
      { exp: undefined },
      { sub: "" },
    ];
    for (const overrides of bad) {
      await refusal(await grant(t, await acme.sign(claims(t, overrides))), "invalid_grant");
    }
    await refusal(await grant(t, "not-a-jwt"), "invalid_grant");
  });

  it("gives the real reason for a refusal", async () => {
    const t = setup({ platforms: [platform()] });
    const now = t.clock.seconds();
    const reasons: [Record<string, unknown>, RegExp][] = [
      [{ exp: now - 120 }, /has expired/],
      [{ nbf: now + 600 }, /`nbf` is in the future/],
      [{ iat: now + 600 }, /`iat` is in the future/],
      [{ iat: "yesterday" }, /wrong type or value/],
      [{ exp: now + 24 * 3600 }, /too far in the future/],
      [{ aud: "https://elsewhere.example" }, /does not name this server/],
      [{ jti: undefined }, /lacks one of/],
    ];
    for (const [overrides, reason] of reasons) {
      expect(await refusal(await grant(t, await acme.sign(claims(t, overrides))), "invalid_grant")).toMatch(reason);
    }
  });

  it("finds the right key when the platform lists several and names none", async () => {
    // Mid-rotation: two keys of one kind, and `kid` is optional.
    const t = setup({ platforms: [platform({ keys: { jwks: { keys: [...other.jwks.keys, ...acme.jwks.keys] } } })] });
    expect((await grant(t, await acme.sign(claims(t), { kid: undefined }))).status).toBe(200);
    expect((await grant(t, await other.sign(claims(t), { kid: undefined }))).status).toBe(200);
    const outsider = await makeSigner(PLATFORM);
    await refusal(await grant(t, await outsider.sign(claims(t), { kid: undefined })), "invalid_grant");
  });

  it("allows a little clock drift", async () => {
    const t = setup({ platforms: [platform()] });
    const now = t.clock.seconds();
    const response = await grant(t, await acme.sign(claims(t, { iat: now + 30, exp: now - 30 })));
    expect(response.status).toBe(200);
  });

  it("accepts an assertion once", async () => {
    const t = setup({ platforms: [platform()] });
    const assertion = await acme.sign(claims(t));
    expect((await grant(t, assertion)).status).toBe(200);
    const description = await refusal(await grant(t, assertion), "invalid_grant");
    expect(description).toMatch(/already been used/);
  });

  it("does not spend an assertion on a request it refuses", async () => {
    const t = setup({ platforms: [platform()] });
    const assertion = await acme.sign(claims(t));
    await refusal(await grant(t, assertion, { resource: "https://other.example/" }), "invalid_target");
    expect((await grant(t, assertion, { resource: RESOURCE })).status).toBe(200);
  });

  describe("scopes", () => {
    it("grants what the platform asserted, when the registration allows it", async () => {
      const t = setup({ platforms: [platform()] });
      const response = await grant(t, await acme.sign(claims(t, { scope: "api.read" })));
      expect((await body(response)).scope).toBe("api.read");
    });

    it("lets the request narrow what the platform asserted, and never widen it", async () => {
      const t = setup({ platforms: [platform()] });
      const narrowed = await grant(t, await acme.sign(claims(t, { scope: "api.read api.write" })), { scope: "api.read" });
      expect((await body(narrowed)).scope).toBe("api.read");

      const widened = await grant(t, await acme.sign(claims(t, { scope: "api.read" })), { scope: "api.read api.write" });
      await refusal(widened, "invalid_scope");
    });

    it("never grants past the registration", async () => {
      const t = setup({ platforms: [platform({ scopes: ["api.read"] })] });
      const response = await grant(t, await acme.sign(claims(t, { scope: "api.read api.write" })));
      expect((await body(response)).scope).toBe("api.read");

      const description = await refusal(await grant(t, await acme.sign(claims(t, { scope: "api.write" }))), "invalid_scope");
      expect(description).toMatch(/administrator/i);
    });

    it("ignores a registered scope the API does not define", async () => {
      const t = setup({ platforms: [platform({ scopes: ["api.read", "admin"] })] });
      const response = await grant(t, await acme.sign(claims(t)));
      expect((await body(response)).scope).toBe("api.read");
    });

    it("refuses a scope claim that is not a string", async () => {
      const t = setup({ platforms: [platform()] });
      await refusal(await grant(t, await acme.sign(claims(t, { scope: ["api.read"] }))), "invalid_grant");
    });
  });

  describe("platforms that share an issuer", () => {
    const shared = () => [
      platform({ id: "acme-one", tenant: { claim: "tenant", value: "one" }, scopes: ["api.read"] }),
      platform({ id: "acme-two", tenant: { claim: "tenant", value: "two" } }),
    ];

    it("matches on the registered claim and value", async () => {
      const t = setup({ platforms: shared() });
      const one = await body(await grant(t, await acme.sign(claims(t, { tenant: "one" }))));
      const two = await body(await grant(t, await acme.sign(claims(t, { tenant: "two" }))));
      expect(decodeJwt(one.access_token).sub).toBe("agent:acme-one:agent/7f3d9as3");
      expect(one.scope).toBe("api.read");
      expect(decodeJwt(two.access_token).sub).toBe("agent:acme-two:agent/7f3d9as3");
      expect(two.scope).toBe("api.read api.write");
    });

    it("keeps the same subject under two platforms as two agents", async () => {
      const t = setup({ platforms: shared() });
      await grant(t, await acme.sign(claims(t, { tenant: "one" })));
      await grant(t, await acme.sign(claims(t, { tenant: "two" })));
      expect(await t.storage.agents.count("acme-one")).toBe(1);
      expect(await t.storage.agents.count("acme-two")).toBe(1);
    });

    it("keeps a jti within its platform", async () => {
      const t = setup({ platforms: shared() });
      const jti = "same-jti";
      expect((await grant(t, await acme.sign(claims(t, { tenant: "one", jti })))).status).toBe(200);
      expect((await grant(t, await acme.sign(claims(t, { tenant: "two", jti })))).status).toBe(200);
    });

    it("refuses an assertion with no claim, or another value", async () => {
      const t = setup({ platforms: shared() });
      await refusal(await grant(t, await acme.sign(claims(t))), "invalid_grant");
      await refusal(await grant(t, await acme.sign(claims(t, { tenant: "three" }))), "invalid_grant");
    });

    it("refuses an assertion that matches two registrations", async () => {
      const t = setup({
        platforms: [
          platform({ id: "by-tenant", tenant: { claim: "tenant", value: "one" } }),
          platform({ id: "by-org", tenant: { claim: "org", value: "acme" } }),
        ],
      });
      const description = await refusal(
        await grant(t, await acme.sign(claims(t, { tenant: "one", org: "acme" }))),
        "invalid_grant",
      );
      expect(description).toMatch(/more than one/);
    });
  });

  it("holds the cap on new agents when many arrive at the same moment", async () => {
    const t = setup({ platforms: [platform({ maxAgents: 2 })] });
    const assertions = await Promise.all(Array.from({ length: 12 }, (_, i) => acme.sign(claims(t, { sub: `agent-${i}` }))));
    const responses = await Promise.all(assertions.map((assertion) => grant(t, assertion)));
    expect(responses.filter((response) => response.status === 200)).toHaveLength(2);
  });

  it("does not spend an assertion it refuses at the cap", async () => {
    const full = setup({ platforms: [platform({ maxAgents: 1 })] });
    await grant(full, await acme.sign(claims(full, { sub: "first" })));
    const assertion = await acme.sign(claims(full, { sub: "second" }));
    const description = await refusal(await grant(full, assertion), "invalid_grant");
    expect(description).toMatch(/limit of agents/);
    // The admin raises the limit. The same assertion, still in date, now works.
    full.storage.platforms.findByIssuer = async () => [platform({ maxAgents: 2 })];
    expect((await grant(full, assertion)).status).toBe(200);
  });

  it("caps new agents for a platform, and still serves the ones it knows", async () => {
    const t = setup({ platforms: [platform({ maxAgents: 1 })] });
    expect((await grant(t, await acme.sign(claims(t, { sub: "first" })))).status).toBe(200);
    const description = await refusal(await grant(t, await acme.sign(claims(t, { sub: "second" }))), "invalid_grant");
    expect(description).toMatch(/limit of agents/);
    expect((await grant(t, await acme.sign(claims(t, { sub: "first" })))).status).toBe(200);
  });

  describe("the `typ` header", () => {
    it("refuses another kind of token from the same issuer", async () => {
      const t = setup({ platforms: [platform()] });
      for (const typ of ["oauth-id-jag+jwt", "secevent+jwt", "at+jwt"]) {
        await refusal(await grant(t, await acme.sign(claims(t), { typ })), "invalid_grant");
      }
    });

    it("accepts a plain JWT, and the type a registration names", async () => {
      const plain = setup({ platforms: [platform()] });
      expect((await grant(plain, await acme.sign(claims(plain), { typ: "JWT" }))).status).toBe(200);

      const typed = setup({ platforms: [platform({ assertionType: "wag+jwt" })] });
      expect((await grant(typed, await acme.sign(claims(typed), { typ: "wag+jwt" }))).status).toBe(200);
      await refusal(await grant(typed, await acme.sign(claims(typed))), "invalid_grant");
    });
  });

  describe("keys fetched from the platform", () => {
    const serve = (documents: Record<string, unknown>) => {
      const calls: string[] = [];
      const fetchImpl = (async (input: RequestInfo | URL) => {
        const url = String(input);
        calls.push(url);
        if (!(url in documents)) return new Response("no", { status: 404 });
        return Response.json(documents[url]);
      }) as typeof fetch;
      return { calls, fetchImpl };
    };

    it("reads a registered JWK Set URL", async () => {
      const { calls, fetchImpl } = serve({ [`${PLATFORM}/keys.json`]: acme.jwks });
      const t = setup({ platforms: [platform({ keys: { jwksUri: `${PLATFORM}/keys.json` } })], fetch: fetchImpl });
      expect((await grant(t, await acme.sign(claims(t)))).status).toBe(200);
      expect((await grant(t, await acme.sign(claims(t)))).status).toBe(200);
      expect(calls).toEqual([`${PLATFORM}/keys.json`]);
    });

    it("finds the keys through the issuer's own metadata", async () => {
      const { fetchImpl } = serve({
        [`${PLATFORM}/.well-known/oauth-authorization-server`]: { issuer: PLATFORM, jwks_uri: `${PLATFORM}/keys.json` },
        [`${PLATFORM}/keys.json`]: acme.jwks,
      });
      const t = setup({ platforms: [platform({ keys: { discovery: "oauth" } })], fetch: fetchImpl });
      expect((await grant(t, await acme.sign(claims(t)))).status).toBe(200);
    });

    it("will not use metadata that names a different issuer", async () => {
      const { calls, fetchImpl } = serve({
        [`${PLATFORM}/.well-known/openid-configuration`]: { issuer: "https://evil.example", jwks_uri: `${PLATFORM}/keys.json` },
        [`${PLATFORM}/keys.json`]: acme.jwks,
      });
      const t = setup({ platforms: [platform({ keys: { discovery: "oidc" } })], fetch: fetchImpl });
      expect((await grant(t, await acme.sign(claims(t)))).status).toBe(503);
      // The failure is remembered, so a second junk assertion costs no second fetch.
      expect((await grant(t, await acme.sign(claims(t)))).status).toBe(503);
      expect(calls).toHaveLength(1);
    });

    it("says nothing about what a failed fetch saw", async () => {
      const fetchImpl = (async () => {
        throw new Error("connect ECONNREFUSED 10.0.0.7:8443");
      }) as typeof fetch;
      const t = setup({ platforms: [platform({ keys: { jwksUri: `${PLATFORM}/keys.json` } })], fetch: fetchImpl });
      // A 503, so the agent retries: the assertion itself was never judged.
      const response = await grant(t, await acme.sign(claims(t)));
      expect(response.status).toBe(503);
      expect(response.headers.get("retry-after")).toBe("30");
      const json = await body(response);
      expect(json.error).toBe("temporarily_unavailable");
      expect(json.error_description).toMatch(/keys could not be fetched/);
      expect(JSON.stringify(json)).not.toMatch(/10\.0\.0\.7|ECONNREFUSED/);
    });

    it("does the same when the key set answers with an error", async () => {
      const fetchImpl = (async () => new Response("down", { status: 503 })) as typeof fetch;
      const t = setup({ platforms: [platform({ keys: { jwksUri: `${PLATFORM}/keys.json` } })], fetch: fetchImpl });
      expect((await grant(t, await acme.sign(claims(t)))).status).toBe(503);
    });
  });
});

describe("the token endpoint", () => {
  it("refuses a grant type it does not know", async () => {
    const t = setup();
    await refusal(await t.token({ grant_type: "client_credentials" }), "unsupported_grant_type");
    await refusal(await t.token({}), "unsupported_grant_type");
  });

  it("wants a form body, with each parameter sent once", async () => {
    const t = setup();
    const asJson = await t.postJson("/oauth/token", { grant_type: JWT_BEARER });
    await refusal(asJson, "invalid_request");

    const twice = await t.valet.handle(
      new Request(`${ISSUER}/oauth/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: `grant_type=${encodeURIComponent(JWT_BEARER)}&assertion=a&assertion=b`,
      }),
    );
    await refusal(twice, "invalid_request");
    await refusal(await t.token({ grant_type: JWT_BEARER }), "invalid_request");
  });

  it("refuses a flood of parameters without stalling", async () => {
    const t = setup();
    // Sixteen thousand distinct names fit in a small body. Checking each against the rest took a second.
    const flood = Array.from({ length: 16_000 }, (_, i) => i).join("&");
    const started = performance.now();
    const response = await t.valet.handle(
      new Request(`${ISSUER}/oauth/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: flood }),
    );
    await refusal(response, "invalid_request");
    expect(performance.now() - started).toBeLessThan(200);
  });

  it("refuses a body that is too large", async () => {
    const t = setup();
    await refusal(await t.token({ grant_type: JWT_BEARER, assertion: "a".repeat(70_000) }), "invalid_request");
  });
});

describe("revoking a pass", () => {
  it("lets an agent end the pass it holds, and get another with a new grant", async () => {
    const t = setup({ platforms: [platform()] });
    const { access_token: pass } = await body(await grant(t, await acme.sign(claims(t))));
    expect(await t.valet.verifyAccessToken(pass)).not.toBeNull();

    const response = await t.valet.handle(
      new Request(`${ISSUER}/oauth/revoke`, { method: "POST", body: new URLSearchParams({ token: pass, token_type_hint: "access_token" }) }),
    );
    expect(response.status).toBe(200);
    expect(await t.valet.verifyAccessToken(pass)).toBeNull();
    expect(t.events).toContainEqual({ type: "token.revoked", standard: "wag", subject: "agent:acme:agent/7f3d9as3" });

    const next = await body(await grant(t, await acme.sign(claims(t))));
    expect(await t.valet.verifyAccessToken(next.access_token)).not.toBeNull();
  });
});
