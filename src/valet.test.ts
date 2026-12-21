import { describe, expect, it } from "vitest";

import { ISSUER, RESOURCE, SCOPES, body, keys, setup, testIdentity } from "./testing/harness.js";
import { memoryStorage } from "./adapters/memoryStorage.js";
import { createValet } from "./valet.js";

const get = (t: ReturnType<typeof setup>, path: string) => t.valet.handle(new Request(`${ISSUER}${path}`));

describe("routing", () => {
  it("answers under the issuer's path only", async () => {
    const issuer = "https://example.com/valet/acme";
    const t = setup({ issuer });
    expect((await t.valet.handle(new Request(`${issuer}/.well-known/jwks.json`))).status).toBe(200);
    expect((await t.valet.handle(new Request("https://example.com/.well-known/jwks.json"))).status).toBe(404);
    expect((await t.valet.handle(new Request("https://example.com/valet/acmeX/oauth/token"))).status).toBe(404);
    expect((await body(await t.valet.handle(new Request(`${issuer}/.well-known/oauth-authorization-server`)))).token_endpoint).toBe(
      `${issuer}/oauth/token`,
    );
  });

  it("goes by the path, whatever host the request arrived on", async () => {
    const t = setup();
    const response = await t.valet.handle(new Request("http://10.0.0.5:8080/.well-known/oauth-authorization-server"));
    expect((await body(response)).issuer).toBe(ISSUER);
  });

  it("refuses a method a route does not take", async () => {
    const t = setup();
    const response = await get(t, "/oauth/token");
    expect(response.status).toBe(405);
    expect(response.headers.get("allow")).toBe("POST");
    expect((await get(t, "/nothing")).status).toBe(404);
  });

  it("treats a method named after an object property as any other unknown method", async () => {
    const t = setup();
    for (const method of ["constructor", "toString", "valueOf", "hasOwnProperty", "__proto__"]) {
      const response = await t.valet.handle(new Request(`${ISSUER}/oauth/token`, { method }));
      expect(response).toBeInstanceOf(Response);
      expect(response.status).toBe(405);
    }
  });

  it("hides what went wrong inside, and tells the owner", async () => {
    const t = setup({ anonymous: { scopes: ["api.read"] } });
    t.storage.registrations.create = async () => {
      throw new Error("database password is hunter2");
    };
    const response = await t.postJson("/agent/identity", { type: "anonymous" });
    expect(response.status).toBe(500);
    expect(await response.text()).toBe('{"error":"server_error"}');
    expect(t.errors).toHaveLength(1);
  });

  it("does not fail a request because an event listener threw", async () => {
    const t = setup({
      anonymous: { scopes: ["api.read"] },
      onEvent: () => {
        throw new Error("listener broke");
      },
    });
    expect((await t.postJson("/agent/identity", { type: "anonymous" })).status).toBe(200);
    expect(t.errors).toHaveLength(1);
  });
});

describe("metadata", () => {
  it("lists only WAG when nothing else is set up", async () => {
    const t = setup();
    const response = await get(t, "/.well-known/oauth-authorization-server");
    expect(response.headers.get("access-control-allow-origin")).toBe("*");
    const document = await body(response);
    expect(document).toMatchObject({
      issuer: ISSUER,
      token_endpoint: `${ISSUER}/oauth/token`,
      // Any agent may end a pass it holds, so this is there with no sign-in at all.
      revocation_endpoint: `${ISSUER}/oauth/revoke`,
      jwks_uri: `${ISSUER}/.well-known/jwks.json`,
      grant_types_supported: ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
      scopes_supported: ["api.read", "api.write"],
      resource: RESOURCE,
    });
    expect(document.agent_auth).toBeUndefined();
    expect(document.authorization_endpoint).toBeUndefined();
    // Some clients read this flag as leave to act as a public client. It is never set.
    expect(document.client_id_metadata_document_supported).toBeUndefined();
  });

  it("offers anonymous registration alone when nobody can sign in", () => {
    const t = setup({ anonymous: { scopes: ["api.read"] } });
    expect(t.valet.metadata().agent_auth).toEqual({
      identity_endpoint: `${ISSUER}/agent/identity`,
      identity_types_supported: ["anonymous"],
    });
  });

  it("offers every auth.md flow once people can sign in", () => {
    const t = setup({ anonymous: { scopes: ["api.read"] }, identity: testIdentity });
    expect(t.valet.metadata()).toMatchObject({
      grant_types_supported: [
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "urn:workos:agent-auth:grant-type:claim",
        "authorization_code",
        "refresh_token",
      ],
      // What a Personal Agent reads before it signs a person in.
      authorization_endpoint: `${ISSUER}/oauth/authorize`,
      revocation_endpoint: `${ISSUER}/oauth/revoke`,
      response_types_supported: ["code"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none", "private_key_jwt"],
      token_endpoint_auth_signing_alg_values_supported: ["ES256", "PS384"],
      authorization_response_iss_parameter_supported: true,
      protected_resources: [RESOURCE, ISSUER],
      agent_auth: {
        claim_endpoint: `${ISSUER}/agent/identity/claim`,
        identity_types_supported: ["anonymous", "identity_assertion", "service_auth"],
        identity_assertion: { assertion_types_supported: ["urn:ietf:params:oauth:token-type:id-jag"] },
        events_endpoint: `${ISSUER}/agent/event/notify`,
        events_supported: ["https://schemas.workos.com/events/agent/auth/identity/assertion/revoked"],
      },
    });
  });
});

describe("configuration", () => {
  const base = { name: "Example API", scopes: SCOPES, storage: memoryStorage(), keys };

  it("wants an https issuer with nothing after the path", () => {
    for (const issuer of ["http://valet.example", "https://valet.example/", "https://valet.example?x=1", "valet.example"]) {
      expect(() => createValet({ ...base, issuer })).toThrow(/issuer/);
    }
    expect(() => createValet({ ...base, issuer: "http://localhost:4000" })).not.toThrow();
  });

  it("caps how long a pass can live, since a gateway cannot see one revoked", () => {
    const make = (accessTokenSeconds: number) => createValet({ ...base, issuer: ISSUER, lifetimes: { accessTokenSeconds } });
    expect(() => make(3600)).not.toThrow();
    expect(() => make(3601)).toThrow(/accessTokenSeconds/);
    expect(() => make(0)).toThrow(/accessTokenSeconds/);
  });

  it("refuses a setting that is not a real, positive number", () => {
    // Left as NaN or undefined, each of these would quietly turn a check off.
    const withLifetime = (value: unknown) => createValet({ ...base, issuer: ISSUER, lifetimes: { authCodeSeconds: value as number } });
    for (const value of [undefined, NaN, Infinity, 0, -1, "60", null]) expect(() => withLifetime(value)).toThrow(/authCodeSeconds/);
    expect(() => withLifetime(120)).not.toThrow();
    const withLimit = (value: unknown) => createValet({ ...base, issuer: ISSUER, limits: { userCodeAttempts: value as number } });
    for (const value of [undefined, NaN, 0]) expect(() => withLimit(value)).toThrow(/userCodeAttempts/);
    expect(() => createValet({ ...base, issuer: ISSUER, lifetimes: { acessTokenSeconds: 60 } as never })).toThrow(/not a setting/);
  });

  it("wants the issuer written the way everyone will compare it, and a resource that is a URL", () => {
    expect(() => createValet({ ...base, issuer: "HTTP://localhost:8080" })).toThrow(/http:\/\/localhost:8080/);
    expect(() => createValet({ ...base, issuer: "https://Valet.Example" })).toThrow(/https:\/\/valet\.example/);
    expect(() => createValet({ ...base, issuer: "https://valet.example:443" })).toThrow(/URL parser/);
    expect(() => createValet({ ...base, issuer: ISSUER, resource: "" })).toThrow(/resource/);
    expect(() => createValet({ ...base, issuer: ISSUER, resource: "the api" })).toThrow(/resource/);
  });

  it("wants scopes it can put in a token", () => {
    expect(() => createValet({ ...base, issuer: ISSUER, scopes: [] })).toThrow(/scope/);
    expect(() => createValet({ ...base, issuer: ISSUER, scopes: [{ name: "has space", description: "x" }] })).toThrow(/scope/);
    expect(() => createValet({ ...base, issuer: ISSUER, scopes: [SCOPES[0]!, SCOPES[0]!] })).toThrow(/twice/);
  });
});
