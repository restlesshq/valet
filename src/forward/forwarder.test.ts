import { beforeAll, describe, expect, it } from "vitest";

import type { CredentialRequest } from "../config.js";
import { sha256Base64url } from "../encoding.js";
import {
  ALICE,
  CLAIM_GRANT,
  ISSUER,
  JWT_BEARER,
  body,
  makeSigner,
  setup,
  testIdentity,
  type ClaimBlock,
  type Signer,
} from "../testing/harness.js";
import { makeDpopKey, makeTestAgent, serveAgents, type TestAgent } from "../testing/testAgent.js";
import { callerHeaders } from "./callerHeaders.js";

const PLATFORM = "https://acme.agents.platform.example";
const UPSTREAM = "https://api.internal.example/v1";
const VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

let acme: Signer;
let agent: TestAgent;
let clock: ReturnType<typeof setup>["clock"];

beforeAll(async () => {
  acme = await makeSigner(PLATFORM);
  agent = await makeTestAgent({ audience: ISSUER, now: () => clock.seconds() });
});

interface Seen {
  url: string;
  method: string;
  /** Every header but the request ID, which is new on each call and is kept in `requestId`. */
  headers: Record<string, string>;
  requestId: string | undefined;
  body: string;
  redirect?: string;
}

/** The owner's API, standing in for the network. It records each call it receives. */
function upstreamApi(respond: (seen: Seen) => Response | Promise<Response> = () => Response.json({ ok: true })) {
  const calls: Seen[] = [];
  const upstreamFetch = (async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const { "x-request-id": requestId, ...headers } = Object.fromEntries(new Headers(init.headers));
    const seen: Seen = {
      url: String(input),
      method: init.method ?? "GET",
      headers,
      requestId,
      body: init.body ? await new Response(init.body as BodyInit).text() : "",
      redirect: init.redirect,
    };
    calls.push(seen);
    return respond(seen);
  }) as typeof fetch;
  return { calls, upstreamFetch };
}

function start(options: Parameters<typeof setup>[0] = {}, respond?: Parameters<typeof upstreamApi>[0]) {
  const api = upstreamApi(respond);
  const t = setup({
    upstream: { url: UPSTREAM },
    upstreamFetch: api.upstreamFetch,
    platforms: [{ id: "acme", issuer: PLATFORM, keys: { jwks: acme.jwks }, scopes: ["api.read", "api.write"] }],
    agentFetch: serveAgents(agent),
    credential: async () => "sk_owner_key",
    ...options,
  });
  clock = t.clock;

  const call = (method: string, path: string, init: { token?: string; headers?: Record<string, string>; body?: string } = {}) =>
    t.valet.handle(
      new Request(`${ISSUER}/api${path}`, {
        method,
        headers: { ...(init.token ? { authorization: `Bearer ${init.token}` } : {}), ...init.headers },
        ...(init.body === undefined ? {} : { body: init.body }),
      }),
    );

  /** A token for a WAG agent with the given scopes. */
  const workloadToken = async (scope = "api.read api.write", sub = "agent-1") => {
    const now = t.clock.seconds();
    const assertion = await acme.sign({ iss: PLATFORM, sub, aud: ISSUER, iat: now, exp: now + 300, jti: crypto.randomUUID(), scope });
    return (await body(await t.token({ grant_type: JWT_BEARER, assertion }))).access_token as string;
  };

  return { ...t, ...api, call, workloadToken };
}
type Started = ReturnType<typeof start>;

async function refused(response: Response, status: number, error: string) {
  expect(response.status).toBe(status);
  expect((await body(response)).error).toBe(error);
  return response.headers.get("www-authenticate") ?? "";
}

describe("forwarding a call", () => {
  it("swaps the pass for the API's own credential and relays the answer", async () => {
    const t = start({}, () =>
      new Response(JSON.stringify({ projects: [] }), {
        status: 200,
        headers: { "content-type": "application/json", "x-request-id": "r1", "set-cookie": "session=abc", etag: '"v1"' },
      }),
    );
    const token = await t.workloadToken();
    const response = await t.call("GET", "/projects?limit=5&q=a%20b", {
      token,
      headers: { accept: "application/json", cookie: "theirs=1", "x-forwarded-for": "203.0.113.9", "x-trace": "t1" },
    });

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ projects: [] });
    expect(response.headers.get("x-request-id")).toBe("r1");
    expect(response.headers.get("etag")).toBe('"v1"');
    // The API's cookies are for its own site, not for an agent.
    expect(response.headers.get("set-cookie")).toBeNull();

    expect(t.calls).toHaveLength(1);
    const seen = t.calls[0]!;
    expect(seen.url).toBe(`${UPSTREAM}/projects?limit=5&q=a%20b`);
    expect(seen.headers.authorization).toBe("Bearer sk_owner_key");
    expect(seen.headers.accept).toBe("application/json");
    expect(seen.headers["x-trace"]).toBe("t1");
    expect(seen.headers.cookie).toBeUndefined();
    expect(seen.headers["x-forwarded-for"]).toBeUndefined();
    expect(JSON.stringify(seen)).not.toContain(token);
    // A redirect could aim the credential somewhere else.
    expect(seen.redirect).toBe("manual");
    expect(t.events).toContainEqual({
      type: "call.forwarded",
      subject: "agent:acme:agent-1",
      method: "GET",
      path: "/projects",
      status: 200,
      requestId: seen.requestId,
      durationMs: expect.any(Number),
    });
  });

  it("gives each call a request ID of its own, and tells the owner which", async () => {
    const t = start();
    const token = await t.workloadToken();
    await t.call("GET", "/projects", { token });
    await t.call("GET", "/projects", { token });

    const [first, second] = t.calls.map((seen) => seen.requestId);
    expect(first).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(second).not.toBe(first);
    const forwarded = t.events.filter((event) => event.type === "call.forwarded");
    expect(forwarded.map((event) => event.requestId)).toEqual([first, second]);
  });

  it("keeps the request ID an agent sent, unless it is not fit to log", async () => {
    const t = start();
    const token = await t.workloadToken();
    await t.call("GET", "/projects", { token, headers: { "X-Request-Id": "trace-77" } });
    await t.call("GET", "/projects", { token, headers: { "x-request-id": "two words" } });
    await t.call("GET", "/projects", { token, headers: { "x-request-id": "x".repeat(129) } });

    const [kept, spaced, long] = t.calls.map((seen) => seen.requestId);
    expect(kept).toBe("trace-77");
    for (const replaced of [spaced, long]) expect(replaced).toMatch(/^[0-9a-f-]{36}$/);
  });

  it("sends a body on, and the API's own errors back", async () => {
    const t = start({}, (seen) => Response.json({ error: "no such project", got: seen.body }, { status: 404 }));
    const response = await t.call("POST", "/projects/9/rename", {
      token: await t.workloadToken(),
      headers: { "content-type": "application/json" },
      body: '{"name":"New"}',
    });
    expect(response.status).toBe(404);
    expect(await response.json()).toEqual({ error: "no such project", got: '{"name":"New"}' });
    expect(t.calls[0]).toMatchObject({ method: "POST", url: `${UPSTREAM}/projects/9/rename` });
  });

  it("turns away a pass its agent has revoked", async () => {
    const t = start();
    const token = await t.workloadToken();
    expect((await t.call("GET", "/projects", { token })).status).toBe(200);
    await t.valet.handle(new Request(`${ISSUER}/oauth/revoke`, { method: "POST", body: new URLSearchParams({ token }) }));
    await refused(await t.call("GET", "/projects", { token }), 401, "invalid_token");
    expect(t.calls).toHaveLength(1);
  });

  it("puts the credential where the owner says", async () => {
    const t = start({ upstream: { url: UPSTREAM, auth: { header: "x-api-key" } } });
    await t.call("GET", "/projects", { token: await t.workloadToken(), headers: { "x-api-key": "from-the-agent" } });
    expect(t.calls[0]!.headers["x-api-key"]).toBe("sk_owner_key");
    expect(t.calls[0]!.headers.authorization).toBeUndefined();
  });

  it("tells the owner's function who is calling", async () => {
    const asked: CredentialRequest[] = [];
    const t = start({
      credential: async (request) => {
        asked.push(request);
        return null;
      },
    });
    const response = await t.call("GET", "/projects", { token: await t.workloadToken("api.read") });
    await refused(response, 403, "credential_required");
    expect(asked).toEqual([{ principal: { standard: "wag", platform: "acme", agent: "agent-1" }, scopes: ["api.read"] }]);
    expect(t.calls).toEqual([]);
  });

  it("cannot be steered out of the API's base path", async () => {
    const t = start();
    const token = await t.workloadToken();
    // The URL parser resolves encoded dot segments, so this never reaches the forwarder.
    expect((await t.call("GET", "/a/%2e%2e/%2e%2e/oauth/token", { token })).status).not.toBe(200);
    // These the parser leaves alone, and an API that decodes before routing would climb out.
    const tricks = [
      "/a/..%2f..%2fadmin",
      "/a/..%2F..%2Fadmin",
      "/a/..%5c..%5cadmin",
      "/a/%2e%2e%2fadmin",
      "/a%00/b",
      "/a/%E0%A4%A",
      // Some Java servers drop ";..." from a segment before routing.
      "/..;/admin",
      "/a/..;x=1/admin",
      // Encoded twice, for a stack that decodes twice. Then an overlong form, and a legacy one.
      "/%252e%252e%252fadmin",
      "/..%c0%afadmin",
      "/%u002e%u002e/admin",
      // An empty segment: some servers read "//host/x" as naming another host.
      "//evil.example/x",
      "/a//b",
    ];
    for (const path of tricks) {
      await refused(await t.call("GET", path, { token }), 400, "invalid_request");
    }
    expect(t.calls).toEqual([]);
  });

  it("still forwards an encoded slash that is part of a name", async () => {
    const t = start();
    await t.call("GET", "/projects/group%2Fname/issues", { token: await t.workloadToken() });
    expect(t.calls[0]!.url).toBe(`${UPSTREAM}/projects/group%2Fname/issues`);
  });

  it("does not exist until the owner names an API", async () => {
    const t = start({ upstream: undefined, credential: undefined, upstreamFetch: undefined });
    expect((await t.call("GET", "/projects", { token: await t.workloadToken() })).status).toBe(404);
  });
});

describe("what a pass allows", () => {
  it("needs a token, and says where to get one", async () => {
    const t = start();
    const header = await refused(await t.call("GET", "/projects"), 401, "unauthorized");
    expect(header).toBe(`Bearer scope="api.read", resource_metadata="${ISSUER}/.well-known/oauth-protected-resource"`);
    expect(t.calls).toEqual([]);
  });

  it("refuses a token that is made up, expired or meant for elsewhere", async () => {
    const t = start();
    const header = await refused(await t.call("GET", "/projects", { token: "made.up.token" }), 401, "invalid_token");
    expect(header).toContain('error="invalid_token"');

    const token = await t.workloadToken();
    t.clock.advance(301);
    await refused(await t.call("GET", "/projects", { token }), 401, "invalid_token");
    expect(t.calls).toEqual([]);
  });

  it("lets a viewing scope read and nothing else", async () => {
    const t = start();
    const token = await t.workloadToken("api.read");
    expect((await t.call("GET", "/projects", { token })).status).toBe(200);
    expect((await t.call("HEAD", "/projects", { token })).status).toBe(200);
    for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
      const header = await refused(await t.call(method, "/projects/1", { token }), 403, "insufficient_scope");
      expect(header).toContain('scope="api.write"');
    }
    expect(t.calls).toHaveLength(2);
  });

  it("does not let a write scope alone read", async () => {
    const t = start();
    const token = await t.workloadToken("api.write");
    expect((await t.call("POST", "/projects", { token, body: "{}" })).status).toBe(200);
    await refused(await t.call("GET", "/projects", { token }), 403, "insufficient_scope");
  });

  it("refuses every change when the owner defines no write scope", async () => {
    const t = start({ scopes: [{ name: "api.read", description: "View your projects" }] });
    const token = await t.workloadToken("api.read");
    expect((await t.call("GET", "/projects", { token })).status).toBe(200);
    await refused(await t.call("DELETE", "/projects/1", { token }), 403, "insufficient_scope");
  });
});

describe("scopes that cover part of the API", () => {
  const scopes = [
    { name: "orders:read", description: "View your orders", paths: ["/orders"] },
    { name: "orders:write", description: "Change your orders", write: true, paths: ["/orders"] },
    { name: "addresses:read", description: "View your addresses", paths: ["/addresses", "/me/address"] },
    { name: "payments:write", description: "Make payments", write: true, paths: ["/payments"] },
  ];
  const partial = () =>
    start({
      scopes,
      platforms: [{ id: "acme", issuer: PLATFORM, keys: { jwks: acme.jwks }, scopes: scopes.map((scope) => scope.name) }],
    });

  it("hold a token to the paths its scopes name, and to reading or changing as each says", async () => {
    const t = partial();
    const token = await t.workloadToken("orders:read orders:write");
    expect((await t.call("GET", "/orders", { token })).status).toBe(200);
    expect((await t.call("GET", "/orders/7/items", { token })).status).toBe(200);
    expect((await t.call("POST", "/orders", { token, body: "{}" })).status).toBe(200);

    // What the person approved was orders. Neither of these was on the consent page.
    const addresses = await refused(await t.call("GET", "/addresses", { token }), 403, "insufficient_scope");
    expect(addresses).toContain('scope="addresses:read"');
    const payments = await refused(await t.call("POST", "/payments", { token, body: "{}" }), 403, "insufficient_scope");
    expect(payments).toContain('scope="payments:write"');
    expect(t.calls).toHaveLength(3);
  });

  it("match whole path segments, exactly as written", async () => {
    const t = partial();
    const token = await t.workloadToken("orders:read addresses:read");
    expect((await t.call("GET", "/me/address", { token })).status).toBe(200);
    for (const path of ["/orders-archive", "/ordersX/1", "/Orders", "/me", "/x/orders", "/%6frders"]) {
      await refused(await t.call("GET", path, { token }), 403, "insufficient_scope");
    }
  });

  it("refuse a call no scope covers, and name no scope that would allow it", async () => {
    const t = partial();
    const token = await t.workloadToken("orders:read orders:write addresses:read payments:write");
    const header = await refused(await t.call("GET", "/admin/users", { token }), 403, "insufficient_scope");
    expect(header).not.toContain("scope=");
    await refused(await t.call("DELETE", "/addresses/1", { token }), 403, "insufficient_scope");
  });

  it("must not leave two scopes that would allow the same calls", () => {
    const two = [
      { name: "api.read", description: "View your projects" },
      { name: "logs.read", description: "View your logs" },
    ];
    expect(() => start({ scopes: two })).toThrow(/would each allow the same calls/);
    expect(() => start({ scopes: [two[0]!, { ...two[1]!, paths: ["/logs"] }] })).not.toThrow();
    expect(() => start({ scopes: [{ ...two[0]!, paths: ["logs"] }] })).toThrow(/Paths start with/);
    expect(() => start({ scopes: [{ ...two[0]!, paths: ["/logs/"] }] })).toThrow(/Paths start with/);
  });
});

describe("what is sent on", () => {
  it("leaves out Expect, which a large upload adds and the next hop cannot honor", async () => {
    const t = start();
    await t.call("POST", "/upload", { token: await t.workloadToken(), headers: { expect: "100-continue" }, body: "data" });
    expect(t.calls[0]!.headers.expect).toBeUndefined();
    expect(t.calls[0]!.body).toBe("data");
  });

  it("does not pass on a header that asks the API to treat a read as a change", async () => {
    const t = start();
    const token = await t.workloadToken("api.read");
    const response = await t.call("GET", "/projects/1", {
      token,
      headers: { "X-HTTP-Method-Override": "DELETE", "X-HTTP-Method": "DELETE", "X-Method-Override": "PATCH" },
    });
    expect(response.status).toBe(200);
    expect(t.calls[0]!.method).toBe("GET");
    const sent = Object.keys(t.calls[0]!.headers).join(" ");
    expect(sent).not.toMatch(/method/i);
  });

  it("does not pass on any header spelled with an underscore", async () => {
    // Python and PHP servers, among others, read "_" and "-" in a header name as the same
    // character. So this would arrive as the override header that is dropped by name.
    const t = start();
    const token = await t.workloadToken("api.read");
    const response = await t.call("GET", "/items/1", {
      token,
      headers: { X_HTTP_METHOD_OVERRIDE: "DELETE", X_Forwarded_For: "10.0.0.1", X_Api_Key: "theirs", "x-trace": "kept" },
    });
    expect(response.status).toBe(200);
    expect(Object.keys(t.calls[0]!.headers).sort()).toEqual(["authorization", "x-trace"]);
  });

  it("does not pass on headers an API might trust for the caller's address or the real path", async () => {
    const t = start();
    const spoofed = {
      "X-Real-IP": "10.0.0.1",
      "True-Client-IP": "10.0.0.1",
      "CF-Connecting-IP": "10.0.0.1",
      "X-Client-IP": "10.0.0.1",
      "X-Original-URL": "/admin",
      "X-Rewrite-URL": "/admin",
      "X-Forwarded-Host": "evil.example",
      Forwarded: "for=10.0.0.1",
    };
    await t.call("GET", "/projects", { token: await t.workloadToken(), headers: { ...spoofed, "x-trace": "kept" } });
    expect(Object.keys(t.calls[0]!.headers).sort()).toEqual(["authorization", "x-trace"]);
  });

  it("says nothing of the caller unless the owner asks", async () => {
    const t = start();
    await t.call("GET", "/projects", { token: await t.workloadToken() });
    expect(Object.keys(t.calls[0]!.headers)).toEqual(["authorization"]);
  });

  it("names the standard, the agent and its scopes when the owner asks", async () => {
    const t = start({ upstream: { url: UPSTREAM, callerHeaders: true } });
    await t.call("GET", "/projects", { token: await t.workloadToken("api.read") });
    expect(t.calls[0]!.headers).toEqual({
      authorization: "Bearer sk_owner_key",
      "valet-standard": "wag",
      "valet-agent": "acme:agent-1",
      "valet-scopes": "api.read",
    });
    await t.call("GET", "/projects", { token: await t.workloadToken() });
    expect(t.calls[1]!.headers["valet-scopes"]).toBe("api.read api.write");
  });

  it("never passes on an agent's own word for who is calling, asked or not", async () => {
    const forged = {
      "Valet-Agent": "acme:the-admin",
      "VALET-PERSON": "user_admin",
      "valet-scopes": "api.read api.write",
      "vAlEt-StAnDaRd": "poppy",
      // Not one Valet writes today. An API may come to trust it once it is.
      "Valet-Anything-Else": "1",
      // Servers that read "_" as "-" would take these for the real ones.
      Valet_Person: "user_admin",
      VALET_AGENT: "acme:the-admin",
      "x-trace": "kept",
    };
    const off = start();
    await off.call("GET", "/projects", { token: await off.workloadToken("api.read"), headers: forged });
    expect(Object.keys(off.calls[0]!.headers).sort()).toEqual(["authorization", "x-trace"]);

    const on = start({ upstream: { url: UPSTREAM, callerHeaders: true } });
    await on.call("GET", "/projects", { token: await on.workloadToken("api.read"), headers: forged });
    expect(on.calls[0]!.headers).toEqual({
      authorization: "Bearer sk_owner_key",
      "valet-standard": "wag",
      "valet-agent": "acme:agent-1",
      "valet-scopes": "api.read",
      "x-trace": "kept",
    });
  });

  it("encodes an ID that could not be a header, so it cannot start a header of its own", async () => {
    const t = start({ upstream: { url: UPSTREAM, callerHeaders: true } });
    const subject = " spiffe://a/b:c\r\nValet-Person: user_admin\0 100% caf\u00e9 \u{1F600} ";
    const response = await t.call("GET", "/projects", { token: await t.workloadToken("api.read", subject) });
    expect(response.status).toBe(200);
    const sent = t.calls[0]!.headers;
    expect(sent["valet-person"]).toBeUndefined();
    expect(sent["valet-agent"]).toBe(
      "acme:%20spiffe://a/b:c%0D%0AValet-Person:%20user_admin%00%20100%25%20caf%C3%A9%20%F0%9F%98%80%20",
    );
    // The first ":" divides the platform from the agent, and each half decodes to what it was.
    const [platform, ...rest] = sent["valet-agent"]!.split(":");
    expect(platform).toBe("acme");
    expect(decodeURIComponent(rest.join(":"))).toBe(subject);
    // The built-in storage allows no ":" in a platform's ID. Another adapter might.
    const principal = { standard: "wag" as const, platform: "ac:me", agent: "a:b" };
    expect(callerHeaders({ principal, scopes: ["a%b", "c"] })).toEqual([
      ["valet-standard", "wag"],
      ["valet-agent", "ac%3Ame:a:b"],
      ["valet-scopes", "a%25b c"],
    ]);
  });

  it("keeps the credential's header to itself", async () => {
    const auth = { header: "Valet-Agent" };
    expect(() => start({ upstream: { url: UPSTREAM, auth, callerHeaders: true } })).toThrow(/upstream\.auth\.header is Valet-Agent/);
    // With nothing of Valet's to collide with, the owner's choice stands, and the agent's copy is still dropped.
    const t = start({ upstream: { url: UPSTREAM, auth } });
    await t.call("GET", "/projects", { token: await t.workloadToken(), headers: { "valet-agent": "theirs" } });
    expect(t.calls[0]!.headers).toEqual({ "valet-agent": "sk_owner_key" });
  });

  it("refuses a credential that cannot be a header, without repeating it", async () => {
    const t = start({ credential: async () => "sk_a\nb" });
    const response = await t.call("GET", "/projects", { token: await t.workloadToken() });
    await refused(response, 403, "credential_rejected");
    expect(t.calls).toEqual([]);
    expect(JSON.stringify(t.errors.map(String))).not.toContain("sk_a");
  });

  it("will not send the credential over plain http unless told the link is private", () => {
    expect(() => start({ upstream: { url: "http://api.example.com/v1" } })).toThrow(/unencrypted/);
    expect(() => start({ upstream: { url: "http://api.internal:8080", allowInsecure: true } })).not.toThrow();
    expect(() => start({ upstream: { url: "http://localhost:8080" } })).not.toThrow();
    expect(() => start({ upstream: { url: "https://user:pass@api.example.com" } })).toThrow(/user name/);
  });

  it("wants a real header name for the credential", () => {
    expect(() => start({ upstream: { url: UPSTREAM, auth: { header: "x api key" } } })).toThrow(/header name/);
  });
});

describe("what comes back", () => {
  it("never shows the agent the key, even from an API that echoes its request", async () => {
    const t = start({}, (seen) =>
      new Response(JSON.stringify({ youSent: seen.headers }), {
        headers: { "content-type": "application/json", "x-debug-auth": seen.headers.authorization! },
      }),
    );
    const response = await t.call("GET", "/debug", { token: await t.workloadToken() });
    const text = await response.text();
    expect(text).toContain('"authorization":"Bearer [redacted]"');
    expect(text).not.toContain("sk_owner_key");
    expect(response.headers.get("x-debug-auth")).toBe("Bearer [redacted]");
  });

  it("finds the key when it arrives split across two pieces of the body", async () => {
    const t = start({}, () => {
      const pieces = ["key is sk_own", "er_key, twice: sk_owner_k", "ey", "."];
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          for (const piece of pieces) controller.enqueue(new TextEncoder().encode(piece));
          controller.close();
        },
      });
      return new Response(stream);
    });
    const response = await t.call("GET", "/debug", { token: await t.workloadToken() });
    expect(await response.text()).toBe("key is [redacted], twice: [redacted].");
  });

  it("replaces the API's caching and content rules with its own", async () => {
    const t = start({}, () =>
      new Response("<script>alert(1)</script>", {
        headers: {
          "content-type": "text/html",
          "cache-control": "public, max-age=3600",
          expires: "Thu, 01 Jan 2099 00:00:00 GMT",
          "content-security-policy": "default-src *",
          "clear-site-data": '"cookies"',
        },
      }),
    );
    const response = await t.call("GET", "/page", { token: await t.workloadToken() });
    // Fetched with one person's credential: a cache in front of Valet must not serve it to another.
    expect(response.headers.get("cache-control")).toBe("private, no-store");
    expect(response.headers.get("expires")).toBeNull();
    // And never a page that runs on the address where the sign-in cookie lives.
    expect(response.headers.get("content-security-policy")).toBe("default-src 'none'; sandbox");
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
    expect(response.headers.get("clear-site-data")).toBeNull();
  });

  it("does not let the API set browser policy for Valet's own address", async () => {
    const t = start({}, () =>
      Response.json({ ok: true }, {
        headers: {
          "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
          "alt-svc": 'h3="evil.example:443"',
          "access-control-allow-origin": "*",
          "access-control-allow-credentials": "true",
          "x-ratelimit-remaining": "41",
        },
      }),
    );
    const response = await t.call("GET", "/projects", { token: await t.workloadToken() });
    for (const name of ["strict-transport-security", "alt-svc", "access-control-allow-origin", "access-control-allow-credentials"]) {
      expect(response.headers.get(name)).toBeNull();
    }
    expect(response.headers.get("x-ratelimit-remaining")).toBe("41");
  });
});

describe("when the API misbehaves", () => {
  it("turns the API's 401 into a 403, so the agent keeps its good token", async () => {
    const t = start({}, () => new Response("bad key", { status: 401, headers: { "www-authenticate": "Bearer" } }));
    const response = await t.call("GET", "/projects", { token: await t.workloadToken() });
    await refused(response, 403, "credential_rejected");
  });

  it("answers 502 when the API cannot be reached, and says nothing of why", async () => {
    const t = start({}, () => {
      throw new Error("connect ECONNREFUSED 10.0.0.7:443");
    });
    const response = await t.call("GET", "/projects", { token: await t.workloadToken() });
    expect(response.status).toBe(502);
    expect(await response.text()).not.toMatch(/ECONNREFUSED|10\.0\.0\.7/);
    expect(t.errors).toHaveLength(1);
  });

  it("answers 504 when the API does not start answering in time", async () => {
    const api = upstreamApi();
    const never = ((_input: RequestInfo | URL, init: RequestInit = {}) =>
      new Promise<Response>((_resolve, reject) => {
        init.signal!.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
      })) as typeof fetch;
    const t = start({ upstream: { url: UPSTREAM, timeoutSeconds: 0.05 }, upstreamFetch: never });
    expect((await t.call("GET", "/projects", { token: await t.workloadToken() })).status).toBe(504);
    expect(api.calls).toEqual([]);
    expect(t.errors).toEqual([]);
  });

  it("does not cut off an answer that has started, however long its body takes", async () => {
    let signal: AbortSignal | undefined;
    const slow = (async (_input: RequestInfo | URL, init: RequestInit = {}) => {
      signal = init.signal ?? undefined;
      const stream = new ReadableStream<Uint8Array>({
        async start(controller) {
          controller.enqueue(new TextEncoder().encode("first,"));
          await new Promise((resolve) => setTimeout(resolve, 150));
          controller.enqueue(new TextEncoder().encode("last"));
          controller.close();
        },
      });
      return new Response(stream);
    }) as typeof fetch;
    const t = start({ upstream: { url: UPSTREAM, timeoutSeconds: 0.05 }, upstreamFetch: slow });
    const response = await t.call("GET", "/stream", { token: await t.workloadToken() });
    expect(await response.text()).toBe("first,last");
    expect(signal!.aborted).toBe(false);
  });
});

describe("a signed-in Personal Agent", () => {
  /** Sign Alice in through the consent page, pasting `apiKey` if given. */
  async function signIn(t: Started, apiKey: string | null = "sk_alice_key", scopes = ["api.read", "api.write"]) {
    const form = new URLSearchParams({
      response_type: "code",
      client_id: agent.clientId,
      redirect_uri: agent.redirectUri,
      code_challenge: await sha256Base64url(VERIFIER),
      code_challenge_method: "S256",
      scope: "api.read api.write",
      action: "allow",
    });
    for (const scope of scopes) form.append("grant_scope", scope);
    if (apiKey !== null) form.set("api_key", apiKey);
    const decision = await t.valet.handle(
      new Request(`${ISSUER}/oauth/authorize`, {
        method: "POST",
        headers: { origin: ISSUER, "x-test-person": JSON.stringify(ALICE) },
        body: form,
      }),
    );
    if (decision.status !== 303) return { decision, token: "" };
    const code = new URL(decision.headers.get("location")!).searchParams.get("code")!;
    const exchanged = await t.token({
      grant_type: "authorization_code",
      code,
      redirect_uri: agent.redirectUri,
      code_verifier: VERIFIER,
      ...(await agent.assertion()),
    });
    return { decision, token: (await body(exchanged)).access_token as string };
  }

  /** Call the API as the agent would: the token, and a Session header signed for this request. */
  async function callAs(t: Started, method: string, path: string, token: string, claims: Record<string, unknown> = {}) {
    const session = await agent.sessionJwt({ method, url: `${ISSUER}/api${path}`, accessToken: token }, claims);
    return t.call(method, path, { token, headers: { "poppy-session": session, "poppy-version": "1.0" } });
  }

  const pasted = (options: Parameters<typeof setup>[0] = {}) =>
    start({ identity: testIdentity, credential: undefined, ...options });

  it("calls the API with the key its person pasted, which is stored encrypted", async () => {
    const t = pasted();
    const { token } = await signIn(t, "Bearer sk_alice_key");
    const response = await callAs(t, "GET", "/projects", token);
    expect(response.status).toBe(200);
    expect(t.calls[0]!.headers.authorization).toBe("Bearer sk_alice_key");
    expect(t.calls[0]!.headers["poppy-session"]).toBeUndefined();

    const stored = await t.storage.credentials.find("user_alice");
    expect(stored).toMatchObject({ owner: "user_alice", hint: "_key" });
    expect(JSON.stringify(stored)).not.toContain("sk_alice");
  });

  it("is named to the API, with its person, when the owner asks", async () => {
    const t = pasted({ upstream: { url: UPSTREAM, callerHeaders: true } });
    const { token } = await signIn(t, "sk_alice_key", ["api.read"]);
    const session = await agent.sessionJwt({ method: "GET", url: `${ISSUER}/api/projects`, accessToken: token });
    const response = await t.call("GET", "/projects", {
      token,
      headers: { "poppy-session": session, "poppy-version": "1.0", "Valet-Person": "user_mallory", "Valet-Agent": "https://other.example" },
    });
    expect(response.status).toBe(200);
    expect(t.calls[0]!.headers).toEqual({
      authorization: "Bearer sk_alice_key",
      "valet-standard": "poppy",
      "valet-agent": agent.clientId,
      "valet-person": "user_alice",
      "valet-scopes": "api.read",
    });
    expect(JSON.stringify(t.calls[0]!.headers)).not.toContain(ALICE.email);
  });

  it("asks for a key before approving, and keeps one that is already connected", async () => {
    const t = pasted();
    const first = await signIn(t, null);
    expect(first.decision.status).toBe(400);
    expect(await first.decision.text()).toContain("Paste your API key to continue.");

    await signIn(t, "sk_alice_key");
    const again = await signIn(t, "");
    expect(again.decision.status).toBe(303);
    expect((await callAs(t, "GET", "/projects", again.token)).status).toBe(200);
    expect(t.calls[0]!.headers.authorization).toBe("Bearer sk_alice_key");
  });

  it("shows which key is connected, and never the key", async () => {
    const t = pasted();
    await signIn(t, "sk_alice_key");
    const query = new URLSearchParams({
      response_type: "code",
      client_id: agent.clientId,
      redirect_uri: agent.redirectUri,
      code_challenge: await sha256Base64url(VERIFIER),
      code_challenge_method: "S256",
      scope: "api.read",
    });
    const html = await (
      await t.valet.handle(
        new Request(`${ISSUER}/oauth/authorize?${query}`, { headers: { "x-test-person": JSON.stringify(ALICE) } }),
      )
    ).text();
    expect(html).toContain("A key ending in <strong>_key</strong> is connected");
    expect(html).toContain("It is stored encrypted and never shown to the agent.");
    expect(html).not.toContain("sk_alice");
  });

  it("asks for no key when the owner supplies the credential", async () => {
    const t = start({ identity: testIdentity });
    const { decision, token } = await signIn(t, null);
    expect(decision.status).toBe(303);
    expect((await callAs(t, "GET", "/projects", token)).status).toBe(200);
    expect(t.calls[0]!.headers.authorization).toBe("Bearer sk_owner_key");
  });

  it("is cut off the moment its person's key is deleted", async () => {
    const t = pasted();
    const { token } = await signIn(t);
    await t.storage.credentials.delete("user_alice");
    await refused(await callAs(t, "GET", "/projects", token), 403, "credential_required");
  });

  it("gets nowhere with the token alone, so a copied token is useless", async () => {
    const t = pasted();
    const { token } = await signIn(t);
    await refused(await t.call("GET", "/projects", { token }), 400, "invalid_session");
    expect(t.calls).toEqual([]);
  });

  it("must sign each request for this URL, method and token", async () => {
    const t = pasted();
    const { token } = await signIn(t);
    const header = async (request: { method: string; url: string; accessToken?: string }, version: string | null = "1.0") =>
      t.call("GET", "/projects", {
        token,
        headers: { "poppy-session": await agent.sessionJwt(request), ...(version ? { "poppy-version": version } : {}) },
      });
    const good = { method: "GET", url: `${ISSUER}/api/projects`, accessToken: token };

    await refused(await header({ ...good, url: `${ISSUER}/api/other` }), 400, "invalid_session");
    await refused(await header({ ...good, method: "POST" }), 400, "invalid_session");
    await refused(await header({ ...good, accessToken: "another.token" }), 400, "invalid_session");
    await refused(await header({ ...good, accessToken: undefined }), 400, "invalid_session");
    await refused(await header(good, null), 400, "version_unsupported");
    await refused(await header(good, "2.0"), 400, "version_unsupported");
    expect(t.calls).toEqual([]);
    expect((await header(good)).status).toBe(200);
  });

  it("loses its passes at once when it signs out", async () => {
    const t = pasted();
    const form = new URLSearchParams({
      response_type: "code",
      client_id: agent.clientId,
      redirect_uri: agent.redirectUri,
      code_challenge: await sha256Base64url(VERIFIER),
      code_challenge_method: "S256",
      scope: "api.read",
      action: "allow",
      grant_scope: "api.read",
      api_key: "sk_alice_key",
    });
    const decision = await t.valet.handle(
      new Request(`${ISSUER}/oauth/authorize`, { method: "POST", headers: { origin: ISSUER, "x-test-person": JSON.stringify(ALICE) }, body: form }),
    );
    const code = new URL(decision.headers.get("location")!).searchParams.get("code")!;
    const tokens = await body(
      await t.token({ grant_type: "authorization_code", code, redirect_uri: agent.redirectUri, code_verifier: VERIFIER, ...(await agent.assertion()) }),
    );
    expect((await callAs(t, "GET", "/projects", tokens.access_token)).status).toBe(200);

    const revoked = await t.valet.handle(
      new Request(`${ISSUER}/oauth/revoke`, { method: "POST", body: new URLSearchParams({ token: tokens.refresh_token, ...(await agent.assertion()) }) }),
    );
    expect(revoked.status).toBe(200);
    // The pass had minutes left to run. It stops now, not then.
    await refused(await callAs(t, "GET", "/projects", tokens.access_token), 401, "invalid_token");
  });

  it("cannot have one signed request replayed, with a new body or query", async () => {
    const t = pasted();
    const { token } = await signIn(t);
    const session = await agent.sessionJwt({ method: "POST", url: `${ISSUER}/api/projects`, accessToken: token });
    const send = (path: string, payload: string) =>
      t.call("POST", path, { token, headers: { "poppy-session": session, "poppy-version": "1.0" }, body: payload });
    expect((await send("/projects", '{"name":"mine"}')).status).toBe(200);
    await refused(await send("/projects", '{"name":"theirs"}'), 400, "invalid_session");
    await refused(await send("/projects?admin=1", '{"name":"mine"}'), 400, "invalid_session");
    expect(t.calls).toHaveLength(1);
  });

  it("cannot have a signed request replayed in the last second it is accepted", async () => {
    const t = pasted();
    const { token } = await signIn(t);
    const session = await agent.sessionJwt({ method: "POST", url: `${ISSUER}/api/projects`, accessToken: token });
    const send = () => t.call("POST", "/projects", { token, headers: { "poppy-session": session, "poppy-version": "1.0" }, body: "{}" });
    expect((await send()).status).toBe(200);
    // Ninety seconds on, the header is in its final second. The record of its use must still be there.
    t.clock.advance(90);
    await refused(await send(), 400, "invalid_session");
    t.clock.ms += 900;
    await refused(await send(), 400, "invalid_session");
  });

  it("is held to the scopes its person ticked", async () => {
    const t = pasted();
    const { token } = await signIn(t, "sk_alice_key", ["api.read"]);
    expect((await callAs(t, "GET", "/projects", token)).status).toBe(200);
    await refused(await callAs(t, "DELETE", "/projects/1", token), 403, "insufficient_scope");
  });

  it("is told to refresh, not to give up, when its token has expired", async () => {
    const t = pasted();
    const { token } = await signIn(t);
    t.clock.advance(301);
    await refused(await callAs(t, "GET", "/projects", token), 401, "invalid_token");
  });

  it("is never slowed or locked out, whatever else arrives from its address", async () => {
    const t = pasted({ clientIp: () => "198.51.100.1" });
    const { token } = await signIn(t);
    for (let i = 0; i < 40; i++) expect((await callAs(t, "GET", "/projects", token)).status).toBe(200);

    // Junk is thrown out on sight. It costs no fetch, so it is not held against the address.
    const junk = { "poppy-session": "junk", "poppy-version": "1.0" };
    for (let i = 0; i < 40; i++) await refused(await t.call("GET", "/projects", { headers: junk }), 400, "invalid_session");

    // Sessions that look right until the agent's documents are fetched, from agents that do not exist.
    const stranger = async (n: number) => {
      const made = await makeTestAgent({ host: `stranger-${n}.example`, audience: ISSUER, now: () => clock.seconds() });
      const session = await made.sessionJwt({ method: "GET", url: `${ISSUER}/api/projects` });
      return t.call("GET", "/projects", { headers: { "poppy-session": session, "poppy-version": "1.0" } });
    };
    for (let i = 0; i < 30; i++) await refused(await stranger(i), 400, "invalid_session");
    await refused(await stranger(99), 429, "rate_limited");
    // The address may cause no new fetch for now. The agent already known is still served.
    expect((await callAs(t, "GET", "/projects", token)).status).toBe(200);
  });

  it("is told which scopes to ask for when it shows a session and no token", async () => {
    const t = pasted();
    const session = await agent.sessionJwt({ method: "GET", url: `${ISSUER}/api/projects` });
    const header = await refused(
      await t.call("GET", "/projects", { headers: { "poppy-session": session, "poppy-version": "1.0" } }),
      401,
      "unauthorized",
    );
    expect(header).toContain('scope="api.read"');
  });

  it("cannot lend its session to a token that was issued to someone else", async () => {
    const t = pasted();
    const token = await t.workloadToken();
    await refused(await callAs(t, "GET", "/projects", token), 400, "invalid_session");
    await refused(
      await t.call("GET", "/projects", { token, headers: { "poppy-session": "junk", "poppy-version": "1.0" } }),
      400,
      "invalid_session",
    );
  });
});

describe("an auth.md agent", () => {
  it("calls the API with the key its person pasted when claiming it", async () => {
    const t = start({ identity: testIdentity, credential: undefined });
    const registration = await body(await t.postJson("/agent/identity", { type: "service_auth", login_hint: ALICE.email }));
    const block = registration.claim as ClaimBlock;
    const attempt = new URL(block.verification_uri).searchParams.get("claim_attempt_token")!;
    const submit = (fields: Record<string, string>) =>
      t.valet.handle(
        new Request(`${ISSUER}/agent/identity/claim/complete`, {
          method: "POST",
          headers: { origin: ISSUER, "x-test-person": JSON.stringify(ALICE) },
          body: new URLSearchParams({ claim_attempt_token: attempt, user_code: block.user_code, ...fields }),
        }),
      );

    expect(await (await t.claimPage(block, ALICE)).text()).toContain('name="api_key"');
    const missing = await submit({});
    expect(missing.status).toBe(400);
    expect(await missing.text()).toContain("Paste your API key to continue.");
    // Asking for the key did not use up one of the tries at the code.
    for (let i = 0; i < 5; i++) await submit({});
    expect((await submit({ api_key: "sk_alice_key" })).status).toBe(200);

    const token = (await body(await t.token({ grant_type: CLAIM_GRANT, claim_token: registration.claim_token }))).access_token;
    expect((await t.call("GET", "/projects", { token })).status).toBe(200);
    expect(t.calls[0]!.headers.authorization).toBe("Bearer sk_alice_key");
  });

  it("loses its earlier tokens when a person claims it", async () => {
    const asked: CredentialRequest[] = [];
    const t = start({
      identity: testIdentity,
      anonymous: { scopes: ["api.read"] },
      credential: async (request) => (asked.push(request), "sk_shared_read_key"),
    });
    const registration = await body(await t.postJson("/agent/identity", { type: "anonymous" }));
    const early = (await body(await t.token({ grant_type: JWT_BEARER, assertion: registration.identity_assertion }))).access_token;
    expect((await t.call("GET", "/projects", { token: early })).status).toBe(200);
    // Nobody has claimed it yet, so the owner's function is told of no person.
    expect(asked[0]!.person).toBeUndefined();

    const claim = await body(await t.postJson("/agent/identity/claim", { claim_token: registration.claim_token, email: ALICE.email }));
    await t.approve(claim.claim_attempt, ALICE);
    await refused(await t.call("GET", "/projects", { token: early }), 401, "invalid_token");

    const later = (await body(await t.token({ grant_type: CLAIM_GRANT, claim_token: registration.claim_token }))).access_token;
    expect((await t.call("GET", "/projects", { token: later })).status).toBe(200);
    expect(asked.at(-1)!.person).toEqual({ id: "user_alice", email: "alice@example.com" });
  });
});

describe("an auth.md agent the API is told about", () => {
  const named = () =>
    start({
      upstream: { url: UPSTREAM, callerHeaders: true },
      identity: testIdentity,
      anonymous: { scopes: ["api.read"] },
      credential: async () => "sk_shared_read_key",
    });

  it("is named by its registration, with no person until someone claims it", async () => {
    const t = named();
    const registration = await body(await t.postJson("/agent/identity", { type: "anonymous" }));
    const early = (await body(await t.token({ grant_type: JWT_BEARER, assertion: registration.identity_assertion }))).access_token;
    expect((await t.call("GET", "/projects", { token: early, headers: { "Valet-Person": "user_alice" } })).status).toBe(200);
    const { "valet-agent": id, ...rest } = t.calls[0]!.headers;
    expect(rest).toEqual({ authorization: "Bearer sk_shared_read_key", "valet-standard": "auth.md", "valet-scopes": "api.read" });
    expect(id).toBeTruthy();
    expect(t.events).toContainEqual(expect.objectContaining({ type: "call.forwarded", subject: id, method: "GET", path: "/projects", status: 200 }));

    const claim = await body(await t.postJson("/agent/identity/claim", { claim_token: registration.claim_token, email: ALICE.email }));
    await t.approve(claim.claim_attempt, ALICE);
    const later = (await body(await t.token({ grant_type: CLAIM_GRANT, claim_token: registration.claim_token }))).access_token;
    expect((await t.call("GET", "/projects", { token: later })).status).toBe(200);
    expect(t.calls[1]!.headers).toMatchObject({ "valet-standard": "auth.md", "valet-agent": id, "valet-person": "user_alice" });
    expect(JSON.stringify(t.calls[1]!.headers)).not.toContain(ALICE.email);
  });

  it("has its person's ID encoded when a sign-in system uses one that is not plain text", async () => {
    const t = named();
    const person = { ...ALICE, id: "acme\\Zo\u00eb Smith\n" };
    const registration = await body(await t.postJson("/agent/identity", { type: "anonymous" }));
    const claim = await body(await t.postJson("/agent/identity/claim", { claim_token: registration.claim_token, email: ALICE.email }));
    await t.approve(claim.claim_attempt, person);
    const token = (await body(await t.token({ grant_type: CLAIM_GRANT, claim_token: registration.claim_token }))).access_token;
    expect((await t.call("GET", "/projects", { token })).status).toBe(200);
    expect(t.calls[0]!.headers["valet-person"]).toBe("acme\\Zo%C3%AB%20Smith%0A");
    expect(decodeURIComponent(t.calls[0]!.headers["valet-person"]!)).toBe(person.id);
  });
});

describe("discovery", () => {
  const openapi = {
    openapi: "3.1.0",
    servers: [{ url: "https://api.internal.example/v1" }],
    paths: {
      "/projects": { servers: [{ url: "https://other.example" }], get: { servers: [{ url: "https://third.example" }], responses: {} } },
    },
  };
  const get = (t: Started, path: string) => t.valet.handle(new Request(`${ISSUER}${path}`));

  it("tells an agent that met a 401 where the issuer is", async () => {
    const t = start();
    expect(await body(await get(t, "/.well-known/oauth-protected-resource"))).toEqual({
      // The document describes this host, so the resource is the issuer whatever the tokens are for.
      resource: ISSUER,
      resource_name: "Example API",
      authorization_servers: [ISSUER],
      scopes_supported: ["api.read", "api.write"],
      bearer_methods_supported: ["header"],
    });
  });

  it("serves a Poppy document that speaks for this host and lists the API", async () => {
    const t = start({ identity: testIdentity, openapi });
    expect(await body(await get(t, "/.well-known/poppy.json"))).toEqual({
      protocol_version: "1.0",
      organization: { name: "Example API", domain: "valet.example" },
      auth: {
        scopes: { "api.read": "View your projects", "api.write": "Change your projects" },
        scope_hints: {
          "api.read": { changes: "none", personal_data: true },
          "api.write": { changes: "irreversible", personal_data: true },
        },
      },
      apis: [{ type: "openapi", url: `${ISSUER}/openapi.json`, description: "Every Example API endpoint, with its parameters and responses" }],
    });
  });

  it("lists no API it cannot serve, and is not served from a path mount or without sign-in", async () => {
    // Poppy wants at least one thing listed, and an OpenAPI 3 document for it.
    const bare = start({ identity: testIdentity });
    expect((await get(bare, "/.well-known/poppy.json")).status).toBe(404);
    expect((await get(bare, "/openapi.json")).status).toBe(404);
    const old = start({ identity: testIdentity, openapi: { swagger: "2.0", paths: {} } });
    expect((await get(old, "/.well-known/poppy.json")).status).toBe(404);
    expect((await get(old, "/openapi.json")).status).toBe(200);

    expect((await get(start({ openapi }), "/.well-known/poppy.json")).status).toBe(404);
    const mounted = start({ identity: testIdentity, issuer: "https://example.com/valet" });
    expect((await mounted.valet.handle(new Request("https://example.com/valet/.well-known/poppy.json"))).status).toBe(404);
  });

  it("hands out the owner's OpenAPI document with every server pointed at Valet", async () => {
    const t = start({ identity: testIdentity, openapi: async () => openapi });
    const served = await body(await get(t, "/openapi.json"));
    expect(served.servers).toEqual([{ url: `${ISSUER}/api` }]);
    expect(JSON.stringify(served)).not.toMatch(/internal\.example|other\.example|third\.example/);
    expect(served.paths["/projects"].get.responses).toEqual({});
    // The owner's own copy is left as it was.
    expect(openapi.servers[0]!.url).toBe("https://api.internal.example/v1");
  });

  it("gives agents a document that names no address but Valet's, and no way in but a pass", async () => {
    const document = {
      openapi: "3.1.0",
      // A stray field must not make this be treated as Swagger 2.0, which would keep `servers`.
      swagger: "left over",
      info: { title: "Example", description: "See https://api.internal.example/v1/docs for more." },
      servers: [{ url: "https://api.internal.example/v1" }],
      security: [{ oauth: ["read"] }],
      "x-amazon-apigateway-request-validators": { all: {} },
      paths: {
        "/projects": {
          get: {
            security: [],
            "x-amazon-apigateway-integration": { uri: "arn:aws:lambda:us-east-1:123456789012:function:internal", credentials: "arn:aws:iam::123456789012:role/api" },
            "x-google-backend": { address: "https://backend.internal.example" },
            "x-codeSamples": [{ lang: "curl", source: "curl https://api.internal.example/v1/projects" }],
            responses: { 200: { description: "ok", links: { next: { operationRef: "https://other.internal.example/openapi.json#/paths/~1x/get" } } } },
          },
        },
      },
      components: {
        securitySchemes: {
          oauth: { type: "oauth2", flows: { authorizationCode: { authorizationUrl: "https://login.internal.example/authorize", tokenUrl: "https://login.internal.example/token", scopes: {} } } },
          oidc: { type: "openIdConnect", openIdConnectUrl: "https://login.internal.example/.well-known/openid-configuration" },
        },
      },
    };
    const served = await body(await get(start({ identity: testIdentity, openapi: document }), "/openapi.json"));
    const text = JSON.stringify(served);
    expect(text).not.toMatch(/internal\.example|arn:aws|123456789012/);
    expect(served.servers).toEqual([{ url: `${ISSUER}/api` }]);
    // Where to sign in is Valet's own address, with the scopes as the owner described them.
    expect(served.components.securitySchemes).toEqual({
      valet: {
        type: "oauth2",
        flows: {
          authorizationCode: {
            authorizationUrl: `${ISSUER}/oauth/authorize`,
            tokenUrl: `${ISSUER}/oauth/token`,
            refreshUrl: `${ISSUER}/oauth/token`,
            scopes: { "api.read": "View your projects", "api.write": "Change your projects" },
          },
        },
      },
    });
    expect(served.security).toEqual([{ valet: [] }]);
    // The API called this operation public. Through Valet it needs a pass that may view.
    expect(served.paths["/projects"].get.security).toEqual([{ valet: ["api.read"] }]);
    expect(served.info.description).toBe(`See ${ISSUER}/api/docs for more.`);
    expect(served.paths["/projects"].get["x-codeSamples"][0].source).toBe(`curl ${ISSUER}/api/projects`);
  });

  it("tells an agent which permissions each call needs, as the forwarder will decide it", async () => {
    const document = {
      openapi: "3.0.3",
      paths: {
        "/projects": { parameters: [{ name: "page", in: "query" }], get: { responses: {} }, post: { responses: {} } },
        "/billing/invoices/{id}": { get: { responses: {} }, delete: { responses: {} } },
        "/nothing": { get: { responses: {} } },
      },
    };
    const scopes = [
      { name: "projects.read", description: "View your projects", paths: ["/projects"] },
      { name: "projects.write", description: "Change your projects", write: true, paths: ["/projects"] },
      { name: "billing.read", description: "View your invoices", paths: ["/billing"] },
      { name: "admin", description: "Change anything", write: true },
    ];
    const t = start({ identity: testIdentity, openapi: document, scopes });
    const served = await body(await get(t, "/openapi.json"));
    expect(served.paths["/projects"].get.security).toEqual([{ valet: ["projects.read"] }]);
    // Either of two scopes allows this change, so each is an alternative of its own.
    expect(served.paths["/projects"].post.security).toEqual([{ valet: ["projects.write"] }, { valet: ["admin"] }]);
    expect(served.paths["/billing/invoices/{id}"].get.security).toEqual([{ valet: ["billing.read"] }]);
    expect(served.paths["/billing/invoices/{id}"].delete.security).toEqual([{ valet: ["admin"] }]);
    // No scope allows this one. It keeps the document's own requirement, and a call is refused.
    expect(served.paths["/nothing"].get.security).toBeUndefined();
    // A path item's parameters are not an operation.
    expect(served.paths["/projects"].parameters).toEqual([{ name: "page", in: "query" }]);
  });

  it("names a plain bearer token where nobody can sign in", async () => {
    const document = { openapi: "3.1.0", paths: { "/projects": { get: { security: [], responses: {} } } } };
    const served = await body(await get(start({ openapi: document }), "/openapi.json"));
    expect(served.components.securitySchemes).toEqual({ valet: { type: "http", scheme: "bearer" } });
    expect(served.paths["/projects"].get.security).toBeUndefined();
  });

  it("says why it serves no Poppy document, to the owner who opens the address", async () => {
    const why = async (t: Started, url = `${ISSUER}/.well-known/poppy.json`) => {
      const response = await t.valet.handle(new Request(url));
      expect(response.status).toBe(404);
      return (await body(response)).error_description as string;
    };
    expect(await why(start({ identity: testIdentity }))).toContain("No OpenAPI document was given");
    expect(await why(start({ identity: testIdentity, openapi: { swagger: "2.0", paths: {} } }))).toContain("not version 3.0 or 3.1");
    expect(await why(start({ openapi }))).toContain("Nobody can approve a personal agent here");
    const mounted = start({ identity: testIdentity, openapi, issuer: "https://example.com/valet" });
    expect(await why(mounted, "https://example.com/valet/.well-known/poppy.json")).toContain("mounted under a path");
  });

  it("keeps names that are part of the API, even ones that look like gateway settings", async () => {
    const document = {
      openapi: "3.1.0",
      paths: {
        "/projects": {
          get: {
            "x-ms-pageable": { nextLinkName: "next" },
            responses: { 200: { description: "ok", headers: { "x-amazon-trace-id": { schema: { type: "string" } }, "x-internal-id": { schema: { type: "string" } } } } },
          },
        },
      },
      components: { schemas: { Project: { type: "object", properties: { "x-internal-id": { type: "string" }, "x-google-ref": { type: "string" } } } } },
    };
    const served = await body(await get(start({ identity: testIdentity, openapi: document }), "/openapi.json"));
    expect(Object.keys(served.paths["/projects"].get.responses[200].headers)).toEqual(["x-amazon-trace-id", "x-internal-id"]);
    expect(Object.keys(served.components.schemas.Project.properties)).toEqual(["x-internal-id", "x-google-ref"]);
    expect(served.paths["/projects"].get["x-ms-pageable"]).toEqual({ nextLinkName: "next" });
  });

  it("does not let one Swagger 2.0 operation ask for plain http", async () => {
    const swagger = {
      swagger: "2.0",
      host: "api.internal.example",
      securityDefinitions: { key: { type: "apiKey", in: "header", name: "X-Api-Key" } },
      paths: { "/projects": { get: { schemes: ["http"], security: [{ key: [] }], responses: {} } } },
    };
    const served = await body(await get(start({ identity: testIdentity, openapi: swagger }), "/openapi.json"));
    expect(served.schemes).toEqual(["https"]);
    expect(served.paths["/projects"].get.schemes).toBeUndefined();
    expect(served.securityDefinitions).toEqual({ valet: { type: "apiKey", in: "header", name: "Authorization" } });
  });

  it("finds a server wherever a document can name one", async () => {
    const hidden = { servers: [{ url: "https://internal-api.corp.example" }] };
    const nested = {
      openapi: "3.1.0",
      paths: {
        "/projects": {
          post: {
            callbacks: { done: { "{$request.body#/url}": { post: { ...hidden, responses: {} } } } },
            responses: { 200: { description: "ok", links: { next: { server: { url: "https://internal-api.corp.example" } } } } },
          },
        },
      },
      webhooks: { created: { ...hidden, post: { responses: {} } } },
      components: {
        pathItems: { shared: { ...hidden, get: { ...hidden, responses: {} } } },
        links: { more: { server: { url: "https://internal-api.corp.example" } } },
        // A schema property that happens to be called "servers" is data, and stays.
        schemas: { Cluster: { type: "object", properties: { servers: { type: "array" } } } },
      },
    };
    const served = await body(await get(start({ identity: testIdentity, openapi: nested }), "/openapi.json"));
    expect(JSON.stringify(served)).not.toContain("internal-api.corp.example");
    expect(served.components.schemas.Cluster.properties.servers).toEqual({ type: "array" });

    const swagger = { swagger: "2.0", host: "internal-api.corp.example", basePath: "/v2", schemes: ["http"], paths: {} };
    const old = await body(await get(start({ identity: testIdentity, openapi: swagger }), "/openapi.json"));
    expect(old).toMatchObject({ host: "valet.example", basePath: "/api", schemes: ["https"] });
    expect(old.servers).toBeUndefined();
  });
});

describe("a Personal Agent published the way Muse is", () => {
  // The members Muse's own client metadata has, with this test's keys: ones Poppy 1.0 does not
  // define, and a statement that it always asks for DPoP-bound tokens.
  async function muse() {
    const made = await makeTestAgent({ host: "muse.example", audience: ISSUER, now: () => clock.seconds() });
    Object.assign(made.documents[made.clientId] as Record<string, unknown>, {
      client_name: "Muse",
      logo_uri: "https://muse.example/images/512.png",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      dpop_bound_access_tokens: true,
      extensions: { operations: { version: "2" } },
      poppy: { protocol_versions: ["1.0", "0.4", "0.3"], extensions: { operations: ["3", "2"], ucp: ["1"] } },
    });
    return made;
  }

  it("finds the server, signs a person in and calls the API", async () => {
    const made = await muse();
    const openapi = { openapi: "3.1.0", servers: [{ url: UPSTREAM }], paths: { "/projects": { get: { responses: {} } } } };
    const t = start({ identity: testIdentity, credential: undefined, openapi, agentFetch: serveAgents(made) });
    const get = async (path: string) => body(await t.valet.handle(new Request(`${ISSUER}${path}`)));

    // Discovery, checked as Poppy 3 and 3.2 have an agent check it before using the document.
    const poppy = await get("/.well-known/poppy.json");
    expect(poppy.organization.domain).toBe(new URL(ISSUER).host);
    const resource = await get("/.well-known/oauth-protected-resource");
    expect(resource.resource).toBe(`https://${poppy.organization.domain}`);
    expect(resource.authorization_servers).toEqual([ISSUER]);
    const server = await get("/.well-known/oauth-authorization-server");
    expect(server.issuer).toBe(ISSUER);
    expect(server.protected_resources).toContain(`https://${poppy.organization.domain}`);
    expect(server.grant_types_supported).toEqual(expect.arrayContaining(["authorization_code", "refresh_token"]));
    expect(server.token_endpoint_auth_signing_alg_values_supported).toEqual(expect.arrayContaining(["ES256", "PS384"]));
    // DPoP is offered, with the algorithm Muse's keys use, so it sends proofs (Poppy 4.5).
    // Pushed requests are not, so it sends none.
    expect(server.dpop_signing_alg_values_supported).toContain("ES256");
    expect(server.pushed_authorization_request_endpoint).toBeUndefined();
    const dpop = await makeDpopKey(() => clock.seconds());
    const api = await get(new URL(poppy.apis[0].url).pathname);
    expect(api.paths["/projects"].get.security).toEqual([{ valet: ["api.read"] }]);

    // Sign-in, with the parameter Poppy 4.2 has an agent send and one Valet has never heard of.
    const form = new URLSearchParams({
      response_type: "code",
      client_id: made.clientId,
      redirect_uri: made.redirectUri,
      state: "s1",
      code_challenge: await sha256Base64url(VERIFIER),
      code_challenge_method: "S256",
      scope: "api.read",
      prompt: "consent",
      something_new: "1",
    });
    const page = await t.valet.handle(new Request(`${server.authorization_endpoint}?${form}`, { headers: { "x-test-person": JSON.stringify(ALICE) } }));
    expect(page.status).toBe(200);
    expect(await page.text()).toContain("Muse");
    form.set("action", "allow");
    form.append("grant_scope", "api.read");
    form.set("api_key", "sk_alice_key");
    const decision = await t.valet.handle(
      new Request(server.authorization_endpoint, { method: "POST", headers: { origin: ISSUER, "x-test-person": JSON.stringify(ALICE) }, body: form }),
    );
    const back = new URL(decision.headers.get("location")!);
    expect(`${back.origin}${back.pathname}`).toBe(made.redirectUri);
    expect(back.searchParams.get("iss")).toBe(ISSUER);
    expect(back.searchParams.get("state")).toBe("s1");

    // The token request carries a DPoP proof, and is answered with a token bound to its key.
    const exchanged = await t.valet.handle(
      new Request(server.token_endpoint, {
        method: "POST",
        headers: { dpop: await dpop.proof({ method: "POST", url: server.token_endpoint }) },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code: back.searchParams.get("code")!,
          redirect_uri: made.redirectUri,
          code_verifier: VERIFIER,
          resource: `https://${poppy.organization.domain}`,
          ...(await made.assertion()),
        }),
      }),
    );
    expect(exchanged.status).toBe(200);
    const tokens = await body(exchanged);
    expect(tokens.token_type).toBe("DPoP");
    expect(tokens.scope).toBe("api.read");
    expect(tokens.refresh_token).toEqual(expect.any(String));

    // A call, with a proof and the operator's signature headers beside the Session header.
    const url = `${api.servers[0].url}/projects`;
    const response = await t.valet.handle(
      new Request(url, {
        headers: {
          authorization: `DPoP ${tokens.access_token}`,
          dpop: await dpop.proof({ method: "GET", url, accessToken: tokens.access_token }),
          "poppy-session": await made.sessionJwt({ method: "GET", url, accessToken: tokens.access_token }),
          "poppy-version": "1.0",
          "signature-agent": '"https://muse.example"',
          "signature-input": 'sig1=("@authority" "poppy-session" "authorization");created=1790900000;keyid="k1";tag="web-bot-auth"',
          signature: "sig1=:c2ln:",
        },
      }),
    );
    expect(response.status).toBe(200);
    expect(t.calls[0]!.url).toBe(`${UPSTREAM}/projects`);
    expect(t.calls[0]!.headers.authorization).toBe("Bearer sk_alice_key");

    // What it would do next: refresh, with a new proof from the same key.
    const refreshed = await t.valet.handle(
      new Request(server.token_endpoint, {
        method: "POST",
        headers: { dpop: await dpop.proof({ method: "POST", url: server.token_endpoint }) },
        body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, ...(await made.assertion()) }),
      }),
    );
    expect(refreshed.status).toBe(200);
    expect((await body(refreshed)).token_type).toBe("DPoP");
  });
});
