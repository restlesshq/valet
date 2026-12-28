import { beforeAll, describe, expect, it } from "vitest";

import type { CallRecord } from "../config.js";
import { ISSUER, JWT_BEARER, body, makeSigner, setup, testIdentity, type Signer } from "../testing/harness.js";
import { makeTestAgent, serveAgents, type TestAgent } from "../testing/testAgent.js";
import { maskKey } from "./security.js";

const PLATFORM = "https://acme.agents.platform.example";
const UPSTREAM = "https://api.internal.example/v1";

let acme: Signer;
let agent: TestAgent;
let clock: ReturnType<typeof setup>["clock"];

beforeAll(async () => {
  acme = await makeSigner(PLATFORM);
  agent = await makeTestAgent({ audience: ISSUER, now: () => clock.seconds() });
});

/** A Valet that swaps a pass for the owner's key, with its forwarder where `mount` says. */
function start(mount: string | undefined, options: Parameters<typeof setup>[0] = {}) {
  const calls: { url: string; headers: Record<string, string> }[] = [];
  const records: CallRecord[] = [];
  const t = setup({
    upstream: { url: UPSTREAM, ...(mount === undefined ? {} : { mount }) },
    upstreamFetch: (async (input: RequestInfo | URL, init: RequestInit = {}) => {
      calls.push({ url: String(input), headers: Object.fromEntries(new Headers(init.headers)) });
      return Response.json({ ok: true });
    }) as typeof fetch,
    platforms: [{ id: "acme", issuer: PLATFORM, keys: { jwks: acme.jwks }, scopes: ["api.read", "api.write"] }],
    agentFetch: serveAgents(agent),
    credential: async () => "sk_owner_key",
    onCall: (record) => void records.push(record),
    ...options,
  });
  clock = t.clock;
  const token = async () => {
    const now = t.clock.seconds();
    const assertion = await acme.sign({ iss: PLATFORM, sub: "agent-1", aud: ISSUER, iat: now, exp: now + 300, jti: crypto.randomUUID(), scope: "api.read api.write" });
    return (await body(await t.token({ grant_type: JWT_BEARER, assertion }))).access_token as string;
  };
  const get = (path: string, headers: Record<string, string> = {}) => t.valet.handle(new Request(`${ISSUER}${path}`, { headers }));
  return { ...t, calls, records, token, get };
}

describe("where the forwarder is mounted", () => {
  it("is /api unless the owner says otherwise", async () => {
    const t = start(undefined);
    const authorization = `Bearer ${await t.token()}`;
    expect((await t.get("/api/projects", { authorization })).status).toBe(200);
    expect(t.calls[0]!.url).toBe(`${UPSTREAM}/projects`);
    expect((await t.get("/proxy/projects", { authorization })).status).toBe(404);
  });

  it("can be any path, and then /api is nothing", async () => {
    const t = start("/v2/proxy");
    const authorization = `Bearer ${await t.token()}`;
    expect((await t.get("/v2/proxy/projects?x=1", { authorization })).status).toBe(200);
    expect((await t.get("/v2/proxy", { authorization })).status).toBe(200);
    expect(t.calls.map((seen) => seen.url)).toEqual([`${UPSTREAM}/projects?x=1`, UPSTREAM]);
    // A path that only starts the same way is not under the mount.
    for (const path of ["/api/projects", "/v2/proxyish", "/v2"]) expect((await t.get(path, { authorization })).status).toBe(404);
    expect(t.calls).toHaveLength(2);
  });

  it("can be the root, where every path is the API's but Valet's own", async () => {
    const t = start("/", { openapi: { openapi: "3.1.0", paths: {} } });
    const authorization = `Bearer ${await t.token()}`;
    expect((await t.get("/projects", { authorization })).status).toBe(200);
    expect((await t.get("/api/projects", { authorization })).status).toBe(200);
    expect(t.calls.map((seen) => seen.url)).toEqual([`${UPSTREAM}/projects`, `${UPSTREAM}/api/projects`]);
    // Valet's own paths stay Valet's, in the way of any path of the API that is spelled the same.
    expect((await body(await t.get("/.well-known/oauth-authorization-server"))).issuer).toBe(ISSUER);
    expect((await body(await t.get("/openapi.json"))).servers).toEqual([{ url: ISSUER }]);
    expect((await t.get("/oauth/token")).status).toBe(405);
    expect(t.calls).toHaveLength(2);
    // A call with no pass is told where to get one, as under any mount.
    expect((await t.get("/projects")).headers.get("www-authenticate")).toContain(`resource_metadata="${ISSUER}/.well-known/oauth-protected-resource"`);
  });

  it("is under the issuer's own path, when the issuer has one", async () => {
    const issuer = "https://example.com/valet";
    const t = start("/", { issuer });
    const now = t.clock.seconds();
    const assertion = await acme.sign({ iss: PLATFORM, sub: "agent-1", aud: issuer, iat: now, exp: now + 300, jti: crypto.randomUUID(), scope: "api.read" });
    const token = (await body(await t.valet.handle(new Request(`${issuer}/oauth/token`, { method: "POST", body: new URLSearchParams({ grant_type: JWT_BEARER, assertion }) })))).access_token;
    const call = (path: string) => t.valet.handle(new Request(`https://example.com${path}`, { headers: { authorization: `Bearer ${token}` } }));
    expect((await call("/valet/projects")).status).toBe(200);
    expect(t.calls[0]!.url).toBe(`${UPSTREAM}/projects`);
    expect((await call("/projects")).status).toBe(404);
  });

  it("is what a Personal Agent signs each request for", async () => {
    const t = start("/proxy", { identity: testIdentity, openapi: { openapi: "3.1.0", paths: {} } });
    // The document names the mount, so that is the address an agent calls and signs.
    expect((await body(await t.get("/openapi.json"))).servers).toEqual([{ url: `${ISSUER}/proxy` }]);
    const url = `${ISSUER}/proxy/projects`;
    const session = await agent.sessionJwt({ method: "GET", url });
    // A session with no pass gets as far as being checked against the address, and passes that check.
    const response = await t.get("/proxy/projects", { "poppy-session": session, "poppy-version": "1.0" });
    expect(response.status).toBe(401);
    const wrong = await agent.sessionJwt({ method: "GET", url: `${ISSUER}/api/projects` });
    expect((await t.get("/proxy/projects", { "poppy-session": wrong, "poppy-version": "1.0" })).status).toBe(400);
  });
});

describe("the record of a call that came with a pass", () => {
  it("names who the pass was issued to, and holds no key", async () => {
    const t = start(undefined);
    const token = await t.token();
    await (await t.get("/api/projects?secret=in-query&page=2", { authorization: `Bearer ${token}`, "user-agent": "agent/1.0" })).text();
    await (await t.get("/api/projects")).text();
    expect(t.records).toEqual([
      {
        requestId: expect.any(String),
        method: "GET",
        path: "/projects",
        query: "page=2",
        status: 200,
        forwarded: true,
        startedAt: expect.any(Date),
        upstreamMs: expect.any(Number),
        durationMs: expect.any(Number),
        requestBytes: 0,
        responseBytes: 11,
        complete: true,
        userAgent: "agent/1.0",
        // The pass is the caller's credential here, so it is no more in a record than a key is.
        requestHeaders: { "user-agent": "agent/1.0" },
        responseHeaders: expect.objectContaining({ "content-type": "application/json", "cache-control": "private, no-store" }),
        key: null,
        subject: "agent:acme:agent-1",
      },
      expect.objectContaining({ status: 401, forwarded: false, error: "unauthorized", key: null, upstreamMs: null }),
    ]);
    expect(t.records[0]!.requestId).toBe(t.calls[0]!.headers["x-request-id"]);
    const said = JSON.stringify([t.records, t.events]);
    for (const secret of [token, "sk_owner_key", "in-query"]) expect(said).not.toContain(secret);
  });

  it("is not made at all unless the owner asks", async () => {
    const t = start(undefined, { onCall: undefined });
    const response = await t.get("/api/projects", { authorization: `Bearer ${await t.token()}` });
    expect(await response.json()).toEqual({ ok: true });
    expect(t.records).toEqual([]);
  });

  it("leaves out the headers the owner listed, on top of the ones Valet always drops", async () => {
    const t = start(undefined, { upstream: { url: UPSTREAM, dropHeaders: ["x-vercel-*", "X-Trace"] } });
    await t.get("/api/projects", { authorization: `Bearer ${await t.token()}`, "x-vercel-oidc-token": "platform-secret", "x-trace": "t", "x-tracer": "kept" });
    expect(Object.keys(t.calls[0]!.headers).sort()).toEqual(["authorization", "x-request-id", "x-tracer"]);
  });
});

describe("a key, as it may be written down", () => {
  it("shows its last four characters, and nothing of one too short to spare them", () => {
    expect(maskKey("sk_live_4f9a8b7c6d5e4f3a2b1c")).toBe("...2b1c");
    expect(maskKey("0123456789abcdef")).toBe("...cdef");
    for (const short of ["", "a", "12345678", "0123456789abcde"]) expect(maskKey(short)).toBe("...");
  });
});
