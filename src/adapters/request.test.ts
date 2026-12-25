import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";

import { afterEach, describe, expect, it } from "vitest";

import { lambdaHandler, type LambdaHttpEvent } from "../lambda.js";
import { adapterClientIp, nodeListener } from "../node.js";
import { ISSUER, JWT_BEARER, makeSigner, setup } from "../testing/harness.js";
import { isPrivateAddress } from "../trust.js";
import type { Valet } from "../valet.js";

/** A Valet stand-in that reports what it was handed. */
function echo(respond?: (request: Request) => Response): Valet & { seen: Request[]; addresses: (string | undefined)[] } {
  const seen: Request[] = [];
  const addresses: (string | undefined)[] = [];
  return {
    issuer: ISSUER,
    check: async () => {},
    report: () => {},
    seen,
    addresses,
    async handle(request) {
      addresses.push(adapterClientIp(request));
      seen.push(request.clone());
      return respond ? respond(request) : Response.json({ ok: true });
    },
    metadata: () => ({}),
    verifyAccessToken: async () => null,
    signOut: async () => {},
    signIns: async () => [],
    endSignIn: async () => false,
  };
}

describe("nodeListener", () => {
  let server: Server | undefined;
  afterEach(() => new Promise<void>((resolve) => (server ? server.close(() => resolve()) : resolve())));

  async function listen(valet: Valet) {
    server = createServer(nodeListener(valet, { origin: ISSUER }));
    await new Promise<void>((resolve) => server!.listen(0, "127.0.0.1", resolve));
    return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  }

  it("builds the request from the public origin, never the Host header", async () => {
    const valet = echo();
    const base = await listen(valet);
    await fetch(`${base}/oauth/token?x=1`, { method: "POST", headers: { host: "evil.example" }, body: "grant_type=x" });
    expect(valet.seen[0]!.url).toBe(`${ISSUER}/oauth/token?x=1`);
    expect(valet.seen[0]!.method).toBe("POST");
    expect(await valet.seen[0]!.text()).toBe("grant_type=x");
  });

  it("keeps the whole path when an app mounts it under a prefix, as Express does", async () => {
    const acme = await makeSigner("https://acme.agents.platform.example");
    const issuer = "https://example.com/valet";
    const t = setup({ issuer, platforms: [{ id: "acme", issuer: acme.issuer, keys: { jwks: acme.jwks }, scopes: ["api.read"] }] });
    const listener = nodeListener(t.valet);
    // What `app.use("/valet", listener)` does: `url` loses the prefix, `originalUrl` keeps it.
    server = createServer((req, res) => {
      Object.assign(req, { originalUrl: req.url, url: req.url!.replace(/^\/valet/, "") || "/" });
      return listener(req, res);
    });
    await new Promise<void>((resolve) => server!.listen(0, "127.0.0.1", resolve));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    const metadata = await fetch(`${base}/valet/.well-known/oauth-authorization-server`);
    expect(metadata.status).toBe(200);
    expect(((await metadata.json()) as { token_endpoint: string }).token_endpoint).toBe(`${issuer}/oauth/token`);
    expect((await fetch(`${base}/valet/api/projects`)).status).not.toBe(200);
    expect((await fetch(`${base}/.well-known/oauth-authorization-server`)).status).toBe(404);
  });

  it("reports a failure of its own, and answers 500", async () => {
    const errors: unknown[] = [];
    const broken: Valet = { ...echo(), handle: async () => { throw new Error("adapter broke"); } };
    server = createServer(nodeListener(broken, { origin: ISSUER, onError: (error) => errors.push(error) }));
    await new Promise<void>((resolve) => server!.listen(0, "127.0.0.1", resolve));
    const response = await fetch(`http://127.0.0.1:${(server.address() as AddressInfo).port}/x`);
    expect(response.status).toBe(500);
    expect(await response.text()).toBe("");
    expect(String(errors[0])).toContain("adapter broke");
  });

  it("reports no address when all it can see is a proxy, whatever headers the caller sent", async () => {
    // The connection comes from this machine, as it would from a proxy. Every caller would
    // share that one address, and one of them could use up its limits for all.
    const valet = echo();
    const base = await listen(valet);
    await fetch(`${base}/x`, { headers: { "x-valet-client-ip": "203.0.113.9", "x-forwarded-for": "203.0.113.9" } });
    expect(valet.addresses).toEqual([undefined]);
  });

  it("takes the address the nearest proxy wrote, when told which header that is", async () => {
    const valet = echo();
    server = createServer(nodeListener(valet, { origin: ISSUER, clientIpHeader: "X-Forwarded-For" }));
    await new Promise<void>((resolve) => server!.listen(0, "127.0.0.1", resolve));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    // The caller can put anything at the front. The proxy appends what it saw at the end.
    await fetch(`${base}/x`, { headers: { "x-forwarded-for": "10.0.0.1, 198.51.100.7, 203.0.113.9" } });
    await fetch(`${base}/x`);
    expect(valet.addresses).toEqual(["203.0.113.9", undefined]);
  });

  it("knows a private address from a public one", () => {
    for (const address of ["127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "::1", "::ffff:10.0.0.1", "fd00::1", "fe80::1"]) {
      expect(isPrivateAddress(address)).toBe(true);
    }
    for (const address of ["203.0.113.9", "172.32.0.1", "8.8.8.8", "::ffff:8.8.8.8", "2001:db8::1"]) {
      expect(isPrivateAddress(address)).toBe(false);
    }
  });

  it("sends the status, headers, each cookie and a streamed body back", async () => {
    const valet = echo(() => {
      const headers = new Headers({ "content-type": "text/plain", "x-one": "1" });
      headers.append("set-cookie", "a=1; Path=/");
      headers.append("set-cookie", "b=2; Path=/");
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode("first,"));
          controller.enqueue(new TextEncoder().encode("last"));
          controller.close();
        },
      });
      return new Response(stream, { status: 201, headers });
    });
    const response = await fetch(`${await listen(valet)}/x`);
    expect(response.status).toBe(201);
    expect(response.headers.get("x-one")).toBe("1");
    expect(response.headers.getSetCookie()).toEqual(["a=1; Path=/", "b=2; Path=/"]);
    expect(await response.text()).toBe("first,last");
  });

  it("closes the connection after refusing a request whose body it never read", async () => {
    // Left open, the unread body would be taken for the next request on that connection.
    const t = setup();
    const base = await listen(t.valet);
    const refused = await fetch(`${base}/api/x`, { method: "POST", body: "x".repeat(300_000) });
    expect(refused.status).toBe(404);
    expect(refused.headers.get("connection")).toBe("close");
    const read = await fetch(`${base}/.well-known/jwks.json`);
    expect(read.headers.get("connection")).not.toBe("close");
  });

  it("lets go of the API's answer when the caller goes away", async () => {
    let released = false;
    const valet = echo(
      () =>
        new Response(
          new ReadableStream<Uint8Array>({
            pull(controller) {
              controller.enqueue(new TextEncoder().encode("tick\n"));
              return new Promise((resolve) => setTimeout(resolve, 20));
            },
            cancel() {
              released = true;
            },
          }),
        ),
    );
    const base = await listen(valet);
    const abort = new AbortController();
    const response = await fetch(`${base}/api/drip`, { signal: abort.signal });
    await response.body!.getReader().read();
    abort.abort();
    for (let i = 0; i < 50 && !released; i++) await new Promise((resolve) => setTimeout(resolve, 20));
    expect(released).toBe(true);
  });

  it("answers 400 for a method that cannot be a request", async () => {
    const { request } = await import("node:http");
    const base = await listen(echo());
    const status = await new Promise<number>((resolve, reject) => {
      const req = request(`${base}/api/x`, { method: "TRACE" }, (res) => resolve(res.statusCode ?? 0));
      req.on("error", reject);
      req.end();
    });
    expect(status).toBe(400);
  });

  it("serves a real Valet end to end", async () => {
    const acme = await makeSigner("https://acme.agents.platform.example");
    const t = setup({ platforms: [{ id: "acme", issuer: acme.issuer, keys: { jwks: acme.jwks }, scopes: ["api.read"] }] });
    const base = await listen(t.valet);
    const now = t.clock.seconds();
    const assertion = await acme.sign({ iss: acme.issuer, sub: "a1", aud: ISSUER, iat: now, exp: now + 300, jti: "j1" });
    const response = await fetch(`${base}/oauth/token`, { method: "POST", body: new URLSearchParams({ grant_type: JWT_BEARER, assertion }) });
    expect(response.status).toBe(200);
    expect(((await response.json()) as { scope: string }).scope).toBe("api.read");
  });
});

describe("lambdaHandler", () => {
  const event = (over: Partial<LambdaHttpEvent> = {}, method = "GET"): LambdaHttpEvent => ({
    rawPath: "/.well-known/jwks.json",
    rawQueryString: "",
    headers: { host: "abc123.execute-api.us-east-1.amazonaws.com", accept: "application/json" },
    requestContext: { http: { method, sourceIp: "198.51.100.7" } },
    ...over,
  });

  it("builds the request from the public origin, the raw path and the raw query", async () => {
    const valet = echo();
    await lambdaHandler(valet, { origin: ISSUER })(event({ rawPath: "/api/projects", rawQueryString: "q=a%20b&limit=2" }));
    expect(valet.seen[0]!.url).toBe(`${ISSUER}/api/projects?q=a%20b&limit=2`);
    expect(valet.seen[0]!.headers.get("accept")).toBe("application/json");
  });

  it("puts cookies back in a header and takes the address from the gateway", async () => {
    const valet = echo();
    const sent = event({ cookies: ["a=1", "b=2"], headers: { "X-Valet-Client-Ip": "203.0.113.9", "X-Forwarded-For": "203.0.113.9" } });
    await lambdaHandler(valet, { origin: ISSUER })(sent);
    expect(valet.seen[0]!.headers.get("cookie")).toBe("a=1; b=2");
    expect(valet.addresses).toEqual(["198.51.100.7"]);
  });

  it("decodes a base64 body, and passes a plain one through", async () => {
    const valet = echo();
    const handler = lambdaHandler(valet, { origin: ISSUER });
    await handler(event({ rawPath: "/oauth/token", body: Buffer.from("grant_type=x&a=b+c").toString("base64"), isBase64Encoded: true }, "POST"));
    await handler(event({ rawPath: "/oauth/token", body: "grant_type=y" }, "POST"));
    expect(await valet.seen[0]!.text()).toBe("grant_type=x&a=b+c");
    expect(await valet.seen[1]!.text()).toBe("grant_type=y");
  });

  it("returns the status, headers, cookies and a base64 body that survives binary", async () => {
    const bytes = new Uint8Array([0, 255, 1, 254, 2]);
    const valet = echo(() => {
      const headers = new Headers({ "content-type": "application/octet-stream" });
      headers.append("set-cookie", "a=1; Path=/");
      headers.append("set-cookie", "b=2; Path=/");
      return new Response(bytes, { status: 206, headers });
    });
    const result = await lambdaHandler(valet, { origin: ISSUER })(event());
    expect(result).toMatchObject({
      statusCode: 206,
      headers: { "content-type": "application/octet-stream" },
      cookies: ["a=1; Path=/", "b=2; Path=/"],
      isBase64Encoded: true,
    });
    expect(result.headers["set-cookie"]).toBeUndefined();
    expect([...Buffer.from(result.body, "base64")]).toEqual([...bytes]);
  });

  it("refuses an answer too large for Lambda while reading it, instead of holding all of it", async () => {
    let produced = 0;
    const endless = echo(() => {
      const stream = new ReadableStream<Uint8Array>({
        pull(controller) {
          produced += 1_000_000;
          controller.enqueue(new Uint8Array(1_000_000));
        },
      });
      return new Response(stream);
    });
    const result = await lambdaHandler(endless, { origin: ISSUER })(event());
    expect(result.statusCode).toBe(502);
    expect(JSON.parse(Buffer.from(result.body, "base64").toString()).error).toBe("response_too_large");
    // It stopped reading soon after the limit, though the stream would never have ended.
    expect(produced).toBeLessThan(8_000_000);

    const justFits = echo(() => new Response(new Uint8Array(4_000_000)));
    expect((await lambdaHandler(justFits, { origin: ISSUER })(event())).statusCode).toBe(200);
  });

  it("answers 400 for what cannot be a request, and tolerates what a gateway may pass on", async () => {
    const handler = lambdaHandler(echo(), { origin: ISSUER });
    expect((await handler(event({}, "TRACE"))).statusCode).toBe(400);
    // A lower-case method, and a header value no header can hold.
    const odd = await handler(event({ headers: { accept: "text/plain", "x-name": "caf\u00e9 \u2603" }, body: "x" }, "post"));
    expect(odd.statusCode).toBe(200);
  });

  it("serves a real Valet", async () => {
    const t = setup();
    const result = await lambdaHandler(t.valet, { origin: ISSUER })(event({ rawPath: "/.well-known/oauth-authorization-server" }));
    expect(result.statusCode).toBe(200);
    expect(JSON.parse(Buffer.from(result.body, "base64").toString()).issuer).toBe(ISSUER);
  });
});
