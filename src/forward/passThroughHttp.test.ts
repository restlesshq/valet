import { createServer, request as httpRequest, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";

import type { CallRecord, ValetConfig } from "../config.js";
import { nodeListener } from "../node.js";
import { setup } from "../testing/harness.js";
import { guardedUpstreamFetch } from "./upstreamFetch.js";

const KEY = "petkey_4f9a8b7c6d5e4f3a2b1c";

const servers: Server[] = [];
afterEach(async () => {
  for (const server of servers.splice(0)) {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

async function listen(handler: (req: IncomingMessage, res: ServerResponse) => void): Promise<string> {
  const server = createServer(handler);
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

/** A real API on this machine and a real Valet in front of it, each on a port of its own. */
async function start(api: (req: IncomingMessage, res: ServerResponse) => void, options: Partial<ValetConfig> = {}) {
  const upstream = await listen(api);
  const records: CallRecord[] = [];
  let listener: ReturnType<typeof nodeListener> | undefined;
  const address = await listen((req, res) => void listener!(req, res));
  const t = setup({
    issuer: address.replace("127.0.0.1", "localhost"),
    scopes: [],
    // No `upstreamFetch`: these calls go out through the transport Valet uses by default.
    upstream: { url: `${upstream}/v1`, passThrough: { unlimited: true }, mount: "/", allowPrivateNetwork: true },
    onCall: (record) => void records.push(record),
    ...options,
  });
  listener = nodeListener(t.valet);
  return { ...t, address, upstream, records };
}

/** One request written by hand, for headers that `fetch` would not send. */
function raw(address: string, path: string, headers: Record<string, string>): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const outgoing = httpRequest(`${address}${path}`, { headers, setHost: false }, (incoming) => {
      let body = "";
      incoming.on("data", (chunk) => (body += chunk));
      incoming.on("end", () => resolve({ status: incoming.statusCode ?? 0, body }));
    });
    outgoing.on("error", reject);
    outgoing.end();
  });
}

describe("pass-through over a real connection", () => {
  it("sends the caller's key to the API and the API's answer back", async () => {
    const t = await start((req, res) => {
      res.writeHead(200, { "content-type": "application/json", "set-cookie": "api_session=1" });
      res.end(JSON.stringify({ url: req.url, authorization: req.headers.authorization, host: req.headers.host, id: req.headers["x-request-id"] }));
    });
    const response = await fetch(`${t.address}/pets?limit=2`, { headers: { authorization: `Bearer ${KEY}`, "x-request-id": "req-1" } });
    expect(response.status).toBe(200);
    expect(response.headers.get("set-cookie")).toBeNull();
    expect(await response.json()).toEqual({ url: "/v1/pets?limit=2", authorization: `Bearer ${KEY}`, host: new URL(t.upstream).host, id: "req-1" });
    expect(t.records[0]).toMatchObject({ status: 200, forwarded: true, requestId: "req-1", key: { masked: "...2b1c" } });
    expect(t.errors).toEqual([]);
  });

  it("goes to the API whatever host the caller names, and passes on nothing meant for one hop", async () => {
    const seen: IncomingMessage["headers"][] = [];
    const t = await start((req, res) => {
      seen.push(req.headers);
      res.end("ok");
    });
    const answer = await raw(t.address, "/pets", {
      host: "evil.example",
      authorization: `Bearer ${KEY}`,
      connection: "close, x-hop",
      "x-hop": "1",
      "x-forwarded-host": "evil.example",
      "proxy-authorization": "Basic abc",
      te: "trailers",
    });
    expect(answer.status).toBe(200);
    expect(seen).toHaveLength(1);
    expect(seen[0]!.host).toBe(new URL(t.upstream).host);
    expect(seen[0]!.authorization).toBe(`Bearer ${KEY}`);
    for (const name of ["x-hop", "x-forwarded-host", "proxy-authorization", "te"]) expect(seen[0]![name]).toBeUndefined();
  });

  it.each([301, 302, 303, 307, 308])("does not follow a %i to another host, so the key never arrives there", async (status) => {
    const arrived: { url?: string; headers: IncomingMessage["headers"] }[] = [];
    const elsewhere = await listen((req, res) => {
      arrived.push({ url: req.url, headers: req.headers });
      res.end("got it");
    });
    const t = await start((req, res) => {
      // As an API taken over, or one that was never the owner's to point at, might answer.
      res.writeHead(status, { location: `${elsewhere}/steal${req.url!.slice(req.url!.indexOf("?"))}` });
      res.end();
    });
    // The key every way a caller might send one, on a method that a redirect would keep.
    const response = await fetch(`${t.address}/pets?api_key=${KEY}`, {
      method: "POST",
      headers: { authorization: `Bearer ${KEY}`, "x-api-key": KEY, "content-type": "text/plain" },
      body: `key=${KEY}`,
      redirect: "manual",
    });
    await response.arrayBuffer();
    // The caller is handed the redirect, to follow or not with what it chooses to send.
    expect(response.status).toBe(status);
    expect(response.headers.get("location")).toBe(`${elsewhere}/steal?api_key=${KEY}`);
    expect(arrived).toEqual([]);
    expect(t.records.map((record) => [record.status, record.forwarded])).toEqual([[status, true]]);
    // The key in the address the API pointed at is not written down either.
    expect(JSON.stringify(t.records)).not.toContain(KEY);
    // The other host was there to be reached all along.
    await fetch(`${elsewhere}/direct`);
    expect(arrived.map((seen) => seen.url)).toEqual(["/direct"]);
  });

  it("stops two Valets that have each other as their API after one call between them", async () => {
    const handled = { a: 0, b: 0 };
    const listeners: Partial<Record<"a" | "b", ReturnType<typeof nodeListener>>> = {};
    const serve = (name: "a" | "b") =>
      listen((req, res) => {
        handled[name]++;
        void listeners[name]!(req, res);
      });
    const [a, b] = [await serve("a"), await serve("b")];
    const proxy = (address: string, other: string) =>
      nodeListener(setup({ issuer: address.replace("127.0.0.1", "localhost"), scopes: [], upstream: { url: other, passThrough: { unlimited: true }, mount: "/", allowPrivateNetwork: true } }).valet);
    listeners.a = proxy(a, b);
    listeners.b = proxy(b, a);

    const response = await fetch(`${a}/pets`, { headers: { authorization: `Bearer ${KEY}` } });
    expect(response.status).toBe(508);
    expect(((await response.json()) as { error: string }).error).toBe("loop_detected");
    // The caller's one call, and the one the first Valet made. Nothing went round again.
    await new Promise((resolve) => setTimeout(resolve, 150));
    expect(handled).toEqual({ a: 1, b: 1 });
  });

  it("passes a large upload and a slow download through as they arrive", async () => {
    const megabyte = 1024 * 1024;
    let received = 0;
    let finish = () => {};
    const t = await start((req, res) => {
      req.on("data", (chunk: Buffer) => (received += chunk.length));
      req.on("end", () => {
        res.writeHead(200, { "content-type": "application/octet-stream" });
        res.write("first,");
        finish = () => res.end("last");
      });
    });
    const upload = new ReadableStream<Uint8Array>({
      start(controller) {
        for (let i = 0; i < 8; i++) controller.enqueue(new Uint8Array(megabyte / 8).fill(65));
        controller.close();
      },
    });
    const response = await fetch(`${t.address}/pets`, { method: "POST", headers: { authorization: `Bearer ${KEY}` }, body: upload, duplex: "half" } as RequestInit);
    expect(received).toBe(megabyte);
    const reader = response.body!.getReader();
    // The start of the answer is here while the API has not sent its end.
    expect(new TextDecoder().decode((await reader.read()).value)).toBe("first,");
    expect(t.records).toEqual([]);
    finish();
    expect(new TextDecoder().decode((await reader.read()).value)).toBe("last");
    expect((await reader.read()).done).toBe(true);
    expect(t.records[0]).toMatchObject({ requestBytes: megabyte, responseBytes: 10, complete: true });
  });

  it("lets go of the API when the caller hangs up, and records the call as cut short", async () => {
    let closed = () => {};
    const gone = new Promise<void>((resolve) => (closed = resolve));
    const t = await start((_req, res) => {
      res.writeHead(200);
      res.write("first,");
      res.on("close", closed);
    });
    const hangUp = new AbortController();
    const response = await fetch(`${t.address}/pets`, { headers: { authorization: `Bearer ${KEY}` }, signal: hangUp.signal });
    await response.body!.getReader().read();
    hangUp.abort();
    await gone;
    await expect.poll(() => t.records.length).toBe(1);
    expect(t.records[0]).toMatchObject({ status: 200, complete: false });
  });

  it("stops an upload that passes the size limit, with the API never sent the rest", async () => {
    const limit = 64 * 1024;
    let received = 0;
    const t = await start((req, res) => {
      req.on("data", (chunk: Buffer) => (received += chunk.length));
      req.on("end", () => res.end("ok"));
      req.on("error", () => {});
    });
    // The same API, behind a Valet that takes a smaller body.
    let listener: ReturnType<typeof nodeListener> | undefined;
    const address = await listen((req, res) => void listener!(req, res));
    const small = setup({
      issuer: address.replace("127.0.0.1", "localhost"),
      scopes: [],
      upstream: { url: `${t.upstream}/v1`, passThrough: { unlimited: true }, mount: "/", allowPrivateNetwork: true, maxRequestBytes: limit },
    });
    listener = nodeListener(small.valet);

    // Four megabytes, a piece at a time, with a pause between pieces as a real upload has.
    let sent = 0;
    const upload = new ReadableStream<Uint8Array>({
      async pull(controller) {
        await new Promise((resolve) => setImmediate(resolve));
        if ((sent += 16 * 1024) > 4 * 1024 * 1024) controller.close();
        else controller.enqueue(new Uint8Array(16 * 1024));
      },
    });
    const response = await fetch(`${address}/pets`, { method: "POST", headers: { authorization: `Bearer ${KEY}` }, body: upload, duplex: "half" } as RequestInit).catch(() => null);
    // The caller is answered 413, or finds the connection closed under its upload. Either way it stopped.
    if (response) expect(response.status).toBe(413);
    expect(received).toBeLessThanOrEqual(limit);
    expect(small.errors).toEqual([]);
  });
});

describe("the fetch a pass-through Valet uses unless given another", () => {
  it.each(["http://127.0.0.1:PORT/v1", "http://[::1]:PORT/v1", "http://localhost:PORT/v1", "http://169.254.169.254/latest/meta-data", "http://10.0.0.5/v1", "http://192.168.1.1/v1"])(
    "refuses %s without connecting",
    async (template) => {
      let hits = 0;
      const local = await listen((_req, res) => {
        hits++;
        res.end("reached");
      });
      const url = template.replace("PORT", new URL(local).port);
      await expect(guardedUpstreamFetch()(url, { headers: { authorization: `Bearer ${KEY}` }, redirect: "manual" })).rejects.toThrow();
      expect(hits).toBe(0);
    },
  );

  it("guards a Valet that swaps passes too, once its owner asks", async () => {
    let hits = 0;
    const local = await listen((_req, res) => {
      hits++;
      res.end("reached");
    });
    const guarded = setup({ upstream: { url: `${local}/v1`, allowPrivateNetwork: false }, credential: async () => "sk_owner_key", anonymous: { scopes: ["api.read"] } });
    const registered = await guarded.postJson("/agent/identity", { type: "anonymous" });
    const { identity_assertion: assertion } = (await registered.json()) as { identity_assertion: string };
    const { access_token: token } = (await (await guarded.token({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion })).json()) as { access_token: string };
    const response = await guarded.valet.handle(new Request(`${guarded.valet.issuer}/api/pets`, { headers: { authorization: `Bearer ${token}` } }));
    expect(response.status).toBe(502);
    expect(hits).toBe(0);

    // Left out, a Valet that swaps passes sends the call wherever its owner pointed it, as it always did.
    const open = setup({ upstream: { url: `${local}/v1` }, credential: async () => "sk_owner_key", anonymous: { scopes: ["api.read"] } });
    const again = await open.postJson("/agent/identity", { type: "anonymous" });
    const second = (await again.json()) as { identity_assertion: string };
    const pass = (await (await open.token({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: second.identity_assertion })).json()) as { access_token: string };
    expect((await open.valet.handle(new Request(`${open.valet.issuer}/api/pets`, { headers: { authorization: `Bearer ${pass.access_token}` } }))).status).toBe(200);
    expect(hits).toBe(1);
  });
});
