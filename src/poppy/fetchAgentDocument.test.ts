import http from "node:http";
import type { AddressInfo } from "node:net";

import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { createAgentFetcher } from "./fetchAgentDocument.js";

/** Loopback over http is what lets these tests reach the local host below. */
const fetchAgentJson = createAgentFetcher({ allowLoopback: true, refetchIntervalMs: 0 });
const strictFetch = createAgentFetcher();

/** A local agent host. */
let server: http.Server;
let base: string;
let status = 200;
let hits = 0;
let body = JSON.stringify({ keys: [{ kid: "root-1" }] });

beforeAll(async () => {
  server = http.createServer((_req, res) => {
    hits++;
    res.writeHead(status, status === 302 ? { location: "/jwks.json" } : { "content-type": "application/json" });
    res.end(body);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(() => new Promise((resolve) => server.close(resolve)));

describe("fetchAgentJson cache", () => {
  it("keeps a good key set when a fresh refetch of it fails", async () => {
    const url = `${base}/jwks.json`;
    status = 200;
    const first = await fetchAgentJson(url);

    status = 503;
    await expect(fetchAgentJson(url, { fresh: true })).rejects.toThrow("status 503");

    const before = hits;
    expect(await fetchAgentJson(url)).toEqual(first);
    expect(hits).toBe(before);
  });

  it("replaces the cached key set when a fresh refetch succeeds", async () => {
    const url = `${base}/rotated.json`;
    status = 200;
    await fetchAgentJson(url);
    const before = hits;
    await fetchAgentJson(url, { fresh: true });
    expect(hits).toBe(before + 1);
  });

  it("grants a fresh look at most once per interval, however often it is asked for", async () => {
    // Anyone can ask, by sending a signature with a made-up key ID.
    const paced = createAgentFetcher({ allowLoopback: true });
    const url = `${base}/paced.json`;
    status = 200;
    await paced(url);
    const before = hits;
    for (let i = 0; i < 25; i++) await paced(url, { fresh: true });
    expect(hits).toBe(before);
  });

  it("caches a first failure, so a junk URL is not fetched on every request", async () => {
    const url = `${base}/missing.json`;
    status = 404;
    await expect(fetchAgentJson(url)).rejects.toThrow();
    const before = hits;
    await expect(fetchAgentJson(url)).rejects.toThrow();
    expect(hits).toBe(before);
  });
});

describe("fetchAgentJson limits", () => {
  afterEach(() => {
    status = 200;
    body = JSON.stringify({ keys: [{ kid: "root-1" }] });
  });

  it("does not follow a redirect", async () => {
    status = 302;
    await expect(fetchAgentJson(`${base}/moved.json`)).rejects.toThrow("status 302");
  });

  it("refuses a document over the size cap", async () => {
    body = JSON.stringify({ pad: "x".repeat(70 * 1024) });
    await expect(fetchAgentJson(`${base}/huge.json`)).rejects.toThrow("document too large");
  });

  it("refuses a body that is not JSON", async () => {
    body = "<html>";
    await expect(fetchAgentJson(`${base}/page.json`)).rejects.toThrow("not JSON");
  });

  it("refuses http and loopback unless told otherwise, without sending a request", async () => {
    const before = hits;
    const port = new URL(base).port;
    await expect(strictFetch(`${base}/prod.json`)).rejects.toThrow("must be an https URL");
    await expect(strictFetch(`https://127.0.0.1:${port}/prod.json`)).rejects.toThrow("public address");
    await expect(strictFetch(`https://localhost:${port}/prod.json`)).rejects.toThrow("public address");
    expect(hits).toBe(before);
  });

  it("keeps a cache of its own", async () => {
    const url = `${base}/own-cache.json`;
    await fetchAgentJson(url);
    const before = hits;
    await createAgentFetcher({ allowLoopback: true })(url);
    expect(hits).toBe(before + 1);
  });

  it("refuses a URL that carries credentials", async () => {
    await expect(strictFetch("https://user:pass@agent.example/agent.json")).rejects.toThrow("credentials in URL");
  });

  it.each(["10.0.0.1", "169.254.169.254", "192.168.1.1", "100.64.0.1", "[::1]", "[fd00::1]", "[::ffff:10.0.0.1]"])(
    "refuses the non-public address %s",
    async (host) => {
      await expect(strictFetch(`https://${host}/agent.json`)).rejects.toThrow("public address");
    },
  );
});
