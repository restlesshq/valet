import http from "node:http";
import type { AddressInfo } from "node:net";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { guardedKeyFetch } from "./jwt/issuerKeys.js";
import { loopbackFetch } from "./loopbackFetch.js";
import { createAgentFetcher } from "./poppy/fetchAgentDocument.js";

/** A server on this machine that answers with the Host it was asked for. */
let server: http.Server;
let port: number;

beforeAll(async () => {
  server = http.createServer((req, res) => {
    if (req.url === "/moved") return res.writeHead(302, { location: "/elsewhere" }).end();
    if (req.url === "/empty") return res.writeHead(204).end();
    if (req.url === "/slow") return;
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ host: req.headers.host, accept: req.headers.accept }));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  port = (server.address() as AddressInfo).port;
});

afterAll(() => {
  server.closeAllConnections();
  return new Promise((resolve) => server.close(resolve));
});

describe("a request to a name under localhost", () => {
  // No resolver is asked, so a name nothing knows still arrives, and one that DNS would send elsewhere cannot.
  const name = () => `never-looked-up-${port}.localhost:${port}`;

  it("is connected to this machine, under the name's own Host", async () => {
    const response = await loopbackFetch(new URL(`http://${name()}/doc`), { headers: { accept: "application/json" } });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ host: name(), accept: "application/json" });
  });

  it("hands a redirect back, answers with no body where there is none, and stops at its deadline", async () => {
    const moved = await loopbackFetch(new URL(`http://${name()}/moved`));
    expect(moved.status).toBe(302);
    expect((await loopbackFetch(new URL(`http://${name()}/empty`))).status).toBe(204);
    await expect(loopbackFetch(new URL(`http://${name()}/slow`), { signal: AbortSignal.timeout(50) })).rejects.toMatchObject({
      name: "TimeoutError",
    });
  });

  it("is how a local agent's documents and a local issuer's keys are fetched", async () => {
    const fetchAgentJson = createAgentFetcher({ allowLoopback: true });
    expect(await fetchAgentJson(`http://${name()}/agent.json`)).toMatchObject({ host: name() });
    const keys = await guardedKeyFetch(true)(`http://${name()}/jwks.json`);
    expect(await keys.json()).toMatchObject({ host: name() });
  });

  it("is still refused where loopback is not allowed", async () => {
    await expect(createAgentFetcher()(`http://${name()}/agent.json`)).rejects.toThrow("must be an https URL");
    await expect(guardedKeyFetch()(`http://${name()}/jwks.json`)).rejects.toThrow();
  });
});
