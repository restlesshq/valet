import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import type { DeployConfig } from "../deployConfig.js";
import { JWT_BEARER, makeSigner, type Signer } from "../testing/harness.js";
import { newKeys, serve, type Running, type ServeOptions } from "./server.js";

const PLATFORM = "https://acme.agents.platform.example";
const root = mkdtempSync(join(tmpdir(), "valet-server-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));

let acme: Signer;
let keys: Record<string, string>;
let port = 0;
const running: Running[] = [];

/** A port nothing is listening on, found by asking for any and letting it go. */
async function freePort(): Promise<number> {
  const probe = createServer();
  await new Promise<void>((done) => probe.listen(0, done));
  const found = (probe.address() as AddressInfo).port;
  await new Promise((done) => probe.close(done));
  return found;
}

beforeAll(async () => {
  acme = await makeSigner(PLATFORM);
  keys = Object.fromEntries((await newKeys()).trim().split("\n").map((line) => line.split(/=(.*)/s).slice(0, 2)));
  port = await freePort();
});
afterEach(async () => {
  await Promise.all(running.splice(0).map((server) => server.close()));
});

const issuer = () => `http://localhost:${port}`;
const file = (over: Partial<DeployConfig> = {}): DeployConfig => ({
  name: "Acme API",
  upstream: { url: "https://api.acme.test/v1" },
  scopes: [
    { name: "api.read", description: "View your projects" },
    { name: "api.write", description: "Change your projects", write: true },
  ],
  platforms: [{ id: "acme", issuer: PLATFORM, keys: { jwks: acme.jwks }, scopes: ["api.read"] }],
  ...over,
});
const folder = () => {
  const made = join(root, crypto.randomUUID());
  mkdirSync(made);
  return made;
};
const env = (over: Record<string, string | undefined> = {}) => ({
  VALET_ISSUER: issuer(),
  VALET_DATA: folder(),
  PORT: String(port),
  ...keys,
  ...over,
});
async function start(options: Partial<ServeOptions> = {}): Promise<Running> {
  const server = await serve({ env: env(), config: file(), ...options });
  running.push(server);
  return server;
}
const grant = async () => {
  const now = Math.floor(Date.now() / 1000);
  return acme.sign({ iss: PLATFORM, sub: "agent-1", aud: issuer(), iat: now, exp: now + 300, jti: crypto.randomUUID() });
};
const token = (assertion: string) =>
  fetch(`${issuer()}/oauth/token`, { method: "POST", body: new URLSearchParams({ grant_type: JWT_BEARER, assertion }) });

describe("the standalone server", () => {
  it("serves Valet over HTTP, and answers a health check of its own", async () => {
    await start();
    const health = await fetch(`${issuer()}/healthz`);
    expect([health.status, await health.text()]).toEqual([200, "ok"]);
    const metadata = (await (await fetch(`${issuer()}/.well-known/oauth-authorization-server`)).json()) as Record<string, unknown>;
    expect(metadata).toMatchObject({ issuer: issuer(), token_endpoint: `${issuer()}/oauth/token` });
    const issued = await token(await grant());
    expect(issued.status).toBe(200);
  });

  it("keeps what it knows when it is stopped and started again", async () => {
    const data = folder();
    const assertion = await grant();
    const first = await start({ env: env({ VALET_DATA: data }) });
    expect((await token(assertion)).status).toBe(200);
    await first.close();
    running.length = 0;

    await start({ env: env({ VALET_DATA: data }) });
    // The grant was used before the restart. A server that forgot would take it again.
    expect((await token(assertion)).status).toBe(400);
    expect((await token(await grant())).status).toBe(200);
  });

  it("reads the file and a secret from where the environment says they are", async () => {
    const config = join(folder(), "valet.config.json");
    writeFileSync(config, JSON.stringify(file()));
    const secret = join(folder(), "signing-key");
    writeFileSync(secret, `${keys.VALET_SIGNING_KEY}\n`);
    const server = await serve({ env: env({ VALET_CONFIG: config, VALET_SIGNING_KEY: undefined, VALET_SIGNING_KEY_FILE: secret }) });
    running.push(server);
    expect((await fetch(`${issuer()}/.well-known/jwks.json`)).status).toBe(200);
  });

  it("reads the API's OpenAPI document from a file of its own, and is then found by a personal agent", async () => {
    const lines: string[] = [];
    const log = vi.spyOn(console, "log").mockImplementation((line: string) => void lines.push(line));
    try {
      await (await start()).close();
      running.pop();
      // A server with no OpenAPI document says, once, that no personal agent will find it.
      expect(lines.map((line) => JSON.parse(line))).toContainEqual({
        message: "Personal agents cannot find this server.",
        reason: expect.stringContaining("No OpenAPI document was given"),
      });

      lines.length = 0;
      const path = join(folder(), "openapi.json");
      writeFileSync(path, JSON.stringify({ openapi: "3.1.0", servers: [{ url: "https://api.acme.test/v1" }], paths: { "/projects": { get: { responses: {} } } } }));
      const server = await serve({ env: env({ VALET_OPENAPI: path }), config: file() });
      running.push(server);
      expect(lines.join()).not.toContain("cannot find this server");
      const poppy = (await (await fetch(`${issuer()}/.well-known/poppy.json`)).json()) as { apis: { url: string }[] };
      expect(poppy.apis[0]!.url).toBe(`${issuer()}/openapi.json`);
      const served = (await (await fetch(poppy.apis[0]!.url)).json()) as { servers: unknown };
      expect(served.servers).toEqual([{ url: `${issuer()}/api` }]);
    } finally {
      log.mockRestore();
    }
  });

  it("takes the signing key as plain JSON too", async () => {
    const json = new TextDecoder().decode(Buffer.from(keys.VALET_SIGNING_KEY!, "base64url"));
    await start({ env: env({ VALET_SIGNING_KEY: json }) });
    expect((await token(await grant())).status).toBe(200);
  });

  it("keeps honoring a signing key that was replaced, given what the key list showed before", async () => {
    await start();
    const before = await (await fetch(`${issuer()}/.well-known/jwks.json`)).text();
    const pass = ((await (await token(await grant())).json()) as { access_token: string }).access_token;
    await Promise.all(running.splice(0).map((server) => server.close()));

    const replaced = Object.fromEntries((await newKeys()).trim().split("\n").map((line) => line.split(/=(.*)/s).slice(0, 2)));
    const server = await start({ env: env({ ...replaced, VALET_RETIRED_KEYS: before }) });
    const published = (await (await fetch(`${issuer()}/.well-known/jwks.json`)).json()) as { keys: { kid: string }[] };
    expect(published.keys).toHaveLength(2);
    expect(published.keys[1]).toEqual((JSON.parse(before) as { keys: unknown[] }).keys[0]);
    // The storage is new here, so only the signature stands behind the old pass. It still checks out.
    expect(await server.valet.verifyAccessToken(pass)).not.toBeNull();
  });

  it("loads the module that adds what a file cannot hold", async () => {
    const module = join(folder(), "extend.mjs");
    writeFileSync(module, 'export default (config) => ({ ...config, name: "Extended API", credential: async () => "sk_owner" });');
    const server = await start({ env: env({ VALET_EXTEND: module }) });
    expect(((await (await fetch(`${issuer()}/.well-known/oauth-protected-resource`)).json()) as { resource_name: string }).resource_name).toBe("Extended API");
    expect(server.port).toBe(port);
  });

  it("stops when asked, and frees its port", async () => {
    const server = await start();
    await server.close();
    running.length = 0;
    await expect(fetch(`${issuer()}/healthz`)).rejects.toThrow();
    // The database is let go of as well, so nothing can be written once the server has stopped.
    await expect(server.valet.signOut({ person: "user_alice" })).rejects.toThrow(/sqliteStorage was closed/);
    await start();
    expect((await fetch(`${issuer()}/healthz`)).status).toBe(200);
  });

  it("makes keys that start a server", async () => {
    const printed = await newKeys();
    expect(printed).toMatch(/^VALET_SIGNING_KEY=[A-Za-z0-9_-]+\nVALET_ENCRYPTION_SECRET=[A-Za-z0-9_-]{43}\n$/);
    expect(printed).not.toBe(await newKeys());
  });
});

describe("a standalone server that is set up wrong", () => {
  const refuses = (options: Partial<ServeOptions>, message: RegExp) =>
    expect(serve({ env: env(), config: file(), ...options })).rejects.toThrow(message);

  it("says which setting, and does not start", async () => {
    const extend = (source: string) => {
      const module = join(folder(), "extend.mjs");
      writeFileSync(module, source);
      return env({ VALET_EXTEND: module });
    };
    const badJson = join(folder(), "valet.config.json");
    writeFileSync(badJson, "{ name: ");
    const notAFolder = join(folder(), "a-file");
    writeFileSync(notAFolder, "");
    const yaml = join(folder(), "openapi.yaml");
    writeFileSync(yaml, "openapi: 3.1.0\npaths: {}\n");

    const cases: [string, Partial<ServeOptions>, RegExp][] = [
      ["no issuer", { env: env({ VALET_ISSUER: undefined }) }, /VALET_ISSUER is not set/],
      ["an issuer that is not a URL", { env: env({ VALET_ISSUER: "valet.acme.test" }) }, /VALET_ISSUER must be a full URL/],
      ["an issuer on plain http", { env: env({ VALET_ISSUER: "http://valet.acme.test" }) }, /issuer must be an https URL/],
      ["no config file named", { env: env(), config: undefined }, /VALET_CONFIG is not set/],
      ["a config file that is not there", { env: env({ VALET_CONFIG: join(root, "nope.json") }), config: undefined }, /VALET_CONFIG names could not be read/],
      ["a config file that is not JSON", { env: env({ VALET_CONFIG: badJson }), config: undefined }, /valet.config.json is not valid JSON/],
      ["an OpenAPI file that is not there", { env: env({ VALET_OPENAPI: join(root, "nope.json") }) }, /VALET_OPENAPI names could not be read/],
      ["an OpenAPI file written as YAML", { env: env({ VALET_OPENAPI: yaml }) }, /VALET_OPENAPI names is not JSON.*YAML/],
      ["an OpenAPI document given twice", { env: env({ VALET_OPENAPI: yaml }), config: file({ openapi: { openapi: "3.1.0", paths: {} } }) }, /VALET_OPENAPI or `openapi` in valet.config.json, not both/],
      ["a misspelled setting in the file", { config: { ...file(), scope: [] } as never }, /scope is not a setting/],
      ["the example address", { config: file({ upstream: { url: "https://api.example.com/v1" } }) }, /still has the example address/],
      ["a platform with a scope the API does not have", { config: file({ platforms: [{ id: "acme", issuer: PLATFORM, keys: { jwks: acme.jwks }, scopes: ["api.admin"] }] }) }, /^Valet: platform "acme".*api.admin/],
      ["providers with nobody to confirm them", { config: file({ providers: [{ issuer: "https://provider.acme.test", name: "P", keys: { jwks: acme.jwks } }] }) }, /no identity was added/],
      ["no signing key", { env: env({ VALET_SIGNING_KEY: undefined }) }, /VALET_SIGNING_KEY is not set. Run this with the command `keys`/],
      ["a signing key that is not a key", { env: env({ VALET_SIGNING_KEY: "not-a-key" }) }, /VALET_SIGNING_KEY must be a private key/],
      ["a signing key given twice", { env: env({ VALET_SIGNING_KEY_FILE: "/run/secrets/key" }) }, /VALET_SIGNING_KEY or VALET_SIGNING_KEY_FILE, not both/],
      ["a secret file that is not there", { env: env({ VALET_SIGNING_KEY: undefined, VALET_SIGNING_KEY_FILE: join(root, "nope") }) }, /VALET_SIGNING_KEY_FILE names could not be read/],
      ["no encryption secret", { env: env({ VALET_ENCRYPTION_SECRET: undefined }) }, /VALET_ENCRYPTION_SECRET is not set/],
      ["an encryption secret that is too short", { env: env({ VALET_ENCRYPTION_SECRET: "c2hvcnQ" }) }, /at least 32 bytes/],
      ["retired keys that are not a list", { env: env({ VALET_RETIRED_KEYS: "{}" }) }, /retiredKeys/],
      ["no data folder", { env: env({ VALET_DATA: undefined }) }, /VALET_DATA is not set/],
      ["a data folder that is a file", { env: env({ VALET_DATA: notAFolder }) }, /VALET_DATA must name a folder/],
      ["a port that is not one", { env: env({ PORT: "eighty" }) }, /PORT must be a number/],
      ["a port out of range", { env: env({ PORT: "70000" }) }, /PORT must be a number/],
      ["an extend module that is not there", { env: env({ VALET_EXTEND: join(root, "nope.mjs") }) }, /VALET_EXTEND names could not be loaded/],
      ["an extend module with no default export", { env: extend("export const extend = (config) => config;") }, /must have a function as its default export/],
      ["an extend that returns nothing", { env: extend("export default () => {};") }, /extend must return the configuration/],
      ["an extend that breaks the setup", { env: extend("export default (config) => ({ ...config, scopes: [] });") }, /at least one scope is required/],
      ["a setting of serve that does not exist", { port: 1 } as never, /port is not a setting/],
    ];
    for (const [name, options, message] of cases) await refuses(options, message).catch((error) => Promise.reject(new Error(`${name}: ${error.message}`)));
  });

  it("never repeats a secret in what it says", async () => {
    const secret = "sk_this_must_not_be_printed";
    for (const name of ["VALET_SIGNING_KEY", "VALET_ENCRYPTION_SECRET", "VALET_RETIRED_KEYS"]) {
      const error = await serve({ env: env({ [name]: secret }), config: file() }).then(
        () => null,
        (thrown: Error) => thrown,
      );
      expect(error?.message, name).toBeTruthy();
      expect(error!.message, name).not.toContain(secret);
    }
  });

  it("does not start when the first check of keys and storage fails, and leaves the port free", async () => {
    const broken = (config: Parameters<NonNullable<ServeOptions["extend"]>>[0]) => ({
      ...config,
      keys: { ...config.keys, jwks: async () => ({ keys: [] }) },
    });
    await refuses({ extend: broken }, /the self-check failed/);
    await start();
    expect((await fetch(`${issuer()}/healthz`)).status).toBe(200);
  });

  it("says so when the port is taken", async () => {
    await start();
    await expect(serve({ env: env(), config: file() })).rejects.toThrow(/EADDRINUSE/);
  });
});
