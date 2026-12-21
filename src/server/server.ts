import { readFileSync, statSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import type { JWK } from "jose";

import { generateSigningKey, localKeys } from "../adapters/localKeys.js";
import type { ValetConfig } from "../config.js";
import {
  checkDeployFile,
  checkDeployTrust,
  checkProvidersUsable,
  fromDeployFile,
  requiredEnv,
  type DeployConfig,
} from "../deployConfig.js";
import { base64url, fromBase64url, randomBytes } from "../encoding.js";
import { nodeListener } from "../node.js";
import { sqliteStorage } from "../sqlite/sqliteStorage.js";
import { describe, fail, httpUrl, isRecord, optionalFunc, settingsOf } from "../validate.js";
import { createValet, type Valet } from "../valet.js";

type Env = Record<string, string | undefined>;
type Extend = (config: ValetConfig) => ValetConfig | Promise<ValetConfig>;

export interface ServeOptions {
  /** The environment, such as process.env. Every setting that is not in the file comes from it. */
  env: Env;
  /** What valet.config.json holds. Left out, it is read from the file `VALET_CONFIG` names. */
  config?: DeployConfig;
  /** Add what a file cannot hold, such as `identity` or `credential`. Left out, it is the
   *  default export of the module `VALET_EXTEND` names, if that is set. */
  extend?: Extend;
}

export interface Running {
  valet: Valet;
  server: Server;
  port: number;
  /** Stop taking requests, let those under way finish, and let go of the database. */
  close(): Promise<void>;
}

const CLOSE_AFTER_MS = 10_000;

/** A setting given directly, or as a file that holds it, which is how secret stores hand one over. */
function setting(env: Env, name: string): string | undefined {
  const direct = env[name];
  const path = env[`${name}_FILE`];
  if (direct && path) fail(`set the environment variable ${name} or ${name}_FILE, not both.`);
  if (!path) return direct || undefined;
  try {
    return readFileSync(path, "utf8").trim();
  } catch {
    fail(`the file that the environment variable ${name}_FILE names could not be read.`);
  }
}

/** A key as the `keys` command prints it, or as plain JSON. Never repeated in a message. */
function jsonSetting(env: Env, name: string, shape: string): unknown {
  const given = setting(env, name);
  if (given === undefined) return undefined;
  try {
    return JSON.parse(given.startsWith("{") || given.startsWith("[") ? given : new TextDecoder().decode(fromBase64url(given)));
  } catch {
    fail(`the environment variable ${name} must be ${shape}, as JSON or as the \`keys\` command prints it.`);
  }
}

function readConfig(env: Env): DeployConfig {
  const path = requiredEnv(env, "VALET_CONFIG");
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch {
    fail(`the file that the environment variable VALET_CONFIG names could not be read. It should be your valet.config.json, at ${path}.`);
  }
  try {
    return JSON.parse(raw) as DeployConfig;
  } catch (error) {
    fail(`valet.config.json is not valid JSON: ${error instanceof Error ? error.message : "it could not be read"}`);
  }
}

async function loadExtend(path: string): Promise<Extend> {
  let loaded: { default?: unknown };
  try {
    loaded = (await import(/* @vite-ignore */ pathToFileURL(resolve(path)).href)) as { default?: unknown };
  } catch (error) {
    fail(`the module that the environment variable VALET_EXTEND names could not be loaded: ${error instanceof Error ? error.message : "it failed"}`);
  }
  if (typeof loaded.default !== "function") {
    fail("the module that the environment variable VALET_EXTEND names must have a function as its default export: (config) => config.");
  }
  return loaded.default as Extend;
}

function portOf(env: Env): number {
  const given = env.PORT || "8080";
  const port = Number(given);
  if (!/^\d+$/.test(given) || port < 1 || port > 65535) fail("the environment variable PORT must be a number from 1 to 65535.");
  return port;
}

/** A new signing key and encryption secret, as lines for an environment file. */
export async function newKeys(): Promise<string> {
  const signingKey = base64url(new TextEncoder().encode(JSON.stringify(await generateSigningKey())));
  return `VALET_SIGNING_KEY=${signingKey}\nVALET_ENCRYPTION_SECRET=${base64url(randomBytes(32))}\n`;
}

/** Valet as a server of its own: one SQLite file for storage, and keys from the environment.
 *  This is what the container image runs. Rejects, with what is wrong, sooner than start badly. */
export async function serve(options: ServeOptions): Promise<Running> {
  settingsOf("serve options", options, ["env", "config", "extend"]);
  if (!isRecord(options.env)) fail(`serve options.env must be the environment, such as process.env. It was ${describe(options.env)}.`);
  optionalFunc("serve options.extend", options.extend);
  const { env } = options;

  const config = options.config ?? readConfig(env);
  checkDeployFile(config);
  const issuer = requiredEnv(env, "VALET_ISSUER");
  httpUrl("the environment variable VALET_ISSUER", issuer);
  checkDeployTrust(config, issuer);
  const port = portOf(env);

  const missing = (name: string) => `the environment variable ${name} is not set. Run this with the command \`keys\` to make one, and keep it secret.`;
  const signingKey = jsonSetting(env, "VALET_SIGNING_KEY", "a private key (a JWK)") ?? fail(missing("VALET_SIGNING_KEY"));
  const encryptionSecret = setting(env, "VALET_ENCRYPTION_SECRET") ?? fail(missing("VALET_ENCRYPTION_SECRET"));
  const retired = jsonSetting(env, "VALET_RETIRED_KEYS", "a list of public keys (JWKs)");
  // What /.well-known/jwks.json showed before the key was replaced can be pasted in whole.
  const retiredKeys = isRecord(retired) && "keys" in retired ? retired.keys : retired;
  const keys = localKeys({ signingKey: signingKey as JWK, encryptionSecret, ...(retiredKeys === undefined ? {} : { retiredKeys: retiredKeys as JWK[] }) });

  const folder = requiredEnv(env, "VALET_DATA");
  if (!statSync(folder, { throwIfNoEntry: false })?.isDirectory()) {
    fail(`the environment variable VALET_DATA must name a folder that exists, such as a mounted volume. ${folder} is not one.`);
  }
  const extend = options.extend ?? (env.VALET_EXTEND ? await loadExtend(env.VALET_EXTEND) : undefined);
  const storage = sqliteStorage({ file: join(folder, "valet.db"), platforms: config.platforms, providers: config.providers });

  try {
    const base: ValetConfig = { issuer, ...fromDeployFile(config), storage, keys };
    const final = extend ? await extend(base) : base;
    if (!isRecord(final)) fail(`extend must return the configuration. It returned ${describe(final)}.`);
    checkProvidersUsable(config, final);
    const valet = createValet(final);
    // Keys, storage and documents are tried now, so a server that could not work never starts.
    await valet.check();

    const header = env.VALET_CLIENT_IP_HEADER;
    const listener = nodeListener(valet, header ? { clientIpHeader: header } : {});
    const server = createServer((req, res) => {
      // For whatever keeps the server running. It says that requests are being answered, no more.
      if (req.method === "GET" && req.url === "/healthz") {
        res.writeHead(200, { "content-type": "text/plain", "cache-control": "no-store" }).end("ok");
        return;
      }
      void listener(req, res);
    });
    await new Promise<void>((started, failed) => {
      server.once("error", failed);
      server.listen(port, () => started());
    });
    console.log(JSON.stringify({ message: "Valet is listening.", issuer: valet.issuer, port }));

    const close = () =>
      new Promise<void>((closed) => {
        server.close(() => {
          storage.close();
          closed();
        });
        server.closeIdleConnections();
        // A request that never ends must not keep the server from stopping.
        setTimeout(() => server.closeAllConnections(), CLOSE_AFTER_MS).unref();
      });
    return { valet, server, port, close };
  } catch (error) {
    storage.close();
    throw error;
  }
}
