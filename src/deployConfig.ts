import type { OpenApiDocument, Scope, Upstream, ValetConfig } from "./config.js";
import type { Platform, Provider } from "./storage.js";
import { checkPlatforms, checkProviders } from "./trust.js";
import { fail, httpUrl, isRecord, settingsOf } from "./validate.js";

/** What `valet.config.json` holds: everything about your API that is not a secret. */
export interface DeployConfig {
  name: string;
  scopes: Scope[];
  upstream: Upstream;
  /** Agent platforms whose agents may act on their own (WAG). */
  platforms?: Platform[];
  /** auth.md providers. They only matter once `extend` adds a sign-in. */
  providers?: Provider[];
  anonymous?: { scopes: string[] };
  openapi?: OpenApiDocument;
  /** False issues plain bearer tokens only. See `dpop` in the README. */
  dpop?: boolean;
}

type Env = Record<string, string | undefined>;

const CONFIG_FILE = ["name", "scopes", "upstream", "platforms", "providers", "anonymous", "openapi", "dpop"] as const;

/** True for the addresses set aside for examples, which no real API answers at. */
function isExampleHost(hostname: string): boolean {
  return /(^|\.)example\.(com|net|org)$/.test(hostname) || hostname.endsWith(".example");
}

/** Only the name, message and stack. An error object can carry the request that caused it,
 *  credential and all, and whatever is logged here is kept by whoever collects the logs. */
export function logError(error: unknown): void {
  const { name, message, stack } = error instanceof Error ? error : new Error(String(error));
  console.error(JSON.stringify({ error: name, message, stack }));
}

export function requiredEnv(env: Env, name: string): string {
  const value = env[name];
  if (!value) throw new Error(`Valet: the environment variable ${name} is not set.`);
  return value;
}

/** The file is plain JSON that nothing has type-checked. A misspelled setting in it would be
 *  ignored, so each one is checked by name. */
export function checkDeployFile(config: DeployConfig): void {
  const file = settingsOf("valet.config.json", config, CONFIG_FILE);
  if (file.upstream === undefined) fail("valet.config.json has no upstream. Put your API's address in upstream.url.");
  const upstream = httpUrl("valet.config.json upstream.url", isRecord(file.upstream) ? file.upstream.url : undefined);
  // Deployed as it comes, Valet would send people's API keys to an address that is not theirs.
  if (isExampleHost(upstream.hostname)) {
    fail(`valet.config.json still has the example address ${upstream.hostname}. Put your own API's address in upstream.url.`);
  }
}

/** Check the platforms and providers the file trusts against the address Valet is served at. */
export function checkDeployTrust(config: DeployConfig, issuer: string): void {
  const scopes = Array.isArray(config.scopes) ? config.scopes.map((scope) => (isRecord(scope) ? String(scope.name) : "")) : [];
  checkPlatforms(config.platforms ?? [], { issuer, scopes });
  checkProviders(config.providers ?? []);
}

/** What the file gives a Valet. Whoever deploys it adds the issuer, the storage and the keys. */
export function fromDeployFile(config: DeployConfig) {
  return {
    name: config.name,
    scopes: config.scopes,
    upstream: config.upstream,
    ...(config.anonymous ? { anonymous: config.anonymous } : {}),
    ...(config.openapi ? { openapi: config.openapi } : {}),
    ...(config.dpop === undefined ? {} : { dpop: config.dpop }),
    onError: logError,
    onEvent: (happened) => console.log(JSON.stringify(happened)),
  } satisfies Partial<ValetConfig>;
}

/** A provider's word is only taken once the person has signed in and confirmed it. */
export function checkProvidersUsable(config: DeployConfig, final: ValetConfig): void {
  if ((config.providers ?? []).length > 0 && !final.identity) {
    fail("valet.config.json lists providers, but no identity was added in extend, so nobody could ever confirm one.");
  }
}
