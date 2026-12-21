import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { KMSClient } from "@aws-sdk/client-kms";

import type { OpenApiDocument, Scope, Upstream, ValetConfig } from "../config.js";
import { lambdaHandler } from "../lambda.js";
import type { Platform, Provider } from "../storage.js";
import { checkPlatforms, checkProviders } from "../trust.js";
import { describe, fail, httpUrl, isRecord, optionalFunc, settingsOf } from "../validate.js";
import { createValet } from "../valet.js";
import { dynamoStorage } from "./dynamoStorage.js";
import { kmsKeys } from "./kmsKeys.js";

/** What `valet.config.json` holds: everything about your API that is not a secret. */
export interface AwsDeployConfig {
  name: string;
  scopes: Scope[];
  upstream: Upstream;
  /** Agent platforms whose agents may act on their own (WAG). */
  platforms?: Platform[];
  /** auth.md providers. They only matter once `extend` adds a sign-in. */
  providers?: Provider[];
  anonymous?: { scopes: string[] };
  openapi?: OpenApiDocument;
}

export interface AwsHandlerOptions {
  /** The function's environment, as the deploy template sets it. */
  env: Record<string, string | undefined>;
  /** Add what a file cannot hold, such as `identity` or `credential`. */
  extend?: (config: ValetConfig) => ValetConfig;
  dynamo?: DynamoDBClient;
  kms?: KMSClient;
}

/** Only the name, message and stack. An error object can carry the request that caused it,
 *  credential and all, and whatever is logged here is kept in CloudWatch. */
function logError(error: unknown): void {
  const { name, message, stack } = error instanceof Error ? error : new Error(String(error));
  console.error(JSON.stringify({ error: name, message, stack }));
}

function required(env: AwsHandlerOptions["env"], name: string): string {
  const value = env[name];
  if (!value) throw new Error(`Valet: the environment variable ${name} is not set.`);
  return value;
}

const CONFIG_FILE = ["name", "scopes", "upstream", "platforms", "providers", "anonymous", "openapi"] as const;

/** True for the addresses set aside for examples, which no real API answers at. */
function isExampleHost(hostname: string): boolean {
  return /(^|\.)example\.(com|net|org)$/.test(hostname) || hostname.endsWith(".example");
}

/** The Lambda handler the deploy template runs: DynamoDB for storage, KMS for keys. */
export function awsHandler(config: AwsDeployConfig, options: AwsHandlerOptions) {
  settingsOf("awsHandler options", options, ["env", "extend", "dynamo", "kms"]);
  if (!isRecord(options.env)) fail(`awsHandler options.env must be the environment, such as process.env. It was ${describe(options.env)}.`);
  optionalFunc("awsHandler options.extend", options.extend);
  const { env } = options;

  // The file is plain JSON that nothing has type-checked. A misspelled setting in it would be
  // ignored, so each one is checked by name.
  const file = settingsOf("valet.config.json", config, CONFIG_FILE);
  if (file.upstream === undefined) fail("valet.config.json has no upstream. Put your API's address in upstream.url.");
  const upstream = httpUrl("valet.config.json upstream.url", isRecord(file.upstream) ? file.upstream.url : undefined);
  // Deployed as it comes, Valet would send people's API keys to an address that is not theirs.
  if (isExampleHost(upstream.hostname)) {
    fail(`valet.config.json still has the example address ${upstream.hostname}. Put your own API's address in upstream.url.`);
  }

  // The address is configuration, never something read from an event. A direct invoke can put
  // anything in an event, and every address would otherwise become an issuer with our keys.
  const issuer = httpUrl("the environment variable VALET_ISSUER", required(env, "VALET_ISSUER"));
  if (issuer.pathname !== "/" || issuer.search || issuer.hash) {
    fail("the environment variable VALET_ISSUER must be only scheme, host and port, such as https://valet.example.com.");
  }
  const origin = issuer.origin;
  const scopeNames = Array.isArray(file.scopes) ? file.scopes.map((scope) => (isRecord(scope) ? String(scope.name) : "")) : [];
  checkPlatforms(config.platforms ?? [], { issuer: origin, scopes: scopeNames });
  checkProviders(config.providers ?? []);

  const storage = dynamoStorage({
    client: options.dynamo ?? new DynamoDBClient({}),
    table: required(env, "TABLE_NAME"),
    platforms: config.platforms,
    providers: config.providers,
  });
  const keys = kmsKeys({
    client: options.kms ?? new KMSClient({}),
    signingKeyId: required(env, "SIGNING_KEY_ID"),
    encryptionKeyId: required(env, "ENCRYPTION_KEY_ID"),
  });
  const base: ValetConfig = {
    issuer: origin,
    name: config.name,
    scopes: config.scopes,
    upstream: config.upstream,
    ...(config.anonymous ? { anonymous: config.anonymous } : {}),
    ...(config.openapi ? { openapi: config.openapi } : {}),
    storage,
    keys,
    onError: logError,
    onEvent: (happened) => console.log(JSON.stringify(happened)),
  };
  const final = options.extend ? options.extend(base) : base;
  if (!isRecord(final)) fail(`awsHandler options.extend must return the configuration. It returned ${describe(final)}.`);
  // A provider's word is only taken once the person has signed in and confirmed it.
  if ((config.providers ?? []).length > 0 && !final.identity) {
    fail("valet.config.json lists providers, but no identity was added in extend, so nobody could ever confirm one.");
  }
  return lambdaHandler(createValet(final), { origin });
}
