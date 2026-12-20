import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { KMSClient } from "@aws-sdk/client-kms";

import type { OpenApiDocument, Scope, Upstream, ValetConfig } from "../config.js";
import { lambdaHandler } from "../lambda.js";
import type { Platform, Provider } from "../storage.js";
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

/** The Lambda handler the deploy template runs: DynamoDB for storage, KMS for keys. */
export function awsHandler(config: AwsDeployConfig, options: AwsHandlerOptions) {
  const { env } = options;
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
  // The address is configuration, never something read from an event. A direct invoke can put
  // anything in an event, and every address would otherwise become an issuer with our keys.
  const origin = new URL(required(env, "VALET_ISSUER")).origin;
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
  return lambdaHandler(createValet(options.extend ? options.extend(base) : base), { origin });
}
