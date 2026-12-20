import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { KMSClient } from "@aws-sdk/client-kms";

import { adapterClientIp } from "../clientIp.js";
import type { OpenApiDocument, Scope, Upstream, ValetConfig } from "../config.js";
import { lambdaHandler, type LambdaHttpEvent, type LambdaHttpResult } from "../lambda.js";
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
  const handlers = new Map<string, (event: LambdaHttpEvent) => Promise<LambdaHttpResult>>();

  return async (event: LambdaHttpEvent): Promise<LambdaHttpResult> => {
    // With no address configured, the one API Gateway serves this API on is used. That name
    // comes from the gateway, which only answers for its own domains, and not from the caller.
    const domain = event.requestContext.domainName;
    const origin = env.VALET_ISSUER || (domain ? `https://${domain}` : "");
    if (!origin) throw new Error("Valet: no public address. Set VALET_ISSUER.");

    let handler = handlers.get(origin);
    if (!handler) {
      const base: ValetConfig = {
        issuer: origin,
        name: config.name,
        scopes: config.scopes,
        upstream: config.upstream,
        ...(config.anonymous ? { anonymous: config.anonymous } : {}),
        ...(config.openapi ? { openapi: config.openapi } : {}),
        storage,
        keys,
        clientIp: adapterClientIp,
        // Lambda sends what is logged to CloudWatch. Nothing here ever holds a key or a token.
        onError: (error) => console.error(error),
        onEvent: (happened) => console.log(JSON.stringify(happened)),
      };
      handler = lambdaHandler(createValet(options.extend ? options.extend(base) : base), { origin });
      handlers.set(origin, handler);
    }
    return handler(event);
  };
}
