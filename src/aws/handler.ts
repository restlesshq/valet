import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { KMSClient } from "@aws-sdk/client-kms";

import type { ValetConfig } from "../config.js";
import {
  checkDeployFile,
  checkDeployTrust,
  checkProvidersUsable,
  fromDeployFile,
  requiredEnv,
  type DeployConfig,
} from "../deployConfig.js";
import { lambdaHandler } from "../lambda.js";
import { describe, fail, httpUrl, isRecord, optionalFunc, settingsOf } from "../validate.js";
import { createValet } from "../valet.js";
import { dynamoStorage } from "./dynamoStorage.js";
import { kmsKeys } from "./kmsKeys.js";

/** What `valet.config.json` holds: everything about your API that is not a secret. */
export type AwsDeployConfig = DeployConfig;

export interface AwsHandlerOptions {
  /** The function's environment, as the deploy template sets it. */
  env: Record<string, string | undefined>;
  /** Add what a file cannot hold, such as `identity` or `credential`. */
  extend?: (config: ValetConfig) => ValetConfig;
  dynamo?: DynamoDBClient;
  kms?: KMSClient;
}

/** The Lambda handler the deploy template runs: DynamoDB for storage, KMS for keys. */
export function awsHandler(config: AwsDeployConfig, options: AwsHandlerOptions) {
  settingsOf("awsHandler options", options, ["env", "extend", "dynamo", "kms"]);
  if (!isRecord(options.env)) fail(`awsHandler options.env must be the environment, such as process.env. It was ${describe(options.env)}.`);
  optionalFunc("awsHandler options.extend", options.extend);
  const { env } = options;

  checkDeployFile(config);

  // The address is configuration, never something read from an event. A direct invoke can put
  // anything in an event, and every address would otherwise become an issuer with our keys.
  const issuer = httpUrl("the environment variable VALET_ISSUER", requiredEnv(env, "VALET_ISSUER"));
  if (issuer.pathname !== "/" || issuer.search || issuer.hash) {
    fail("the environment variable VALET_ISSUER must be only scheme, host and port, such as https://valet.example.com.");
  }
  const origin = issuer.origin;
  checkDeployTrust(config, origin);

  const storage = dynamoStorage({
    client: options.dynamo ?? new DynamoDBClient({}),
    table: requiredEnv(env, "TABLE_NAME"),
    platforms: config.platforms,
    providers: config.providers,
  });
  const keys = kmsKeys({
    client: options.kms ?? new KMSClient({}),
    signingKeyId: requiredEnv(env, "SIGNING_KEY_ID"),
    encryptionKeyId: requiredEnv(env, "ENCRYPTION_KEY_ID"),
  });
  const base: ValetConfig = { issuer: origin, ...fromDeployFile(config), storage, keys };
  const final = options.extend ? options.extend(base) : base;
  if (!isRecord(final)) fail(`awsHandler options.extend must return the configuration. It returned ${describe(final)}.`);
  checkProvidersUsable(config, final);
  return lambdaHandler(createValet(final), { origin });
}
