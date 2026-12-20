import { awsHandler, type AwsDeployConfig } from "../../src/aws/index.js";
import config from "./valet.config.json" with { type: "json" };

// Your API's details live in valet.config.json. To add your own sign-in or to supply the
// API's credential yourself, pass `extend` here: it receives the config and returns a new one.
export const handler = awsHandler(config as AwsDeployConfig, { env: process.env });
