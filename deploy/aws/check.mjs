// Loads the built function the way Lambda will, with stand-in settings, so that a mistake in
// valet.config.json is reported here and now instead of after a deploy.
Object.assign(process.env, {
  TABLE_NAME: "check",
  SIGNING_KEY_ID: "check-signing",
  ENCRYPTION_KEY_ID: "check-encryption",
  VALET_ISSUER: process.env.VALET_ISSUER || "https://valet.invalid",
  AWS_REGION: process.env.AWS_REGION || "us-east-1",
});

try {
  await import("./dist/index.mjs");
  console.log("valet.config.json is valid.");
} catch (error) {
  console.error(error instanceof Error ? error.message : error);
  process.exit(1);
}
