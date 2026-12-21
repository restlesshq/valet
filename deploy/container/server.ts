import { newKeys, serve } from "../../src/server/index.js";

// Your API's details live in valet.config.json, and everything else in the environment. To add
// your own sign-in or supply the API's credential, name a module in VALET_EXTEND.
const [command = "serve"] = process.argv.slice(2);

if (command === "keys") {
  process.stdout.write(await newKeys());
} else if (command === "serve") {
  try {
    const running = await serve({ env: process.env });
    for (const signal of ["SIGTERM", "SIGINT"] as const) {
      process.once(signal, () => void running.close().then(() => process.exit(0)));
    }
  } catch (error) {
    // The message alone. A stack trace is noise beside "this setting is wrong".
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  }
} else {
  console.error('Valet: the command must be "serve" or "keys".');
  process.exit(2);
}
