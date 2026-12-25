// Try Valet with a real agent: a made-up pet store, Valet in front of it, and a public address.
//
//   npm run try            a public address, through a Cloudflare quick tunnel
//   npm run try -- --local  this machine only, at http://localhost:8787
//
// To use a tunnel of your own, start it first and pass its address:
//   VALET_ISSUER=https://your-tunnel.example npm run try
//
// Nothing here is kept. Each start has new keys, so every earlier sign-in is gone.

import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";

import { createValet, generateSigningKey, localKeys, memoryStorage } from "../../dist/index.js";
import { nodeListener } from "../../dist/node.js";
import { DEMO_KEY, openapi, startPetStore } from "./petstore.mjs";

const VALET_PORT = Number(process.env.VALET_PORT || 8787);
const STORE_PORT = Number(process.env.PETSTORE_PORT || 8788);
const TUNNEL_WAIT_MS = 30_000;

const say = (line = "") => console.log(line);
const stop = (message) => {
  console.error(`\n${message}\n`);
  process.exit(1);
};

/** Start a Cloudflare quick tunnel to `port`. Resolves to its public address and the process. */
function quickTunnel(port) {
  return new Promise((resolve, reject) => {
    const child = spawn("cloudflared", ["tunnel", "--url", `http://localhost:${port}`], { stdio: ["ignore", "pipe", "pipe"] });
    let output = "";
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error("cloudflared did not give an address within 30 seconds."));
    }, TUNNEL_WAIT_MS);
    const read = (chunk) => {
      output += chunk;
      const found = /https:\/\/[a-z0-9-]+\.trycloudflare\.com/.exec(output);
      if (!found) return;
      clearTimeout(timer);
      resolve({ address: found[0], child });
    };
    child.stdout.on("data", read);
    child.stderr.on("data", read);
    child.once("error", (error) => {
      clearTimeout(timer);
      reject(error.code === "ENOENT" ? new Error("NOT_INSTALLED") : error);
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`cloudflared stopped (exit ${code}) before giving an address.`));
    });
  });
}

/** Where Valet will be reached, and the tunnel process if this script started one. */
async function publicAddress() {
  if (process.argv.includes("--local")) return { issuer: `http://localhost:${VALET_PORT}` };
  const given = process.env.VALET_ISSUER;
  if (given) {
    let parsed;
    try {
      parsed = new URL(given);
    } catch {
      stop(`VALET_ISSUER is not an address: ${given}`);
    }
    if (parsed.pathname !== "/" || parsed.search) stop("VALET_ISSUER must be an address with no path, such as https://your-tunnel.example");
    return { issuer: parsed.origin };
  }
  say("Opening a public address with cloudflared...");
  try {
    const { address, child } = await quickTunnel(VALET_PORT);
    return { issuer: address, tunnel: child };
  } catch (error) {
    if (error.message !== "NOT_INSTALLED") stop(error.message);
    return stop(
      [
        "A real agent needs a public https address to reach Valet, and cloudflared is not installed.",
        "",
        "  Install it:            brew install cloudflared   (or see developers.cloudflare.com/cloudflare-one)",
        "  Or bring your own:     VALET_ISSUER=https://your-tunnel.example npm run try",
        `                         (point the tunnel at http://localhost:${VALET_PORT} first)`,
        "  Or stay on this machine: npm run try -- --local",
      ].join("\n"),
    );
  }
}

const { issuer, tunnel } = await publicAddress();
const cleanUp = () => tunnel?.kill();
// Without the tunnel the address is dead, and an agent would only see timeouts.
tunnel?.once("exit", () => stop("The tunnel stopped, so the public address no longer works. Start again for a new one."));
for (const signal of ["SIGINT", "SIGTERM"]) {
  process.once(signal, () => {
    tunnel?.removeAllListeners("exit");
    cleanUp();
    process.exit(0);
  });
}

try {
  await startPetStore({
    port: STORE_PORT,
    onCall: (call) => {
      const who = [call.agent && `agent ${call.agent}`, call.person && `for ${call.person}`].filter(Boolean).join(" ");
      say(`  pet store  ${call.method} ${call.path} -> ${call.status}${who ? `   (${who})` : ""}`);
    },
  });
} catch (error) {
  cleanUp();
  stop(`The pet store could not start on port ${STORE_PORT}: ${error.message}\nSet PETSTORE_PORT to use another.`);
}

const valet = createValet({
  issuer,
  name: "Pet Store (test)",
  scopes: [
    { name: "pets.read", description: "See the pets in the store" },
    { name: "pets.write", description: "Add and remove pets", write: true },
  ],
  // The pet store. `callerHeaders` tells it which agent is calling, which it prints.
  upstream: { url: `http://localhost:${STORE_PORT}`, callerHeaders: true },
  openapi,
  storage: memoryStorage(),
  // New on every start. A real deployment makes these once and keeps them secret.
  keys: localKeys({ signingKey: await generateSigningKey(), encryptionSecret: randomBytes(32).toString("base64url") }),
  onEvent: (event) => {
    if (event.type === "signin.approved") say(`  valet      ${event.clientId} was approved for: ${event.scopes.join(", ")}`);
    if (event.type === "token.issued") say(`  valet      a pass was issued (${event.standard}) for: ${event.scopes.join(", ")}`);
    if (event.type === "agent.refused") say(`  valet      an agent was refused at ${event.where}: ${event.detail}`);
    if (event.type === "call.limited") say(`  valet      a call was over the limit ${event.limit}`);
  },
  onError: (error) => say(`  valet      error: ${error instanceof Error ? error.message : String(error)}`),
});

try {
  await valet.check();
} catch (error) {
  cleanUp();
  stop(`Valet is not set up correctly: ${error instanceof Error ? error.message : String(error)}`);
}

// Behind the tunnel every request arrives from this machine. Cloudflare names the real caller.
const listener = nodeListener(valet, tunnel ? { clientIpHeader: "cf-connecting-ip" } : {});
const server = createServer(listener);
server.once("error", (error) => {
  cleanUp();
  stop(`Valet could not start on port ${VALET_PORT}: ${error.message}\nSet VALET_PORT to use another.`);
});
server.listen(VALET_PORT, "127.0.0.1", async () => {
  // Asked the way an agent would, so a wrong setup is said now and not found by the agent.
  const found = await valet.handle(new Request(`${issuer}/.well-known/poppy.json`));
  const local = issuer.startsWith("http://");

  say();
  say("Valet is running in front of a made-up pet store.");
  say();
  say(`  Give your agent this address:   ${issuer}`);
  say(`  When it asks for an API key:    ${DEMO_KEY}`);
  say();
  say("Ask the agent to connect to that address, then to list the pets, then to add one.");
  say("It will send you to an approval page. Tick what it may do and paste the key.");
  say();
  if (found.status !== 200) {
    const why = (await found.json().catch(() => ({}))).error_description;
    say(`  Personal agents cannot find this server: ${why ?? `poppy.json answered ${found.status}`}`);
  } else if (local) {
    say("  This address works on this machine only. An agent on the internet cannot reach it.");
  } else {
    say(`  What an agent reads first:      ${issuer}/.well-known/poppy.json`);
  }
  say("  Stop with Ctrl-C. Nothing is kept: every sign-in ends when this stops.");
  say();
  say("What happens:");
});
