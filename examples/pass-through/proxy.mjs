// Try pass-through: a made-up pet store, and Valet in front of it sending each caller's own key on.
// `npm run try:proxy` starts both. Add `-- --check` to make the calls, print the answers and stop.

import { randomBytes } from "node:crypto";
import { createServer } from "node:http";

import { createValet, generateSigningKey, localKeys, memoryStorage } from "../../dist/index.js";
import { nodeListener } from "../../dist/node.js";
import { DEMO_KEY, openapi, startPetStore } from "../try/petstore.mjs";

const VALET_PORT = Number(process.env.VALET_PORT || 8789);
const STORE_PORT = Number(process.env.PETSTORE_PORT || 8790);
const address = `http://localhost:${VALET_PORT}`;
const check = process.argv.includes("--check");

const say = (line = "") => console.log(line);

const store = await startPetStore({ port: STORE_PORT });

// How many calls each caller has made this minute, by key or, with none, by address.
const counts = new Map();
const CALLS_PER_MINUTE = 60;

const valet = createValet({
  issuer: address,
  name: "Pet Store (test)",
  // No scopes: a key that is passed through may do whatever the pet store lets it.
  scopes: [],
  upstream: {
    url: `http://localhost:${STORE_PORT}`,
    // Every path of this address is the pet store's, but /openapi.json.
    mount: "/",
    passThrough: { keysUrl: "https://petstore.example/account/keys" },
    // The store is on this machine. Without this, pass-through refuses to call it.
    allowPrivateNetwork: true,
  },
  // The store's document, with how it takes its key: that is where Valet learns what to ask for.
  openapi: {
    ...openapi,
    security: [{ key: [] }],
    components: { securitySchemes: { key: { type: "http", scheme: "bearer" } } },
  },
  storage: memoryStorage(),
  keys: localKeys({ signingKey: await generateSigningKey(), encryptionSecret: randomBytes(32).toString("base64url") }),
  // Pass-through needs a limit, or a plain word that there is none. This one is the simplest
  // that works: a real one counts somewhere every copy of your server can see.
  limitCall: async ({ key, ip }) => {
    const minute = Math.floor(Date.now() / 60_000);
    const caller = `${minute}:${key?.masked ?? ip ?? "unknown"}`;
    counts.set(caller, (counts.get(caller) ?? 0) + 1);
    for (const old of counts.keys()) if (!old.startsWith(`${minute}:`)) counts.delete(old);
    return counts.get(caller) > CALLS_PER_MINUTE ? { retryAfterSeconds: 60 } : null;
  },
  // One line for each call, sent on or refused. The key is in it only as its last four characters.
  onCall: (call) => {
    const what = call.forwarded ? "sent on" : `refused (${call.error})`;
    say(`  valet  ${call.method} ${call.path} -> ${call.status}  ${what}  key ${call.key?.masked ?? "none"}  ${call.durationMs} ms  ${call.operation?.id ?? "no operation"}`);
  },
  onError: (error) => say(`  valet  error: ${error instanceof Error ? error.message : String(error)}`),
});
await valet.check();

const server = createServer(nodeListener(valet));
await new Promise((resolve) => server.listen(VALET_PORT, "127.0.0.1", resolve));

const calls = [
  ["With no key: Valet says what to ask the person for", `curl -i ${address}/pets`],
  ["With the store's key: sent on, and the store answers", `curl -i ${address}/pets -H "Authorization: Bearer ${DEMO_KEY}"`],
  ["With a wrong key: the store's own refusal comes back", `curl -i ${address}/pets -H "Authorization: Bearer not-the-key"`],
  ["The document an agent is given: servers is this address, the way in is the store's", `curl ${address}/openapi.json`],
];

say();
say(`Valet is passing keys through to a made-up pet store, at ${address}`);
say();

if (!check) {
  for (const [what, command] of calls) say(`  ${what}:\n    ${command}\n`);
  say("Stop with Ctrl-C. What happens:");
} else {
  const show = async (what, path, headers = {}) => {
    const response = await fetch(`${address}${path}`, { headers });
    const text = await response.text();
    say(`${what}\n  ${response.status} ${text.slice(0, 400)}\n`);
    return { response, text };
  };
  const none = await show(calls[0][0], "/pets");
  const good = await show(calls[1][0], "/pets", { authorization: `Bearer ${DEMO_KEY}` });
  const wrong = await show(calls[2][0], "/pets", { authorization: "Bearer not-the-key" });
  const document = await show(calls[3][0], "/openapi.json");
  const passed =
    none.response.status === 401 &&
    JSON.parse(none.text).error === "api_key_required" &&
    good.response.status === 200 &&
    wrong.response.status === 401 &&
    wrong.text.includes("not this store's API key") &&
    JSON.parse(document.text).servers[0].url === address;
  say(passed ? "All four came back as expected." : "Something came back wrong.");
  server.close();
  store.close();
  process.exitCode = passed ? 0 : 1;
}
