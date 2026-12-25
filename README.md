# Valet

An open-source proxy that lets AI agents sign in to your API.

> **Status: early development.** The first pieces exist (see [What exists today](#what-exists-today)). Nothing in this repo is ready for production, and every interface can still change.

## The idea

A valet key starts the car but will not open the trunk, and your real key stays in your pocket.

Valet does the same for an API. An agent gets a limited, short-lived pass. The person it works for decides how limited. The real API key stays locked away, and the API itself does not have to change.

## What it supports

Valet puts three agent standards behind one token endpoint:

| Standard | Who is asking | How they are trusted |
|---|---|---|
| [Poppy](https://personalagentprotocol.org) (Personal Agent Protocol) | A person's own assistant | The assistant proves itself with its own key, and the person approves on a consent page |
| [auth.md](https://github.com/workos/auth.md) | An agent whose provider vouches for the person | The provider's signed statement, or a person claiming the agent with a code |
| [WAG](https://www.ietf.org/archive/id/draft-carleton-workload-authz-grant-01.html) (Workload Authorization Grant) | An agent acting on its own | An admin registered the agent's platform as trusted |

## How it works

1. **The agent finds your API.** Valet serves the discovery files each standard expects.
2. **Someone approves.** A person ticks what the agent may do, or an admin has already trusted the agent's platform.
3. **The agent gets a pass.** It is short-lived and limited to what was approved.
4. **Valet forwards the call.** It checks the pass, swaps in a credential your API already accepts, and passes the request on.

Viewing and making changes are separate permissions. Making changes is off unless the person turns it on, and the API's owner can switch it off entirely.

## Where it runs

Valet is a small web service. It needs somewhere to run, a small database and a place to keep its keys.

- **AWS**, from [a deploy template](deploy/aws): a Lambda function, a DynamoDB table and two KMS keys
- **Inside an existing Node app**, mounted as a route. `sqliteStorage`, from `@restlessai/valet/sqlite`, keeps its records in one file with nothing else to install
- **A container**, for everywhere else, from [an image you build](deploy/container). It keeps its records in a SQLite file on a disk you mount

It will run with no outside service. [Restless](https://restless.ai) will run the same code as a hosted option for teams that would rather not deploy it.

## What exists today

All three standards, behind one token endpoint, and the forwarder:

- **WAG:** a platform an admin registered signs a grant naming one agent, and the agent trades it for a pass.
- **auth.md:** an agent registers with no person, with an email, or with a provider's signed statement (an ID-JAG). A person approves by signing in and typing a six-digit code. An agent can end a pass it holds, and a provider can report that a person's sign-in there has ended.
- **Poppy:** a person's assistant sends them to a consent page that names the assistant and the domain its identity came from. Every call the assistant then makes is signed with its own key, so a copied pass is useless.
- **The forwarder:** a call to `/api/...` is checked, the pass is swapped for a credential your API already accepts, and the call is sent on. Reading needs a viewing permission. Anything else needs a permission that makes changes, which a person has to tick. A permission can cover the whole API or only some paths. The key is removed from anything your API sends back, in case it echoes its request.

Passes are signed JWTs (RS256 by default), and the keys to check them are published, so an API or a gateway can verify one without sharing a secret.

Valet is a plain request handler. It takes a `Request` and returns a `Response`, and three things plug in: **storage** (what it remembers), **keys** (what it signs and encrypts with) and **identity** (who is approving).

```ts
import { createValet, localKeys, memoryStorage } from "@restlessai/valet";

const valet = createValet({
  issuer: "https://valet.example.com",
  name: "Example API",
  scopes: [
    { name: "api.read", description: "View your projects" },
    { name: "api.write", description: "Change your projects", write: true },
  ],
  // Your API. Agents call https://valet.example.com/api/... instead.
  upstream: { url: "https://api.example.com/v1" },
  storage: memoryStorage(),
  keys: localKeys({
    // Made once with generateSigningKey() and kept secret. A new key on each start would end every sign-in.
    signingKey: JSON.parse(process.env.VALET_SIGNING_KEY),
    // 32 random bytes as base64url. Pasted API keys are locked with it.
    encryptionSecret: process.env.VALET_ENCRYPTION_SECRET,
  }),
});

const response = await valet.handle(request);
```

That is a working setup with no sign-in system at all. A person approving an agent pastes their own API key on the consent page.

Valet does not store that key. It locks it with a key of its own and hands the locked form to the agent to carry. The agent cannot open it, and each call it makes brings it back for Valet to open for that one call. The person's browser keeps the same locked form in a cookie, so they do not have to paste it again.

From there you can:

- **Bring your own sign-in** by passing `identity`. That also turns on the auth.md flows that need a verified email. People then have accounts, so a pasted key is kept, encrypted, in storage.
- **Let agents sign people up** by adding `findByEmail` and `create` to your sign-in. An agent whose provider vouches for an email nobody has yet then gets a new account with no one confirming. An email that already has an account always needs its owner to confirm.
- **Supply the credential yourself** by passing `credential`, a function that is told who is calling and returns the key to use. Nobody pastes anything.
- **Keep the keys yourself** by passing `apiKeys`, when Valet only signs agents in and your own code makes the calls (no `upstream`). The consent page then offers a field for the key and hands it to your `connect` function, or says that you connect one automatically. It is offered only when the agent asks for a permission that uses the key, and handed over only when the person allows one. A key pasted with none of those allowed is not dropped quietly: the person is asked to allow one or clear the field. `connect` is also told which permissions the person allowed and which agent the key is for, so you can keep a key per agent or write an audit line: `agent` holds the client ID and name from the consent page, or the registration ID (and the provider's issuer, if one vouched for the person) from the auth.md claim page. `connect` runs before the approval is saved, so make it safe to call twice.
- **Check a pasted key** by passing `verifyKey`, a function that is given `{ person, key, request }` and resolves to `true` when the key works and `false` when it does not. Without it, a mistyped key is only found out on the agent's first call.
  - It works wherever a person pastes a key: with no sign-in, with `identity`, and with `apiKeys`.
  - A key that fails is asked for again on the same page, and nothing is approved or kept.
  - It runs only for a key that was just pasted and would be kept, so not on Deny and not when the field is left blank.
  - If it throws, nothing is approved and `onError` gets the reason.
  - On the page with a six-digit code it runs after the code is checked, so a key that fails there uses one of the tries.
  - It calls your API on behalf of whoever submits the page, so keep it to one cheap call. It is given ten seconds, and one that takes longer counts as having failed.
  - One address may have 10 keys checked a minute (`limits.keyChecksPerMinutePerIp`), and all addresses together 60 (`limits.keyChecksPerMinute`), so the page cannot be used to try keys against your API. The second limit is the one that still holds when Valet cannot see the caller's address.

  ```ts
  verifyKey: async ({ key }) => {
    const response = await fetch("https://api.example.com/v1/me", {
      headers: { authorization: `Bearer ${key}` },
      signal: AbortSignal.timeout(5000),
    });
    if (response.status === 401 || response.status === 403) return false;
    // An outage is not a wrong key. Throwing tells the person to try again, not to paste another.
    if (!response.ok) throw new Error(`key check answered ${response.status}`);
    return true;
  },
  ```
- **Trust an agent platform** by listing it under `platforms` in storage, so its agents can act on their own (WAG).
- **Tell your API who is calling** by setting `upstream.callerHeaders`, described [below](#telling-your-api-who-is-calling).
- **Be found by personal agents** by passing `openapi`, described [below](#being-found-by-a-personal-agent). Without it, none will find you.

To put it on the network, wrap it for where it runs:

```ts
import { createServer } from "node:http";
import { nodeListener } from "@restlessai/valet/node";

createServer(nodeListener(valet)).listen(8080);
```

Valet limits what one address can do. Behind a proxy it cannot see the caller's address, so those limits are off until you name the header your proxy sets: `nodeListener(valet, { clientIpHeader: "x-forwarded-for" })`.

```ts
import { lambdaHandler } from "@restlessai/valet/lambda";

export const handler = lambdaHandler(valet);
```

### Being found by a personal agent

A personal agent that speaks Poppy is not given your address by anyone. It looks for a file at `https://<your host>/.well-known/poppy.json`, and uses you only if it finds one. Valet serves that file when all of these hold:

| What | Why |
|---|---|
| You pass `openapi`, your API's OpenAPI 3.0 or 3.1 document | The file has to list something the agent can use, and this is how it learns what it can call |
| There is an `upstream` | Without one there is no API here to call |
| A person can approve an agent: the default, or your own `identity` | Poppy is a person signing their agent in |
| The issuer is a hostname with no path, such as `https://valet.example.com` | The file speaks for a whole hostname, so an agent only looks at the root |
| The issuer is `https` | An agent uses no other kind of address |

```ts
import openapi from "./openapi.json" with { type: "json" };

const valet = createValet({
  issuer: "https://valet.example.com",
  upstream: { url: "https://api.example.com/v1" },
  openapi,
  // ...
});
```

`openapi` is the document as an object, or a function that resolves to one, so it can be read from wherever you keep it. Parse YAML yourself first.

- **Open `/.well-known/poppy.json` to check.** When Valet is not serving it, the 404 says which of the above is missing.
- **Agents are given a copy of the document, at `/openapi.json`, and not the original.** Every address in it is Valet's, so an agent calls `<issuer>/api/...` and never your API directly. Gateway and cloud settings (`x-amazon-...`, `x-google-...` and the like) are removed.
- **The copy says which permission each call needs.** Its one way of signing in is Valet's, with your scopes and their descriptions, and each operation names the scopes that allow it: the same answer Valet gives when the call arrives. An agent can then ask the person for the right permissions before its first call, not after a refusal.
- **The paths in your document must be the ones under `upstream.url`.** `/projects` in the document is `upstream.url` + `/projects`. If your document's `servers` ends in a different path from `upstream.url`, the copy will describe calls that do not exist.
- **Tokens can be bound to a key the agent holds.** See "Binding tokens to an agent's key", below.

### Binding tokens to an agent's key

A Personal Agent can prove on every request that it holds a private key, and have its tokens bound to that key. This is DPoP (RFC 9449). A bound token that is copied from a log or a proxy is useless to whoever copied it.

Valet says in its metadata that it accepts these proofs, and an agent that supports DPoP then sends one with each token request.

- **An agent that sends a proof gets bound tokens.** The token response says `token_type: "DPoP"`. Each call to `<issuer>/api/...` must then use the `DPoP` scheme in `Authorization` and carry a new proof for that method, URL and token. Anything less is a `401`.
- **An agent that sends none gets plain bearer tokens,** as before. Nothing requires a proof.
- **The sign-in is bound too.** A refresh token issued with a proof works only with a proof from the same key, and so does every refresh token that replaces it. Without the key the answer is `invalid_grant`, and the real agent's sign-in is left alone.
- **A proof that fails is never ignored.** The token request gets `invalid_dpop_proof` and nothing is issued. The code or refresh token it came with is not used up.
- **Each proof is good once,** for 60 seconds, signed with ES256, ES384, PS256, PS384 or EdDSA.
- **Your API never sees the proof.** The `DPoP` header is not forwarded.
- **WAG and auth.md tokens are never bound.** Those agents send no proofs.

It is on when Valet forwards the calls (`upstream`). Set `dpop: false` to issue plain tokens only, in `createValet` or in `valet.config.json`.

Without an `upstream` it is off, because your own code is what checks each pass. To turn it on there, set `dpop: true` and give `verifyAccessToken` the request the pass arrived on:

```ts
const claims = await valet.verifyAccessToken(token, request);
```

A bound pass checked without its request is `null`. `request.url` must be the address the agent called, so behind a proxy rebuild it from your public address first.

### Telling your API who is calling

Your API sees its own key on every forwarded call, so by itself it cannot tell one agent from another, or an agent from you. Set `callerHeaders` and Valet adds what it knows to each call it forwards, for your API and its logs to record:

```ts
upstream: { url: "https://api.example.com/v1", callerHeaders: true },
```

| Header | Value | Sent |
|---|---|---|
| `Valet-Standard` | `poppy`, `auth.md` or `wag` | Always |
| `Valet-Agent` | Poppy: the agent's `client_id`, a URL. auth.md: the registration's ID. WAG: the platform's `id`, a `:`, and the agent's subject, such as `acme:agent-1` | Always |
| `Valet-Person` | The ID your sign-in gave the person the agent acts for | Only when there is a person: never for WAG, nor for an auth.md agent nobody has claimed |
| `Valet-Scopes` | The permissions on the pass, with a space between them, such as `api.read api.write` | Always |

It is off unless you set it, and a call forwarded without it is unchanged. The person's email is never sent: the ID is enough to find them, and an address would end up in every log along the way.

- **Values are percent-encoded.** Every byte that is not a visible ASCII character becomes `%XX` over the value's UTF-8, and so do spaces and `%` itself. An ID of `Zoë Smith` arrives as `Zo%C3%AB%20Smith`, and one holding a line break cannot start a header of its own. Percent-decode a value once to get it back exactly. In `Valet-Agent` for WAG, split at the first `:` and then decode each half. In `Valet-Scopes`, split at the spaces and then decode each name. Most IDs and scope names are plain enough to arrive as they are.
- **An agent cannot set them.** Valet drops every header an agent sends whose name starts with `Valet-`, in any casing, and every header spelled with an underscore. It does so whether or not `callerHeaders` is on, so if you turn it on later, your API was never sent a forged one.
- **Only believe them on a call that came through Valet.** Anyone who can reach your API directly can write these headers themselves. They mean something only if your API can be reached through Valet alone, or if it checks the credential Valet sends before it reads them. With one key shared by Valet and other callers, the headers prove nothing.
- If Valet cannot write the headers, the call is not sent, and the agent gets a 500. A call you asked to have named never arrives unnamed.
- With `callerHeaders` on, `upstream.auth.header` may not start with `Valet-`.

### Following one call

Every call Valet forwards carries an `X-Request-Id` header, so one call can be found on both sides.

- **Valet makes the ID** when the agent sent none: a random UUID, new for each call.
- **An agent's own ID is kept** when it is one line of visible ASCII, 128 characters at most. Anything else is replaced.
- **You are told which ID each call had.** The `call.forwarded` event through `onEvent` has it as `requestId`, next to `durationMs`, the time your API took to start answering.
- **It names a call and proves nothing.** An agent can choose the value, so do not use it to decide who is calling.

Logging tools that sit in your API often answer with an ID of their own in a response header. Valet passes those headers back to the agent unchanged.

### Limiting what one agent can call

The limits above protect Valet. Two more protect your API from an agent that is approved and too busy. Both are off until you set them:

```ts
const valet = createValet({
  // ...
  limits: {
    // Calls a minute from one caller.
    callsPerMinutePerCaller: 120,
    // Calls a day from one caller that are not a GET, HEAD or OPTIONS.
    writesPerDayPerCaller: 500,
  },
});
```

- **One caller** is one agent acting for one person (Poppy), one registration (auth.md), or one agent of one platform (WAG). A person with two agents has two allowances, and so does an agent that works for two people. A new pass, a refreshed token or a fresh sign-in is still the same caller, so none of them starts the count again.
- **Only calls sent to your API count.** A call Valet refuses itself, for a bad pass, a missing permission or a replayed signature, costs nothing, so nobody without a good pass can use up an agent's allowance. A call your API answers with an error does count: it still had to answer it.
- **A call over a limit** is not sent on. The agent gets a `429` with a `retry-after` header that says how many seconds are left: minutes run on the clock minute and days on the UTC day. You get a `call.limited` event through `onEvent`, naming the caller and the limit.
- **If the counters cannot be reached,** the call goes through and `onError` is told. A storage problem does not become an outage of your API for every agent.

Each limit that applies to a call is one counter written in storage before the call is sent: one for a read, two for a change when both are set. In the AWS and container deployments, set them in `extend`.

### When something is set up wrong

Valet would sooner refuse to start than run in a way you did not mean.

- **When it is created,** every setting is checked: its type, its spelling, and whether it makes sense beside the others. A misspelled setting is an error, not a setting quietly ignored. So is `"write": "false"` (text, which would have counted as true), an `http` upstream, or an OpenAPI document with nowhere to forward to. Each message names the setting and says what it should be.
- **On the first request,** Valet tries what requests will need, with harmless values: signing a pass and checking it against the published keys, locking and opening a key, counting in storage, reading the OpenAPI document, and checking each trusted platform against the permissions you defined. If any of it fails, Valet answers 503 to everyone, hands `onError` the reason, and tries again a few seconds later.
- **At startup, if you prefer,** `await valet.check()` runs the same check and throws.
- **While running,** what your own functions return is checked. An `identity.current` that returns a person with no `id`, a `credential` that returns something other than text, or a `verifyKey` that returns something other than `true` or `false`, is an error and is never used.

If you build a Valet for each request, pass `selfCheck: false` and call `check()` once yourself.

To end someone's access, call `valet.signOut({ person })`. Every agent acting for that person, signed in through Poppy or auth.md, stops at once, passes already issued included. `valet.signOut({ client })` does the same for one Poppy agent across everyone it acts for. WAG agents act for nobody, so they are ended by taking their platform off the list.

Two more things end access without you doing anything:

- **An agent ends its own pass** by posting it to `/oauth/revoke` (RFC 7009). Only that pass stops. The agent can ask for another the way it got the first.
- **A provider you trust reports that a person's sign-in there has ended,** by posting a signed event to `/agent/event/notify` (RFC 8935). Everything Valet issued on that provider's word for that person stops. The agent is let back in, with nobody asked again, once the provider vouches for the person afresh.

### Seeing what a person has connected

With `identity` set, Valet serves a page at `<issuer>/connected`. It shows the signed-in person each agent they approved through Poppy: its name and the domain its identity came from, what it may do, and a Disconnect button. Disconnecting ends that one agent's sign-in, passes already issued included, and leaves the person's other agents alone. Link to the page from your own account settings. Without `identity` there are no accounts, so the page does not exist.

For a screen of your own, the same two things are on the object `createValet` returns:

```ts
const signIns = await valet.signIns({ person: user.id });
// [{ id, clientId, scopes, expiresAt }], one for each approval that still stands

const ended = await valet.endSignIn({ person: user.id, signIn: signIns[0].id });
```

`endSignIn` only ends a sign-in that belongs to the person named, and resolves to `false` when they have none with that ID. Check that the person asking is that person before you call it. Each disconnect is reported to `onEvent` as `signin.ended`.

- An approval is listed once the agent has collected its first pass.
- The agent's name comes from the agent's own document, and the page never fetches one. When Valet is not holding that document, the page shows the domain alone.
- Agents claimed through auth.md are not shown yet. `valet.signOut({ person })` still ends them.

All of this takes effect at once for calls that go through Valet. A gateway that checks passes by their signature alone sees none of it, so there a pass lasts until it expires: five minutes unless you changed it.

`memoryStorage` and `localKeys` are the built-in adapters, good for trying it out. A real deployment keeps its keys in a secret store and its records in a database.

### Keeping records in MongoDB

`mongoStorage` keeps everything in one collection of a database you already have, over your own connection. It needs the `mongodb` driver, version 6 or 7.

```ts
import { createMongoIndexes, mongoStorage } from "@restlessai/valet/mongo";

// Once, when you deploy.
await createMongoIndexes({ db, collection: "valet" });

const storage = mongoStorage({ db, collection: "valet", scope: customer.id });
```

- **`scope`** is for running a Valet for each of your customers over one collection. A record made under one scope does not exist in any other. Use an ID that is never given to anyone else: a name or an address can change hands, and its sign-ins would go with it. Leave it out if you run one Valet.
- **To delete a customer,** delete the documents with their `scope`. Passes already given out are checked by signature and stay good until they expire, so stop serving that Valet first.
- **Expired records** are removed by MongoDB about an hour after they end, which is what one of the indexes is for.
- Reads go to the primary and writes wait for a majority, whatever your connection is set to. A code or token is used up in one such write, so it can never be used twice, and a sign-out that was recorded is never undone. When MongoDB changes primary, the old one can answer reads for a few seconds more, so a sign-out made in that moment can take that long to be seen.

### Keeping records in PostgreSQL

`postgresStorage` keeps everything in one table of a database you already have, over your own connection pool. It needs the `pg` package, version 8. It is tested against PostgreSQL 17.

```ts
import { createPostgresTable, postgresStorage } from "@restlessai/valet/postgres";

// Once, when you deploy. Safe to run again.
await createPostgresTable({ pool, table: "valet" });

const storage = postgresStorage({ pool, table: "valet", scope: customer.id });
```

- **`pool`** is a `Pool` from `pg`. Valet never opens or closes a connection. A single `Client` will not do: letting a new agent in under a platform's cap takes a connection to itself for a moment.
- **`table`** is used exactly as written, capitals included, and may have a schema in front: `"auth.valet"`. It is the only thing Valet writes into a statement, so it is held to letters, digits and underscores. Everything else is sent as a value.
- **`scope`** is for running a Valet for each of your customers over one table. A record made under one scope does not exist in any other. Use an ID that is never given to anyone else: a name or an address can change hands, and its sign-ins would go with it. Leave it out if you run one Valet.
- **To delete a customer,** run `DELETE FROM valet WHERE scope = $1`. Passes already given out are checked by signature and stay good until they expire, so stop serving that Valet first.
- **Expired records** are not removed by PostgreSQL, so Valet removes them: as it writes, every ten minutes at most, it deletes what expired more than an hour ago, and counters as soon as they end. Nothing waits on that. An expired counter reads as zero and starts again whether or not it was removed, and a code or token is refused by its date. On a Valet that can sit idle, or to do it at a time you choose, call `deleteExpiredPostgresRows({ pool, table: "valet" })` on a schedule. It covers every scope and returns how many rows it removed.
- Point the pool at the primary, not at a read replica. A code or token is used up by one `DELETE`, a counter moves in one statement, and a platform's cap on agents is held by a lock taken before the count is made, so none of it leans on your isolation level: PostgreSQL's default, READ COMMITTED, is enough, and under a stricter default a statement that loses a race is tried again. What PostgreSQL has committed is what Valet goes by. If you fail over to a standby that was behind, the last writes are gone with the old primary: a code spent in that moment could be spent once more, and a sign-out made then would have to be made again. Synchronous replication closes that gap.

### Writing your own storage

Storage is a plain object, and `memoryStorage` is the shortest example of one. The tests every built-in adapter passes are in `src/testing/storageContract.ts`.

An adapter written before a person's agents could be listed needs one more method, `grants.listRefreshTokens(personId)`. It returns every refresh token on file whose `person.id` is that ID, and none that was taken. Expired ones may be among them. Valet refuses to start with an adapter that lacks it, and says so.

### Upgrading from before agents could be listed

- **SQLite:** nothing to do. The file is brought up to date the first time the new version opens it, and sign-ins already in it are listed. An earlier version of Valet will then refuse to open the file, so copy it first if you may need to go back.
- **MongoDB:** nothing to do, and no new index. A sign-in made before the upgrade is listed after the agent next asks for a pass, which an agent in use does every five minutes unless you changed how long a pass lasts. Until then it works as before, is not shown, and is still ended by `valet.signOut({ person })`.
- **DynamoDB:** no change to the table or to the function's permissions. As with MongoDB, a sign-in made before the upgrade is listed after the agent next asks for a pass.

## Development

```sh
npm install
npm test
npm run typecheck
npm run build
```

To see it work with a real agent, `npm run try` starts a made-up pet store with Valet in front of it and prints a public address to give the agent. See [examples/try](examples/try/README.md).

## License

[Apache 2.0](LICENSE)
