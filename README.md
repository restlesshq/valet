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
- **Pass the caller's own key through** by setting `upstream.passThrough`, for callers that already hold a key for your API and know nothing of passes. It is a different mode, described [below](#passing-the-callers-own-key-through).
- **Mount your API somewhere other than `/api`** by setting `upstream.mount`, described [below](#mounting-your-api-somewhere-other-than-api).
- **Keep a record of every call** by passing `onCall`, described [below](#a-record-of-every-call).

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

### Mounting your API somewhere other than /api

Calls to your API arrive under `<issuer>/api` unless you say otherwise:

```ts
upstream: { url: "https://api.example.com/v1", mount: "/proxy" },
```

- **Any path will do** that is made of whole segments, such as `/proxy` or `/v2/api`. It is under the issuer's own path when the issuer has one.
- **`mount: "/"` serves your API from the issuer itself.** Every path is then your API's except the ones Valet answers, such as `/openapi.json`, `/.well-known/...` and `/oauth/...`. A path of your API that is spelled the same as one of those cannot be reached through Valet.
- **A mount may not sit on top of one of Valet's own paths.** `/oauth` is refused when Valet is created.
- **The copy of your OpenAPI document names the mount,** and so does everything an agent signs for a call, so nothing else has to be told.

### Passing the caller's own key through

Almost no agent can sign a person in yet. An agent that reads your OpenAPI document and already has the person's API key will simply call with it. In pass-through mode Valet takes that call: the key goes on to your API unchanged, and your API decides what it may do.

```ts
const valet = createValet({
  issuer: "https://proxy.example.com",
  name: "Example",
  // No scopes: nothing here limits a key. Your API does.
  scopes: [],
  upstream: { url: "https://api.example.com/v1", mount: "/", passThrough: true },
  // Required with pass-through. See "Limiting calls" below.
  limitCall,
  openapi,
  storage,
  keys,
});
```

It is off unless you set it, and it is one mode or the other. A pass-through Valet issues no pass and takes none, so nobody signs in:

- **The sign-in pages and endpoints are not served.** `/oauth/...`, `/agent/...`, `/claim`, `/connected` and the key list answer 404, or are sent on to your API when it is mounted at the root. `/.well-known/poppy.json` answers 404 and says why.
- **Settings that only mean something with a pass are refused** when Valet is created: `identity`, `credential`, `anonymous`, `verifyKey`, `dpop`, `upstream.auth`, `upstream.callerHeaders`, the two per-caller limits, and any scope at all. A scope would promise you a limit that nothing enforces.
- **`storage` and `keys` are still asked for** and not used by a call. They are there so that passes can later be taken beside keys without a change to your setup.

**Valet keeps nothing.** The key is read off the call, sent to your API, and gone. It is not stored, not put in any token, not written to `onEvent` or `onError`, and not handed to `onCall`.

#### Where the key goes

Valet reads where your API takes its key from the `securitySchemes` of your OpenAPI document (or `securityDefinitions` in Swagger 2.0): a bearer token, basic, an API key in a header or in the query, and OAuth or OpenID Connect tokens, which are bearer tokens. It follows the `security` each operation asks for, and the document's own where an operation asks for none.

When the document does not say, say it yourself:

```ts
upstream: {
  url: "https://api.example.com/v1",
  passThrough: {
    // Any one of these is enough.
    accepts: [{ in: "header", name: "X-API-Key" }, { in: "header", name: "Authorization", prefix: "Bearer " }],
    // Where a person makes a key. Told to a caller that arrives without one.
    keysUrl: "https://example.com/account/keys",
  },
},
```

A key in a cookie is only ever taken from `accepts`, never from the document. A browser sends every cookie it holds for Valet's address without being asked, and the document may be written by someone other than you: one that could name a cookie could have yours sent to its API. Name a cookie in `accepts` only when nothing of yours sets one of that name for Valet's address.

A name, from either place, is 40 characters at most and one plain word, because a caller with no key is told it: letters, digits, `-` and `_` for a header, and those with `.`, `~`, `[` and `]` for a query parameter or a cookie. A header the host Valet runs on writes, such as `X-Vercel-Oidc-Token`, is never a key's place, and neither is a header of Valet's own.

Nor is a header that most calls carry anyway, or that a browser, a proxy, the host or Valet adds without being asked. Found there, a key would be found on every call. This is the whole list:

- `Accept`, `Accept-Language`, `Cache-Control`, `Content-Type`, `Origin`, `Priority`, `Referer`, `User-Agent`
- `Via`, `Traceparent`, `Tracestate`, `X-Request-Id`
- `Sec-GPC`, `Sec-Purpose`, and every name that starts `Sec-Fetch-`, `Sec-CH-` or `Sec-WebSocket-`

**A key sent in one of these headers is not treated as a key, and is written down in the record.** An API that really takes its key in one of them cannot be put behind a pass-through Valet.

- **In `accepts`** one of them is refused when Valet is created.
- **In a document** it is passed over. A key listed beside it in the same requirement is still asked for. A requirement that lists nothing else asks for nothing, and the call is sent on.
- **The name counts as it is spelled.** `User_Agent`, `Sec-Token` and `Sec_Key` are headers of an API's own, and may hold its key.
- **To check a name before a Valet is created,** when a setting is saved say, call `keyHeaderProblem(name)`. It gives the reason as a sentence, and `null` for a name that may be used.

With `accepts`, the document is still what says which calls need no key at all. With neither `accepts` nor a document that names a scheme, Valet cannot tell a call that lacks a key, so it sends every call on and your API answers for itself.

#### A call with no key

A call that needs a key and has none is not sent to your API. It gets a `401` that a program and a model can both act on:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer realm="api.example.com"
Content-Type: application/json
Cache-Control: no-store

{
  "error": "api_key_required",
  "error_description": "Ask the person you work for to give you their API key for this API, then send this request again with it in the Authorization header as \"Bearer <key>\".",
  "api_name": "Example",
  "accepts": [[{ "in": "header", "name": "Authorization", "format": "Bearer <key>" }]],
  "keys_url": "https://example.com/account/keys",
  "forwarded_to": "api.example.com"
}
```

- **`accepts`** lists every way your API allows. Any one inner list is enough, and everything in one list is sent together.
- **The sentence is Valet's, word for word.** An agent acts on it, so nothing of yours or of your document's is in it but the name of the place a key goes, which is held to one plain word.
- **`api_name`** is your `name`, in a field of its own: letters, digits, spaces and `. & ' _ -`, 40 characters at most. Anything else in it is left out.
- **`keys_url`** is `passThrough.keysUrl`, read as an address and written out again. It is left out when you set none. Nothing in your document is ever taken for it: an address a caller is sent to for a key is yours to give.
- **`forwarded_to`** is the host of `upstream.url`, so the person can see where their key will go.
- **`WWW-Authenticate`** has one challenge for each place: `Bearer` or `Basic` for those, and `ApiKey realm="...", in="header", name="X-API-Key"` for a key outside `Authorization`, which HTTP has no scheme for. A browser that opened the address as a page is sent no `Basic`, `Digest`, `Negotiate` or `NTLM` challenge, however the scheme is written: each would put up the browser's own sign-in box under Valet's address. The body says the same either way.
- **Only presence is checked.** Whether a key is any good is your API's to say. Its answer, a `401` of its own included, is passed back as it sent it.
- **Valet only refuses when it is sure.** An operation that asks for nothing, or allows a call with no key, or asks for something Valet cannot look for, is sent on. That is a client certificate, and any scheme where your API speaks first, such as Digest or Negotiate: the caller has nothing to send until your API has challenged it.

#### What is sent on, and what is not

- **`Authorization` is sent on as it came,** and so is the query, and every header that is not listed below.
- **Only a cookie that `accepts` names is sent on.** Every other cookie a browser holds for Valet's address is dropped, and Valet's own is dropped even when named.
- **Dropped, always:** `Host`, `Forwarded`, `X-Forwarded-*` and the other headers a server may trust for the caller's address or the real path; `Connection` and what it names, `Proxy-Authorization` and the rest that belong to one hop; method overrides; every `Valet-`, `Poppy-` and `DPoP` header; and any header spelled with an underscore, unless it is the one your API takes its key in.
- **Dropped, because the host Valet runs on may have added them:** `X-Vercel-*`, `Cf-Access-Jwt-Assertion`, `X-Amzn-Oidc-*`, `X-Goog-Iap-*`, `X-Goog-Authenticated-User-*`, `X-Ms-Client-Principal*` and `X-Ms-Token-*`. Some of these are credentials of your own platform, and the API behind a pass-through Valet may be somebody else's.
- **Add your own** with `upstream.dropHeaders`: a name, or the start of one followed by `*`, such as `["x-internal-*"]`. Look at what your host adds to a request and list it. This setting works without pass-through too.
- **A call only ever goes to `upstream.url`.** The caller supplies a path and a query and nothing else. A path that would leave your API's base is refused, and a redirect is handed back, never followed, so a key is not carried to another host. A redirect to somewhere inside your API is handed back as the same place behind Valet.
- **Your API's `Set-Cookie` is not passed back,** as in the other mode, so nothing it sets can sit beside Valet's own cookie. A sign-in that works by setting a cookie will not work through Valet.
- **Your API's cross-origin headers are not passed back** either, so a page on another site cannot call through Valet from a browser.
- **`Refresh` is not passed back.** It is a redirect a browser follows without being asked.
- **A sign-in challenge is not passed back to a browser that opened the address as a page.** A `WWW-Authenticate: Basic` there would put up the browser's own sign-in box under Valet's address, on your API's say-so. A program still gets the challenge.
- **A call that has been through a Valet once is not sent on again.** Each call sent on carries `Valet-Forwarded`. One that arrives with it gets a `508` with `loop_detected`, so two Valets pointed at each other, or one pointed at itself, stop after one call. A caller cannot take the mark off, and one that adds it stops only its own call.

#### The document

`/openapi.json` is your document with `servers` pointed at Valet, and with `securitySchemes` and every `security` left exactly as you wrote them, the addresses of an OAuth sign-in included: a person signs in to your API at your API. Gateway and cloud settings are still removed.

The rewriting is done once for as long as `openapi` hands back the same object, in either mode. Change the document by handing back a new one, not by changing the one you gave.

**Valet puts no limit on the size of the document.** It is read whole, and served whole to anyone who asks for `/openapi.json`. When the document is somebody else's, as it is when a customer of yours uploads it, limit its size yourself before `openapi` hands it over. A megabyte or two is plenty for nearly every API.

To find the operation a call is for, a path in your document is matched a segment at a time: a segment with a parameter anywhere in it, `{id}` or `{name}.json`, is matched by any segment that is not empty. No pattern is ever built from your document's text.

#### Where calls may go

A pass-through Valet may be pointed at an API by someone other than whoever runs it, so by default its calls cannot reach this machine, a private network or a link-local address such as a cloud's metadata service. The address is checked when the connection is made, so a name that resolves somewhere private later is refused too.

- **For local development,** set `upstream.allowPrivateNetwork: true`. A private `upstream.url` without it is refused when Valet is created.
- **Without pass-through** nothing changes: the address is yours, wherever it is. Set `upstream.allowPrivateNetwork: false` to have the same guard there.
- **A `upstreamFetch` of your own is not checked.** `guardedUpstreamFetch()` is exported if you want to build on the guarded one.

#### Sizes and time

- **A request body** over `upstream.maxRequestBytes` gets a `413`: at once when the caller says how long it is, and otherwise as soon as it passes the limit. With pass-through it is 10 MB unless you set it.
- **An answer** over `upstream.maxResponseBytes` gets a `502` when your API says how long it is. One that turns out longer is cut off, since its status has already gone. With pass-through it is 50 MB unless you set it.
- **Bodies are passed on as they arrive,** in both directions, a piece at a time. Nothing waits for the end, and nothing is held whole.
- **`upstream.timeoutSeconds`** is how long your API has to start answering, 25 seconds unless you set it. A stream that has started is not cut short. With pass-through it may be 300 at most, since anyone at all can make a call that waits.
- **Your own functions are given 5 seconds** while a caller waits on them: `limitCall`, `keyFingerprint`, and `openapi` when it is a function. After that the call goes on without the fingerprint or the document, or is refused when it is the limit that did not answer. `onError` is told each time.
- Without pass-through, neither size has a limit unless you set one.

#### Limiting calls

Valet does not know one caller from another here, and does not keep keys to count them by. So `limitCall` is required with pass-through, and you decide:

```ts
limitCall: async ({ key, ip, method, path, operation }) => {
  const over = await myLimiter.isOver(key?.fingerprint ?? ip);
  return over ? { retryAfterSeconds: 30 } : null;
},
```

- **It is asked before each call that would be sent,** and not for one Valet already refused.
- **A refusal is a `429` with `retry-after`,** a day at most. Only an object with `retryAfterSeconds` in it refuses. Anything else lets the call go.
- **When it throws, or does not answer within 5 seconds, the call is refused** with a `503` and `limit_unavailable`, and `onError` is told. It is all that slows a stranger trying keys against your API, so no call goes without it.
- **To run with no limit, say so:** `passThrough: { unlimited: true }`. Without that and without `limitCall`, Valet is not created. With both, it is not created either.

#### Telling one key from another

A log needs to say which key made a call, and must not hold the key. Valet gives each call a masked form: `...2b1c`, the last four characters, and only `...` for a key under 16 characters, where four would be too much of it.

That is enough to read a log by, and not enough to count by: two keys can end the same. For a real name for each key, pass `keyFingerprint`. It needs `passThrough`:

```ts
import { createHmac } from "node:crypto";

keyFingerprint: (key) => createHmac("sha256", process.env.FINGERPRINT_SECRET).update(key).digest("hex").slice(0, 16),
```

- **This is the one place Valet hands your code the key.** What you return is put in `onCall` and `limitCall` as `key.fingerprint`.
- **Never return the key.** A log is copied, searched, kept for years and read by people who were never meant to hold a customer's key.
- **A keyed hash is best.** A plain hash of a short key can be reversed by trying every short key, which a secret of yours in the hash prevents. A plain hash is taken all the same, for when the name has to match one that something else already writes, such as a logging SDK's own mask of the same key.
- **Any text is taken** that is not empty, is 256 characters at most, is not the key, and does not have the whole key in it. One that does is refused for a key of eight characters or more: the call is still sent, without a fingerprint, and `onError` is told. A shorter key is not looked for inside the text, since it can turn up in an honest hash by chance.
- **When it throws, nothing of the error is passed on,** not even its name. It was holding the key.

#### When the API is a customer's, and so is its document

Everything above holds when you run Valet in front of your own API. When you run one for each of your customers, with their address and their document, four things are yours to do:

- **Pass the customer's document as `openapi`, and never build `accepts` from it.** `accepts` is your own word and is trusted: a cookie named there is sent on, and a name there is asked of every caller. A document is read with more care. It can never name a cookie, and an ordinary header in it is passed over. Copy a document's names into `accepts` and that care is gone.
- **Create each customer's Valet inside a `try` and `catch`.** `createValet` throws on a setting it refuses, and a newer Valet can refuse what an older one took. One customer's setting should stop that customer's proxy, and not the others'.
- **Have `openapi()` throw when the document cannot be loaded.** Do not return an empty document, or one made up to stand in. A document that arrives is taken at its word, and replaces the last good one at once: no key is asked for, and nothing is cleaned by the old one. When `openapi()` throws, the last good one stands in for five minutes, and goes on cleaning the path after that.
- **Check the header names you have stored.** The headers listed under "Where the key goes" were taken in `accepts` before, and are refused now. `keyHeaderProblem(name)` says which of yours are among them.

Two more are said above and belong on the same list: limit the size of a document before `openapi` hands it over, and leave `captureBodies` off.

### A record of every call

Pass `onCall` and Valet tells you about each call to the forwarder once it has ended, whether it was sent on or refused. It is for a log of your own, in either mode:

```ts
onCall: (call) => log.write(call),
```

| Field | What it holds |
|---|---|
| `requestId` | The `X-Request-Id` the call was sent on with. With pass-through, the caller's own is used only when it is a plain ID (letters, digits and `. _ : -`) with no key in it, and never when your document could not be read |
| `method`, `path` | The path is the one under the mount, as your API sees it. With pass-through, a segment with the caller's key in it is written `[redacted]`, and one your document's path names like a credential, such as `/bot{token}/send`, is written as the document writes it, whatever the method. A key with a `/` in it lies across segments, and then the whole path is written `/[redacted]`. So is a path of more than 64 segments with a key anywhere in it, which is searched once and not a segment at a time |
| `query` | The query as the caller wrote it, with no `?` in front, less every parameter that holds a key or is named like one |
| `operation` | `{ id, path }` of the operation in `openapi` that the call matched: its `operationId` and its path as the document writes it, such as `/pets/{id}`. Absent when nothing matched. Only with pass-through |
| `status` | What the caller was answered with |
| `forwarded` | `true` when the answer is your API's, `false` when it is Valet's. That includes an answer of your API's that Valet replaced, such as one over the size limit. `upstreamMs` says whether your API was reached |
| `error` | Valet's own error code when the answer is Valet's, such as `api_key_required` |
| `startedAt`, `durationMs` | When the call arrived, and how long until the last of the answer was passed back |
| `upstreamMs` | How long your API took to start answering. `null` when it never did |
| `requestBytes`, `responseBytes` | The size of each body as it was passed on |
| `complete` | `false` when the answer was cut short: the caller hung up, your API stopped, or a limit was reached |
| `userAgent` | The caller's `User-Agent`, cut to 512 characters. `null` when there was none, or when the caller wrote its key into it |
| `requestHeaders` | The caller's headers that were sent on to your API, `User-Agent` among them, less every one that holds a key or is named like one |
| `responseHeaders` | The answer's headers as the caller was sent them, less any that hands out a credential |
| `key` | With pass-through: `{ in, name, masked, fingerprint? }`, or `null` for a call with no key |
| `subject` | Without pass-through: who the pass was issued to |

- **The key is never in it.** Without pass-through the caller's credential is its pass, which arrives in `Authorization`. What is left out of the headers and the query:
  - `Authorization`, `Proxy-Authorization` and `Cookie`, always.
  - With pass-through, every header and query parameter that a security scheme in `openapi` or an entry in `passThrough.accepts` names, on every call and not only the ones that need it. That takes in a name Valet will not ask a caller for, such as one over 40 characters or with a space in it. It does not take in a header most calls carry anyway, such as `User-Agent` or `Accept`, whatever a document says of it. A query parameter of such a name is still left out when the document names it.
  - Anything named like a credential, whatever your document says: a name with `auth`, `token`, `secret`, `password`, `credential`, `session`, `signature`, `cookie`, `jwt`, `bearer` or `apikey` in it, or one that is or ends in `key`. That takes in `X-API-Key`, `api_key`, `access_token` and `client_secret`. It also takes in `Idempotency-Key`, which is the price of not guessing.
  - With pass-through, any header or parameter with the caller's key in its value or its name, wherever it was put. A key that came as several values of one header is looked for whole, and by each of its first eight parts.
  - Whatever sits in another place your document names for a key is looked for in the same way, whole, on a call that did not need it too. It has to be 8 characters or more: a shorter one cannot be told from an ordinary word.
  - A key is looked for as it was written and as it reads once decoded, up to five times over, so one that was percent-encoded twice is still found. One a caller encoded six times over is not.
  - A call is searched for 32 values at most, its key first. That many would take a document naming dozens of places, and a call that filled them.
  - Every header Valet does not send on to your API in the first place, such as `X-Forwarded-For` and what your host adds.
- **The answer's headers are held to the same.** One named like a credential, such as `X-Auth-Token`, is left out, and so is one that repeats the caller's key. `Location` and `Content-Location` are kept without their query, where a signed address carries its signature. `WWW-Authenticate` is kept: it says how to sign in and holds nothing. `Set-Cookie` was never passed back.
- **The same goes for the path given to `limitCall` and to the `call.forwarded` event.**
- **A call Valet refused is held to the same,** a `508` for a call that came round again included.
- **When `openapi` fails, the last document it gave is used,** for five minutes. One failure does not change where the keys are. After that, or when it has never given one, nothing says which calls need a key. Calls are still sent on, with no key asked for unless `accepts` names one, and the record is cut down to what cannot hold a key: `requestHeaders` has only `User-Agent`, `query` is empty, and `requestId` is always a new one. The path is kept, and goes on being cleaned by the last document there was, however old: the segments it names like a credential, and whatever sits in a place it names for a key. With no document ever, the path is as the caller wrote it.
- **A key Valet cannot recognise can still be written down.** With no `openapi` and no `accepts`, a key sent in a header with an unremarkable name, `X-Acme: ...`, looks like any other header, and so does one written into a path, `/bot<token>/send`. Say where your API takes its key, and name the path parameter for what it is, and it is left out everywhere.
- **Known limits, left as they are.** In each, the key is still left out of the place it was sent in. What is missed is a second copy of it, written somewhere else in the same call:
  - A key of 4 to 7 characters, on a call that did not need a key. A key under 4 characters, on any call.
  - A key header sent 9 times or more. The whole value and its first eight parts are looked for, and the parts after those are not.
  - A key that is past the 32nd value sitting in places the document names, on a call that did not need a key.
  - A key its own caller percent-encoded six times over or more.
  - A key in one of the headers listed under "Where the key goes", which is not taken for a key at all.
  - And one that is not a key: a document that names a place for a key, and a caller that sends up to eight words there as one header's values, can together have those words taken out of that call's record wherever they appear.
- **Bodies are not in it unless you ask,** with `captureBodies: { maxBytes: 4096 }`. You then get `requestBody` and `responseBody`, each the first bytes and whether there was more. A body can hold anything: a password, a token, someone's records. With pass-through, the caller's own key is taken out of what you are given, as it is written plainly, inside JSON, and in a form or an address. Nothing else is taken out. A key under 8 characters cannot be told from ordinary text, so a call that came with one has neither body in its record.
- **Leave `captureBodies` off with pass-through for now.** A body is searched as the bytes it arrived in, and not decoded first. A key written with JSON's `\u` escapes, in base64, in UTF-16, inside a compressed body, or percent-encoded in a way a browser would not write it is not found, and is handed to `onCall` as it stands. A caller chooses how its own body is written, and an API may send a key back in any of these. Until bodies are decoded before they are searched, capture them only without pass-through, or for an API whose bodies you know hold no key.
- **Valet does not wait for it.** The answer is already on its way. On a host that stops your code when the response ends, keep it alive yourself, the way that host provides.
- **It cannot fail a call.** If it throws or rejects, `onError` is told.
- **It is called when the answer has been read to its end.** An adapter of your own that never reads the body never causes a record.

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

To see pass-through work, `npm run try:proxy` starts the same pet store with Valet passing keys through to it, on this machine only. See [examples/pass-through](examples/pass-through/README.md).

## License

[Apache 2.0](LICENSE)
