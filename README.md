# Valet

An open-source proxy that lets AI agents sign in to your API.

> **Status: early development.** The first pieces exist (see [What exists today](#what-exists-today)). Nothing in this repo is ready for production, and every interface can still change.

## The idea

A valet key starts the car but will not open the trunk, and your real key stays in your pocket.

Valet does the same for an API. An agent gets a limited, short-lived pass. The person it works for decides how limited. The real API key stays locked away, and the API itself does not have to change.

## What it will support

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

## Where it will run

Valet is a small web service. It needs somewhere to run, a small database and a place to keep a secret key. The plan is to support:

- **AWS**, from a deploy template
- **A container**, for everywhere else
- **Inside an existing Node app**, mounted as a route

It will run with no outside service. [Restless](https://restless.ai) will run the same code as a hosted option for teams that would rather not deploy it.

## What exists today

The token endpoint, for two of the three standards:

- **WAG:** a platform an admin registered signs a grant naming one agent, and the agent trades it for a token.
- **auth.md:** an agent registers with no person, with an email, or with a provider's signed statement (an ID-JAG). A person approves by signing in and typing a six-digit code, and chooses whether the agent may make changes.

Passes are signed JWTs (RS256 by default), and the keys to check them are published, so an API or a gateway can verify one without sharing a secret.

Not built yet: Poppy, the forwarder that swaps in your API's credential, token revocation, and the deploy targets.

Valet is a plain request handler. It takes a `Request` and returns a `Response`, and three things plug in: **storage** (what it remembers), **keys** (what it signs with) and **identity** (who is approving).

```ts
import { createValet, generateSigningKey, localKeys, memoryStorage } from "@restlessai/valet";

const valet = createValet({
  issuer: "https://valet.example.com",
  name: "Example API",
  scopes: [
    { name: "api.read", description: "View your projects" },
    { name: "api.write", description: "Change your projects", write: true },
  ],
  storage: memoryStorage({
    platforms: [
      {
        id: "acme",
        issuer: "https://agents.acme.example",
        keys: { jwksUri: "https://agents.acme.example/keys.json" },
        scopes: ["api.read"],
      },
    ],
  }),
  keys: localKeys({ signingKey: await generateSigningKey() }),
});

const response = await valet.handle(request);
```

`memoryStorage` and `localKeys` are the built-in adapters, good for trying it out. A real deployment keeps its signing key in a secret store and its records in a database.

## Development

```sh
npm install
npm test
npm run typecheck
npm run build
```

## License

[Apache 2.0](LICENSE)
