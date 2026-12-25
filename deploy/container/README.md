# Valet in a container

One image that runs Valet anywhere a container runs, in front of your API. It needs a disk that outlives the container and nothing else: no database server, no key service.

> The server in this image has been run and tested as a plain Node process, and the image's build steps have been repeated by hand. The image itself has not yet been built with Docker. [`smoke.sh`](smoke.sh) builds confidence in one command, so run it after your first build and treat that build as a test.

## What is in it

| Part | What it is for |
|---|---|
| The server | Valet itself, as one file, on Node 26 |
| A SQLite file at `/data/valet.db` | What Valet remembers: sign-ins, registrations, counters. It uses the SQLite built into Node, so nothing else is installed |
| Two secrets you supply | A signing key for the passes, and a secret that locks a pasted API key before an agent is given it to carry |

The server does not run as root, and the database file is readable by its owner only.

**What the file holds.** With no sign-in of your own, no API key is written to it, locked or not. If you add your own sign-in and still have people paste keys (see below), each person's key is kept in it, locked with the encryption secret, with its last four characters beside it.

**What is logged.** Each sign-in, registration and forwarded call is one line of JSON on standard output. A line can hold a person's ID, an agent's address and the path of a call (never its query, a key, a pass or an email).

## Run it

1. Build the image, from the root of this repo:

   ```sh
   docker build -f deploy/container/Dockerfile -t valet .
   ```

2. Make the two secrets. This prints them as lines for an environment file. Keep that file as you would a password:

   ```sh
   docker run --rm valet keys > valet.env
   ```

3. Describe your API in [`valet.config.json`](valet.config.json): its name, its address, and the permissions an agent can be given.

4. Start it, with the address agents will reach it at:

   ```sh
   docker run -d --name valet \
     --env-file valet.env \
     -e VALET_ISSUER=https://valet.example.com \
     -v "$PWD/deploy/container/valet.config.json:/config/valet.config.json:ro" \
     -v valet-data:/data \
     -p 8080:8080 \
     valet
   ```

   Before it listens, Valet checks every setting and tries its keys and its database. If anything is wrong it says what, in one line, and exits. `docker logs valet` shows it.

5. Open `/.well-known/jwks.json` at that address. Agents call your API at the same address followed by `/api`.

To try it on your own machine with no TLS, use `-e VALET_ISSUER=http://localhost:8080`. Plain `http` is accepted for `localhost` only.

To check an image you have built, run `deploy/container/smoke.sh valet`. It starts the image, asks it a few things, stops it and confirms it refuses to start with nothing configured.

## Settings

| Variable | |
|---|---|
| `VALET_ISSUER` | Required. The public address of Valet, such as `https://valet.example.com`. It is part of every pass, so changing it signs everyone out. It is never read from a request |
| `VALET_SIGNING_KEY` | Required. The private key passes are signed with, as the `keys` command prints it. A JWK as JSON is taken too |
| `VALET_ENCRYPTION_SECRET` | Required. 32 random bytes as base64, as the `keys` command prints it |
| `VALET_RETIRED_KEYS` | The public halves of signing keys you have replaced, so that what they signed is honored until it expires. A JSON list, or the whole of what `/.well-known/jwks.json` showed before the change |
| `VALET_CONFIG` | Where the config file is. The image sets `/config/valet.config.json` |
| `VALET_DATA` | The folder the database is kept in. The image sets `/data`. Mount a volume there |
| `VALET_OPENAPI` | Your API's OpenAPI 3.0 or 3.1 document, as a JSON file. Personal agents find this server only when it is given one (see [below](#being-found-by-a-personal-agent)) |
| `VALET_EXTEND` | A module that adds your own sign-in or credentials (see below) |
| `VALET_CLIENT_IP_HEADER` | Behind a proxy, the header that proxy sets with the caller's address, such as `x-forwarded-for` |
| `PORT` | The port to listen on. The image sets 8080 |

Each of the three key settings can be given as a file instead, which is how Docker and Kubernetes hand over a secret: set `VALET_SIGNING_KEY_FILE` to the path, and leave `VALET_SIGNING_KEY` unset.

## In front of it

The server speaks plain HTTP on its port. Put it behind whatever ends TLS for you: a load balancer, a reverse proxy, or your platform's own router. `VALET_ISSUER` is the address people reach that at.

Valet limits what one address can do. Behind a proxy it cannot see the caller's address, so those limits are off until you set `VALET_CLIENT_IP_HEADER` to the header your proxy sets. Name only a header the proxy always overwrites, or a caller could set it themselves.

`GET /healthz` answers `ok` while the server is taking requests. The image's own health check uses it.

## The config file

It is the same file the [AWS template](../aws#the-config-file) takes, and that page describes each setting.

```json
{
  "name": "Example API",
  "upstream": { "url": "https://api.example.com/v1" },
  "scopes": [
    { "name": "api.read", "description": "View your projects" },
    { "name": "api.write", "description": "Change your projects", "write": true }
  ],
  "platforms": []
}
```

The example address is refused on purpose. Started as it comes, Valet would send people's API keys to an address that is not yours.

After changing the file, restart the container.

## Being found by a personal agent

A personal agent looks for `/.well-known/poppy.json` at your address, and uses you only if it finds one. This server serves it once it has your API's OpenAPI document:

```sh
-v "$PWD/openapi.json:/config/openapi.json:ro" -e VALET_OPENAPI=/config/openapi.json
```

- The file must be JSON. Convert a YAML document first.
- `VALET_ISSUER` must be `https` and a hostname with no path.
- Without one, the server says so once when it starts: a log line with the message `Personal agents cannot find this server.` and the reason. Opening `/.well-known/poppy.json` gives the same reason.
- A short document can go in `valet.config.json` instead, under `"openapi"`. Use one or the other.

[The main page](../../README.md#being-found-by-a-personal-agent) says what agents are given.

## Your own sign-in, or your own credentials

With only a config file, a person approving an agent pastes their own API key. Two things need code instead. Write a module whose default export takes the configuration and returns a new one:

```js
// extend.mjs
export default (base) => ({
  ...base,
  // Tell Valet who is signed in, using the sign-in your app already has.
  identity: myIdentity,
  // Hand Valet the credential for a caller, so nobody pastes anything.
  credential: async ({ person }) => mintTokenFor(person),
});
```

Mount it beside the config file and name it:

```sh
-v "$PWD/extend.mjs:/config/extend.mjs:ro" -e VALET_EXTEND=/config/extend.mjs
```

The module runs inside the image, where only Node itself is installed. If it needs packages of its own, build an image from this one that adds them, or skip the image: `serve` from `@restlessai/valet/server` is this same server as a function.

## Limits to know

- **One server per database file.** SQLite keeps two servers that share a file from corrupting it or double-counting, but the file must be on a local disk, not a network share. To run several servers, give Valet a database they can all reach by returning your own `storage` from the module above.
- **Back up `/data`.** It holds every sign-in. Losing it signs everyone out, and nothing worse: no key of yours is in it unless you added your own sign-in.
- **Losing the signing key** also signs everyone out. **Losing the encryption secret** means every person pastes their API key again.
- **To replace the signing key,** save what `/.well-known/jwks.json` shows, make a new key with `keys`, and restart with the saved text in `VALET_RETIRED_KEYS`. Keep it there for 30 days. Passes last minutes, but a browser remembers a pasted key for that long.
- A mounted folder must be writable by the user the server runs as (ID 1000). A named volume, as in the command above, already is.
