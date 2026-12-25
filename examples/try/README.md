# Try Valet with a real agent

One command starts a made-up pet store, puts Valet in front of it, and gives you a public address to hand to an agent.

```sh
npm install
npm run try
```

It prints two things:

- **An address to give your agent,** such as `https://quiet-otter-demo.trycloudflare.com`. Ask the agent to connect to it, then to list the pets, then to add one.
- **An API key to paste,** `petstore-demo-key`. The agent sends you to Valet's approval page. Tick what it may do and paste the key there.

Each step then shows up in the terminal: the approval, the pass that was issued, and every call as the pet store received it, with the agent Valet said was calling.

## The public address

An agent on the internet has to reach Valet over https, so `npm run try` opens a [Cloudflare quick tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/do-more-with-tunnels/trycloudflare/). That needs `cloudflared` installed and no account.

- **While it runs, anyone who has the address can reach this Valet.** All that is behind it is the made-up pet store. The address stops working when you stop the command.
- **To use a tunnel of your own** (ngrok, Tailscale Funnel, any other), point it at `http://localhost:8787` and pass its address: `VALET_ISSUER=https://your-tunnel.example npm run try`.
- **To stay on this machine,** run `npm run try -- --local`. Valet is then at `http://localhost:8787`, which only an agent on the same machine can use.

## What to know

- **Nothing is kept.** Sign-ins, keys and pets are in memory. Each start makes new signing keys, so an agent that signed in before has to sign in again.
- **A new start usually means a new address.** Quick tunnels get a random name each time, and an agent treats a new address as a new API.
- **This is the setup with no sign-in system:** the pasted API key is what proves who you are. The main README covers adding your own sign-in.
- **Ports:** Valet on 8787 and the pet store on 8788. Change them with `VALET_PORT` and `PETSTORE_PORT`. The pet store listens on this machine only.

## Which agents

This setup is for a personal agent that supports Poppy: it reads `/.well-known/poppy.json` at the address and signs you in from there. An agent that does not support Poppy will not know what to do with the address.

Valet's other two standards are off here, because each needs something this setup does not have: auth.md needs a sign-in system or `anonymous` scopes, and WAG needs a platform you have registered.

## The files

- `try.mjs` starts everything and prints what happens.
- `petstore.mjs` is the pet store and its OpenAPI document. It is an ordinary API with one key and no knowledge of agents, which is the point: put your own API's address in `upstream.url` and the rest is the same.
