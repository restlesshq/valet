# Valet

An open-source proxy that lets AI agents sign in to your API.

> **Status: design stage.** There is no code here yet, and nothing in this repo is ready for production.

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

## License

[Apache 2.0](LICENSE)
