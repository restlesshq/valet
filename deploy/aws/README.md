# Valet on AWS

One template that runs Valet in your own AWS account, in front of your API.

> This template passes `cfn-lint`, and the function it deploys has been run locally against a stand-in for DynamoDB and KMS. It has not yet been deployed to a real account, so the key and table policies in particular are untested against real AWS. Treat the first deploy as a test.

## What it creates

| Resource | What it is for |
|---|---|
| A Lambda function | Valet itself |
| An HTTP API (API Gateway) | Valet's public address |
| A DynamoDB table | What Valet remembers: sign-ins, registrations, counters. Only the function may read or write it |
| A log group | What Valet did, kept for 30 days |
| A KMS signing key (RSA 2048) | Signs the passes. The private half cannot leave KMS, and only the function may sign |
| A KMS encryption key | Locks a pasted API key before an agent is given it to carry. Only the function may open one |

When a person pastes their key, Valet asks KMS to lock it and hands the locked form to the agent. Each call the agent makes brings it back for Valet to open.

**Who can act as Valet.** Three policies in the template refuse everyone but the function's own role, even a principal whose IAM policy would allow it, administrators included:

- The encryption key refuses to open a locked key (`kms:Decrypt`, `kms:ReEncryptFrom`).
- The signing key refuses to sign (`kms:Sign`), so nobody else can mint a pass.
- The table refuses to read or write rows. A row can stand for an approved sign-in, so writing one would be as good as minting a pass. It also refuses the ways AWS has of copying rows out: export, backup, restore and streaming. That list is written by hand, so treat it as best effort for reading. If AWS adds another way to copy a table, it is not covered until the policy names it.

The role itself only works from inside this one function. Another function given the same role, or the role's credentials used anywhere else, reaches neither the keys nor the table.

That still leaves people who can change the rules, and you should know who they are:

- Anyone who may edit a key policy or the table's policy (`kms:PutKeyPolicy`, `dynamodb:PutResourcePolicy`). AWS records it in CloudTrail when they do.
- Anyone who may edit the function's role: remove the policy that ties it to this function (`iam:DeleteRolePolicy`, `iam:PutRolePolicy`), or change who may assume it (`iam:UpdateAssumeRolePolicy`).
- Anyone who can change the function: its code, its settings (`TABLE_NAME` could be pointed at another table), or its layers.
- Anyone who can change the API Gateway integration, which sees a pasted key before it is locked.
- Anyone who can disable or schedule deletion of a key. That opens nothing, but everyone would have to approve again.

**What the table holds.** With no sign-in of your own, no API key is written to the table, locked or not. If you add your own sign-in and still have people paste keys (see below), each person's key is kept in the table, locked by the same KMS key, with its last four characters beside it so the person can tell which key is connected.

**What is logged.** The function logs each sign-in, registration and forwarded call to CloudWatch, kept for 30 days. A log line can hold a person's ID, an agent's address and the path of a call (never its query, a key, a pass or an email). If your paths or IDs are sensitive, restrict who can read the log group.

The two KMS keys are billed monthly whether or not Valet is used. Everything else is billed by use.

## Deploy

1. Describe your API in [`valet.config.json`](valet.config.json): its name, its address, and the permissions an agent can be given.

2. Build the function, from the root of this repo:

   ```sh
   npm install
   npm run build:aws
   ```

   The build ends by loading the function the way Lambda will. If `valet.config.json` has a mistake, such as a misspelled setting or the example address left in, it says so here and stops.

3. Deploy it. With the [SAM CLI](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html):

   ```sh
   sam deploy --guided --template-file deploy/aws/template.yaml
   ```

   Or with only the AWS CLI and an S3 bucket of yours to upload the code to:

   ```sh
   aws cloudformation package \
     --template-file deploy/aws/template.yaml \
     --s3-bucket YOUR_BUCKET \
     --output-template-file deploy/aws/packaged.yaml

   aws cloudformation deploy \
     --template-file deploy/aws/packaged.yaml \
     --stack-name valet \
     --capabilities CAPABILITY_IAM
   ```

4. Read Valet's address from the stack's `Url` output. Agents call your API at that address followed by `/api`.

5. Open `<Url>/.well-known/jwks.json`. On its first request Valet tests its keys and its table. If something is wrong, such as a permission the function lacks, every request gets a 503 and the reason is in the function's log. Search it for "the self-check failed".

After changing `valet.config.json`, build and deploy again.

## Your own domain

Out of the box Valet uses the address API Gateway assigns. To use your own, map a custom domain to the HTTP API, then deploy again with the `PublicUrl` parameter set to it (for example `https://valet.example.com`). The address API Gateway assigned then stops answering. Valet's address is part of every pass it signs, so changing it signs everyone out.

Valet's address always comes from this setting. It is never read from a request.

## Limits on traffic

API Gateway lets through 50 requests a second, with bursts of 100, and tells callers beyond that to slow down. Change the `RequestsPerSecond` and `RequestBurst` parameters to suit your API.

## Taking it down

Point-in-time recovery is on for the table, but restoring or exporting it is refused to everyone by the table's own policy. To restore, an administrator first edits that policy, which is logged.

The table is protected against deletion, so deleting the stack stops there. Switch off deletion protection on the table first if you mean to remove everything. The two KMS keys are not deleted at once: AWS holds them for 30 days in case you change your mind.

## The config file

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

- **`upstream.url`** is your API. By default the credential is sent as `Authorization: Bearer <key>`. To send it another way, add `"auth": { "header": "X-Api-Key" }`.
- **`scopes`** are shown to the person approving, so write each `description` for them. A scope marked `"write": true` starts unticked. Reading needs a scope without it, and every other kind of call needs one with it. Leave write scopes out to make Valet read-only.
- To split the API into parts, give a scope `"paths": ["/orders"]`. It then covers only calls under those paths. Only one viewing scope and one write scope may go without `paths`, since two that covered everything could not be told apart.
- **`upstream.url`** must be `https`. If your API is only reachable over plain `http` on a private network, add `"allowInsecure": true` to say you know the key crosses that link unencrypted.
- To have each forwarded call say who is making it, add `"callerHeaders": true` to `upstream`. Your API then receives `Valet-Standard`, `Valet-Agent`, `Valet-Scopes` and, when the agent acts for a person, `Valet-Person`. [The main page](../../README.md#telling-your-api-who-is-calling) gives the values and how they are encoded. Believe them only on calls that came through Valet: your API must be reachable through Valet alone, or check the credential Valet sends.
- **`openapi`** is your API's OpenAPI 3.0 or 3.1 document, as JSON. Personal agents find this deployment only when it has one: without it, `/.well-known/poppy.json` is a 404 that says so. A long document is easier kept in a file of its own and added in `handler.ts`: `import openapi from "./openapi.json" with { type: "json" }`, then `awsHandler({ ...config, openapi }, ...)`. [The main page](../../README.md#being-found-by-a-personal-agent) says what agents are given.
- **`dpop`** set to `false` issues plain bearer tokens only. Left out, an agent that proves it holds a key gets tokens bound to that key. See "Binding tokens to an agent's key" in the main README.
- **`platforms`** lists agent platforms whose agents may act on their own, with no person approving each one. Each entry needs an `id`, the platform's `issuer`, its `keys` (for example `{ "jwksUri": "https://..." }`) and the `scopes` its agents may hold.

## Your own sign-in, or your own credentials

With only a config file, a person approving an agent pastes their own API key. Two things need code instead, in [`handler.ts`](handler.ts):

```ts
export const handler = awsHandler(config, {
  env: process.env,
  extend: (base) => ({
    ...base,
    // Tell Valet who is signed in, using the sign-in your app already has.
    identity: myIdentity,
    // Hand Valet the credential for a caller, so nobody pastes anything.
    credential: async ({ person }) => mintTokenFor(person),
  }),
});
```

## Limits to know

- A request larger than 6 MB, or an answer larger than about 4 MB, does not fit through Lambda. Valet answers 502 for an answer that is too large.
- An answer from your API is passed on whole, not streamed.
- Your API has 25 seconds to start answering.
