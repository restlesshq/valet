# Valet on AWS

One template that runs Valet in your own AWS account, in front of your API.

> This template passes `cfn-lint`, and the function it deploys has been run locally against a stand-in for DynamoDB and KMS. It has not yet been deployed to a real account, so the key policies in particular are untested against real KMS. Treat the first deploy as a test.

## What it creates

| Resource | What it is for |
|---|---|
| A Lambda function | Valet itself |
| An HTTP API (API Gateway) | Valet's public address |
| A DynamoDB table | What Valet remembers: sign-ins, registrations, counters |
| A KMS signing key (RSA 2048) | Signs the passes. The private half cannot leave KMS, and only the function may sign |
| A KMS encryption key | Locks a pasted API key before an agent is given it to carry. Only the function may open one |

When a person pastes their key, Valet asks KMS to lock it and hands the locked form to the agent. Each call the agent makes brings it back for Valet to open.

**Who can open a locked key.** The encryption key's policy refuses `kms:Decrypt` to every principal except the function's own role, even one whose IAM policy allows it, administrators included. The signing key refuses `kms:Sign` the same way, so nobody else can mint a pass. Two things to plan for:

- Anyone who may edit a key's policy (`kms:PutKeyPolicy`) can lift that rule. AWS records it in CloudTrail when they do.
- Anyone who can change the function's code, or assume its role, acts as the function.

**What the table holds.** With no sign-in of your own, no API key is written to the table, locked or not. If you add your own sign-in and still have people paste keys (see below), each person's key is kept in the table, locked by the same KMS key.

The two KMS keys are billed monthly whether or not Valet is used. Everything else is billed by use.

## Deploy

1. Describe your API in [`valet.config.json`](valet.config.json): its name, its address, and the permissions an agent can be given.

2. Build the function, from the root of this repo:

   ```sh
   npm install
   npm run build:aws
   ```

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

After changing `valet.config.json`, build and deploy again.

## Your own domain

Out of the box Valet uses the address API Gateway assigns. To use your own, map a custom domain to the HTTP API, then deploy again with the `PublicUrl` parameter set to it (for example `https://valet.example.com`). Valet's address is part of every pass it signs, so changing it signs everyone out.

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
