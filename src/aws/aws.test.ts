import { createLocalJWKSet, decodeProtectedHeader, jwtVerify } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { storageContract } from "../testing/storageContract.js";
import { sha256Base64url, sha256Hex } from "../encoding.js";
import { startDynamo, startKms } from "../testing/fakeAws.js";
import type { ValetConfig } from "../config.js";
import { Clock, ISSUER, JWT_BEARER, body, makeSigner, setup } from "../testing/harness.js";
import { makeTestAgent, serveAgents } from "../testing/testAgent.js";
import type { LambdaHttpEvent } from "../lambda.js";
import { dynamoStorage } from "./dynamoStorage.js";
import { awsHandler } from "./handler.js";
import { kmsKeys } from "./kmsKeys.js";

let dynamo: Awaited<ReturnType<typeof startDynamo>>;
let kms: Awaited<ReturnType<typeof startKms>>;

beforeAll(async () => {
  [dynamo, kms] = await Promise.all([startDynamo(), startKms()]);
});
afterAll(() => Promise.all([dynamo.stop(), kms.stop()]));

storageContract("dynamoStorage", async () => {
  const clock = new Clock();
  const storage = dynamoStorage({ client: dynamo.client, table: dynamo.table, now: clock.now });
  return { storage, advance: (seconds) => clock.advance(seconds) };
});

describe("kmsKeys", () => {
  const keys = () => kmsKeys({ client: kms.client, signingKeyId: kms.signingKeyId, encryptionKeyId: kms.encryptionKeyId });

  it("signs a JWT that verifies under the key it publishes", async () => {
    const adapter = keys();
    const jwt = await adapter.signJwt({ iss: "https://valet.example", sub: "agent:acme:a1", exp: 4102444800 }, { typ: "at+jwt" });
    const jwks = await adapter.jwks();
    expect(jwks.keys[0]).toMatchObject({ kty: "RSA", alg: "RS256", use: "sig" });
    expect(jwks.keys[0]).not.toHaveProperty("d");
    expect(decodeProtectedHeader(jwt)).toEqual({ alg: "RS256", typ: "at+jwt", kid: jwks.keys[0]!.kid });
    const { payload } = await jwtVerify(jwt, createLocalJWKSet(jwks), { typ: "at+jwt" });
    expect(payload.sub).toBe("agent:acme:a1");
  });

  it("signs a token far larger than KMS takes as a message", async () => {
    const adapter = keys();
    const jwt = await adapter.signJwt({ pad: "x".repeat(10_000), exp: 4102444800 }, { typ: "at+jwt" });
    await expect(jwtVerify(jwt, createLocalJWKSet(await adapter.jwks()))).resolves.toBeTruthy();
  });

  it("fetches the public key once", async () => {
    const adapter = keys();
    const before = kms.calls.filter((call) => call === "GetPublicKey").length;
    await adapter.signJwt({ a: 1 }, { typ: "x" });
    await adapter.signJwt({ a: 2 }, { typ: "x" });
    await adapter.jwks();
    expect(kms.calls.filter((call) => call === "GetPublicKey").length).toBe(before + 1);
  });

  it("locks a value so only the same context opens it", async () => {
    const adapter = keys();
    const sealed = await adapter.seal("sk_live_123", "user_alice");
    expect(sealed).toMatch(/^kms1\./);
    expect(sealed).not.toContain("sk_live");
    expect(await adapter.open(sealed, "user_alice")).toBe("sk_live_123");
    await expect(adapter.open(sealed, "user_mallory")).rejects.toThrow();
    await expect(adapter.open("v1.abc.def", "user_alice")).rejects.toThrow(/not a sealed value/);
  });

  it("keeps an opened value briefly, to save a KMS call on each forwarded request", async () => {
    const adapter = keys();
    const sealed = await adapter.seal("sk_live_123", "user_alice");
    const before = kms.calls.filter((call) => call === "Decrypt").length;
    await adapter.open(sealed, "user_alice");
    await adapter.open(sealed, "user_alice");
    expect(kms.calls.filter((call) => call === "Decrypt").length).toBe(before + 1);

    const uncached = kmsKeys({ client: kms.client, signingKeyId: kms.signingKeyId, encryptionKeyId: kms.encryptionKeyId, cacheSeconds: 0 });
    await uncached.open(sealed, "user_alice");
    await uncached.open(sealed, "user_alice");
    expect(kms.calls.filter((call) => call === "Decrypt").length).toBe(before + 3);
  });

  it("never sends a person's ID to AWS as the encryption context", async () => {
    // AWS logs the context in the clear, so what goes there must not name anyone.
    const adapter = kmsKeys({ client: kms.client, signingKeyId: kms.signingKeyId, encryptionKeyId: kms.encryptionKeyId, cacheSeconds: 0 });
    const before = kms.contexts.length;
    const sealed = await adapter.seal("sk_live_123", "alice@example.com");
    expect(await adapter.open(sealed, "alice@example.com")).toBe("sk_live_123");

    const sent = kms.contexts.slice(before);
    expect(sent).toHaveLength(2);
    expect(JSON.stringify(sent)).not.toContain("alice");
    expect(sent[0]).toEqual({ valet: await sha256Hex("alice@example.com") });
    expect(sent[1]).toEqual(sent[0]);
  });
});

describe("a Valet on DynamoDB and KMS", () => {
  it("serves WAG, then a key sign-in and a forwarded call, with no API key in the table", async () => {
    const acme = await makeSigner("https://acme.agents.platform.example");
    const seen: string[] = [];
    let clock: Clock;
    const agent = await makeTestAgent({ audience: ISSUER, now: () => clock.seconds() });
    const t = setup({
      storage: dynamoStorage({
        client: dynamo.client,
        table: dynamo.table,
        platforms: [{ id: "acme", issuer: acme.issuer, keys: { jwks: acme.jwks }, scopes: ["api.read"] }],
        // Storage and Valet must agree on the time, or a counter looks expired the moment it is made.
        now: () => clock.now(),
      }),
      keys: kmsKeys({ client: kms.client, signingKeyId: kms.signingKeyId, encryptionKeyId: kms.encryptionKeyId }),
      upstream: { url: "https://api.internal.example" },
      upstreamFetch: (async (_input: RequestInfo | URL, init: RequestInit = {}) => {
        seen.push(new Headers(init.headers).get("authorization") ?? "");
        return Response.json({ ok: true });
      }) as typeof fetch,
      agentFetch: serveAgents(agent),
    });
    clock = t.clock;

    // WAG, twice with one assertion: the replay record has to survive in the table.
    const now = t.clock.seconds();
    const assertion = await acme.sign({ iss: acme.issuer, sub: "a1", aud: ISSUER, iat: now, exp: now + 300, jti: crypto.randomUUID() });
    const first = await t.token({ grant_type: JWT_BEARER, assertion });
    expect(first.status).toBe(200);
    expect(await t.valet.verifyAccessToken((await body(first)).access_token)).toMatchObject({ sub: "agent:acme:a1" });
    expect((await body(await t.token({ grant_type: JWT_BEARER, assertion }))).error).toBe("invalid_grant");

    // Key sign-in: paste a key, exchange the code, refresh, call the API.
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const decision = await t.valet.handle(
      new Request(`${ISSUER}/oauth/authorize`, {
        method: "POST",
        headers: { origin: ISSUER },
        body: new URLSearchParams({
          response_type: "code",
          client_id: agent.clientId,
          redirect_uri: agent.redirectUri,
          code_challenge: await sha256Base64url(verifier),
          code_challenge_method: "S256",
          scope: "api.read",
          action: "allow",
          grant_scope: "api.read",
          api_key: "sk_pasted_key",
        }),
      }),
    );
    expect(decision.status).toBe(303);
    const code = new URL(decision.headers.get("location")!).searchParams.get("code")!;
    const exchange = { grant_type: "authorization_code", code, redirect_uri: agent.redirectUri, code_verifier: verifier };
    const tokens = await body(await t.token({ ...exchange, ...(await agent.assertion()) }));
    const refreshed = await body(
      await t.token({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, ...(await agent.assertion()) }),
    );

    const session = await agent.sessionJwt({ method: "GET", url: `${ISSUER}/api/projects`, accessToken: refreshed.access_token });
    const call = await t.valet.handle(
      new Request(`${ISSUER}/api/projects`, {
        headers: { authorization: `Bearer ${refreshed.access_token}`, "poppy-session": session, "poppy-version": "1.0" },
      }),
    );
    expect(call.status).toBe(200);
    expect(seen).toEqual(["Bearer sk_pasted_key"]);

    // The code is shown again: the table remembers it was used, and ends the sign-in it began.
    expect((await body(await t.token({ ...exchange, ...(await agent.assertion()) }))).error).toBe("invalid_grant");
    const after = await t.token({ grant_type: "refresh_token", refresh_token: refreshed.refresh_token, ...(await agent.assertion()) });
    expect((await body(after)).error).toBe("invalid_grant");

    // Everything the table holds, and none of it is the key or anything that opens to it.
    const { ScanCommand } = await import("@aws-sdk/client-dynamodb");
    const items = JSON.stringify((await dynamo.client.send(new ScanCommand({ TableName: dynamo.table }))).Items);
    expect(items).not.toContain("sk_pasted");
    expect(items).not.toContain("kms1.");
    expect(items).not.toContain("credential#");
  });
});

describe("the agent count on DynamoDB", () => {
  it("starts from the agents already there, when they were added before the count was kept", async () => {
    const { PutItemCommand } = await import("@aws-sdk/client-dynamodb");
    const platform = `legacy-${crypto.randomUUID()}`;
    // Two agent rows written the old way, with no count item beside them.
    for (const subject of ["a", "b"]) {
      await dynamo.client.send(
        new PutItemCommand({ TableName: dynamo.table, Item: { pk: { S: `agents#${platform}` }, sk: { S: `old-${subject}` }, data: { S: "{}" } } }),
      );
    }
    const storage = dynamoStorage({ client: dynamo.client, table: dynamo.table });
    expect(await storage.agents.count(platform)).toBe(2);
    // Already at a cap of two, so a new agent is refused instead of being let in as the first.
    expect(await storage.agents.admit(platform, "new", new Date(), 2)).toBe(false);
    expect(await storage.agents.admit(platform, "new", new Date(), 3)).toBe(true);
    expect(await storage.agents.count(platform)).toBe(3);
  });
});

describe("a person's refresh tokens on DynamoDB", () => {
  const token = (tokenHash: string, person: string) => ({
    tokenHash,
    issuer: ISSUER,
    family: `f-${tokenHash}`,
    generation: { person: 0, client: 0 },
    clientId: "https://agent.example/agent.json",
    person: { id: person },
    scopes: ["api.read"],
    expiresAt: new Date(Date.parse("2026-12-19T13:00:00Z")),
  });
  const pointersOf = async (person: string) => {
    const { ScanCommand } = await import("@aws-sdk/client-dynamodb");
    const { Items = [] } = await dynamo.client.send(new ScanCommand({ TableName: dynamo.table }));
    const pk = `person#${await sha256Hex(person)}`;
    return Items.filter((item) => item.pk?.S === pk);
  };

  it("are found through a pointer beside each one, which goes when the token is taken", async () => {
    const storage = dynamoStorage({ client: dynamo.client, table: dynamo.table });
    const person = `user ${crypto.randomUUID()}`;
    const [one, two] = [token(crypto.randomUUID(), person), token(crypto.randomUUID(), person)];
    await storage.grants.createRefreshToken(one);
    await storage.grants.createRefreshToken(two);

    const pointers = await pointersOf(person);
    expect(pointers.map((item) => item.sk?.S).sort()).toEqual([one.tokenHash, two.tokenHash].sort());
    // Each expires with its token, so one that is left behind does not stay for good.
    expect(pointers.every((item) => Number(item.expires?.N) === Math.floor(one.expiresAt.getTime() / 1000) + 3600)).toBe(true);
    // The person's ID is not written into a key, where it would show in logs and metrics.
    expect(JSON.stringify(pointers)).not.toContain(person);

    await storage.grants.takeRefreshToken(one.tokenHash);
    expect((await pointersOf(person)).map((item) => item.sk?.S)).toEqual([two.tokenHash]);
    expect(await storage.grants.listRefreshTokens(person)).toEqual([two]);
  });

  it("are not listed from a pointer whose token is gone, or one that leads to another person's", async () => {
    const { DeleteItemCommand, PutItemCommand } = await import("@aws-sdk/client-dynamodb");
    const storage = dynamoStorage({ client: dynamo.client, table: dynamo.table });
    const [alice, mallory] = [`alice ${crypto.randomUUID()}`, `mallory ${crypto.randomUUID()}`];
    const [kept, removed] = [token(crypto.randomUUID(), alice), token(crypto.randomUUID(), alice)];
    await storage.grants.createRefreshToken(kept);
    await storage.grants.createRefreshToken(removed);
    // DynamoDB removes expired items one by one, in no order. The pointer can outlive its token.
    await dynamo.client.send(
      new DeleteItemCommand({ TableName: dynamo.table, Key: { pk: { S: `refresh#${removed.tokenHash}` }, sk: { S: "-" } } }),
    );
    expect(await storage.grants.listRefreshTokens(alice)).toEqual([kept]);

    // A pointer under one person that names another's token lists nothing.
    await dynamo.client.send(
      new PutItemCommand({ TableName: dynamo.table, Item: { pk: { S: `person#${await sha256Hex(mallory)}` }, sk: { S: kept.tokenHash } } }),
    );
    expect(await storage.grants.listRefreshTokens(mallory)).toEqual([]);
  });

  it("does not list a token stored by an earlier version until the agent uses it again", async () => {
    const { DeleteItemCommand } = await import("@aws-sdk/client-dynamodb");
    const storage = dynamoStorage({ client: dynamo.client, table: dynamo.table });
    const person = `user ${crypto.randomUUID()}`;
    const old = token(crypto.randomUUID(), person);
    await storage.grants.createRefreshToken(old);
    // As it was written before tokens were listed: the token, and no pointer to it.
    for (const item of await pointersOf(person)) {
      await dynamo.client.send(new DeleteItemCommand({ TableName: dynamo.table, Key: { pk: item.pk!, sk: item.sk! } }));
    }
    expect(await storage.grants.listRefreshTokens(person)).toEqual([]);

    // Taking it works with no pointer to clear, and the token stored in its place is listed.
    expect(await storage.grants.takeRefreshToken(old.tokenHash)).toEqual(old);
    const next = token(crypto.randomUUID(), person);
    await storage.grants.createRefreshToken(next);
    expect(await storage.grants.listRefreshTokens(person)).toEqual([next]);
  });

  it("lists every one of them when a person has many", async () => {
    const storage = dynamoStorage({ client: dynamo.client, table: dynamo.table });
    const person = `user ${crypto.randomUUID()}`;
    const tokens = Array.from({ length: 30 }, () => token(crypto.randomUUID(), person));
    await Promise.all(tokens.map((each) => storage.grants.createRefreshToken(each)));
    expect(await storage.grants.listRefreshTokens(person)).toHaveLength(30);
  });
});

describe("an ID-JAG registration on DynamoDB", () => {
  it("is found again when the pointer to it has been removed before the row itself", async () => {
    // DynamoDB removes expired items one by one, in no order. The row can outlive its pointer.
    const { DeleteItemCommand, ScanCommand } = await import("@aws-sdk/client-dynamodb");
    const provider = await makeSigner("https://provider.example");
    let clock: Clock;
    const t = setup({
      storage: dynamoStorage({
        client: dynamo.client,
        table: dynamo.table,
        providers: [{ issuer: provider.issuer, name: "Acme Assistant", keys: { jwks: provider.jwks } }],
        now: () => clock.now(),
      }),
      identity: { current: async () => null, signInUrl: (returnTo) => returnTo },
    });
    clock = t.clock;
    const present = async () =>
      t.postJson("/agent/identity", {
        type: "identity_assertion",
        assertion_type: "urn:ietf:params:oauth:token-type:id-jag",
        assertion: await provider.sign(
          {
            iss: provider.issuer,
            sub: `person-${dynamo.table}`,
            aud: ISSUER,
            iat: t.clock.seconds(),
            exp: t.clock.seconds() + 300,
            jti: crypto.randomUUID(),
            auth_time: t.clock.seconds() - 60,
            email: "alice@example.com",
            email_verified: true,
          },
          { typ: "oauth-id-jag+jwt" },
        ),
      });

    const first = await body(await present());
    const { Items = [] } = await dynamo.client.send(new ScanCommand({ TableName: dynamo.table }));
    for (const item of Items.filter((entry) => entry.pk?.S?.startsWith("provider#"))) {
      await dynamo.client.send(new DeleteItemCommand({ TableName: dynamo.table, Key: { pk: item.pk!, sk: item.sk! } }));
    }
    // Not a 503 that no retry could ever clear: the row is found by its ID and used again.
    const second = await present();
    expect(second.status).toBe(401);
    expect((await body(second)).registration_id).toBe(first.registration_id);
  });
});

describe("awsHandler", () => {
  const event = (path: string, over: Partial<LambdaHttpEvent> = {}, method = "GET"): LambdaHttpEvent => ({
    rawPath: path,
    headers: {},
    requestContext: { domainName: "abc123.execute-api.us-east-1.amazonaws.com", http: { method, sourceIp: "198.51.100.7" } },
    ...over,
  });
  const read = (result: { body: string }) => JSON.parse(Buffer.from(result.body, "base64").toString());
  const env = () => ({ TABLE_NAME: dynamo.table, SIGNING_KEY_ID: kms.signingKeyId, ENCRYPTION_KEY_ID: kms.encryptionKeyId });
  const config = {
    name: "Acme API",
    upstream: { url: "https://api.acme.test" },
    scopes: [{ name: "api.read", description: "View your projects" }],
  };

  it("takes its address from configuration, never from the event", async () => {
    const handler = awsHandler(config, {
      env: { ...env(), VALET_ISSUER: "https://valet.example.com" },
      dynamo: dynamo.client,
      kms: kms.client,
    });
    // A direct invoke can put any domain in an event. It must not become an issuer with our keys.
    const forged = event("/.well-known/oauth-authorization-server");
    forged.requestContext.domainName = "evil.example";
    const metadata = read(await handler(forged));
    expect(metadata.issuer).toBe("https://valet.example.com");
    expect(metadata.authorization_endpoint).toBe("https://valet.example.com/oauth/authorize");
    expect(read(await handler(event("/.well-known/jwks.json"))).keys[0]).toMatchObject({ kty: "RSA", alg: "RS256" });
  });

  it("will not start without an address", () => {
    expect(() => awsHandler(config, { env: env(), dynamo: dynamo.client, kms: kms.client })).toThrow(/VALET_ISSUER/);
  });

  it("logs an error's name, message and stack, and nothing the error object carries", async () => {
    const lines: string[] = [];
    const original = console.error;
    console.error = (line: string) => void lines.push(line);
    try {
      const handler = awsHandler(config, {
        env: { ...env(), VALET_ISSUER: "https://valet.example.com" },
        dynamo: dynamo.client,
        kms: kms.client,
        extend: (base) => {
          // An error like one an HTTP client throws, with the request that failed attached.
          base.onError!(Object.assign(new Error("upstream said no"), { config: { headers: { Authorization: "Bearer sk_live_secret" } } }));
          return base;
        },
      });
      await handler(event("/.well-known/jwks.json"));
    } finally {
      console.error = original;
    }
    expect(lines.join("\n")).toContain("upstream said no");
    expect(lines.join("\n")).not.toContain("sk_live_secret");
  });

  it("issues a WAG token to an agent of a platform named in the config file", async () => {
    const acme = await makeSigner("https://acme.agents.platform.example");
    const handler = awsHandler(
      { ...config, platforms: [{ id: "acme", issuer: acme.issuer, keys: { jwks: acme.jwks }, scopes: ["api.read"] }] },
      { env: { ...env(), VALET_ISSUER: "https://valet.example.com" }, dynamo: dynamo.client, kms: kms.client },
    );
    const now = Math.floor(Date.now() / 1000);
    const assertion = await acme.sign({ iss: acme.issuer, sub: "a1", aud: "https://valet.example.com", iat: now, exp: now + 300, jti: crypto.randomUUID() });
    const result = await handler(
      event(
        "/oauth/token",
        {
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: Buffer.from(new URLSearchParams({ grant_type: JWT_BEARER, assertion }).toString()).toString("base64"),
          isBase64Encoded: true,
        },
        "POST",
      ),
    );
    expect(result.statusCode).toBe(200);
    expect(read(result)).toMatchObject({ token_type: "Bearer", scope: "api.read" });
  });

  it("lets the owner add what a file cannot hold", async () => {
    const handler = awsHandler(config, {
      env: { ...env(), VALET_ISSUER: "https://valet.example.com" },
      dynamo: dynamo.client,
      kms: kms.client,
      extend: (base) => ({ ...base, credential: async () => "sk_owner_key" }),
    });
    // With the owner supplying the credential there is no key sign-in, so no authorize endpoint.
    expect(read(await handler(event("/.well-known/oauth-authorization-server"))).authorization_endpoint).toBeUndefined();
  });

  it("says which setting is missing", () => {
    const partial = { VALET_ISSUER: "https://valet.example.com", TABLE_NAME: "t" };
    expect(() => awsHandler(config, { env: partial, dynamo: dynamo.client, kms: kms.client })).toThrow(/SIGNING_KEY_ID/);
  });
});

describe("an AWS deployment that is set up wrong", () => {
  const env = () => ({
    TABLE_NAME: dynamo.table,
    SIGNING_KEY_ID: kms.signingKeyId,
    ENCRYPTION_KEY_ID: kms.encryptionKeyId,
    VALET_ISSUER: "https://valet.acme.test",
  });
  const file = (over: Record<string, unknown> = {}) => ({
    name: "Acme API",
    upstream: { url: "https://api.acme.test" },
    scopes: [{ name: "api.read", description: "View your projects" }],
    ...over,
  });
  const start = (config: unknown, environment: Record<string, string | undefined> = env(), extend?: (base: ValetConfig) => ValetConfig) =>
    awsHandler(config as never, { env: environment, dynamo: dynamo.client, kms: kms.client, ...(extend ? { extend } : {}) });
  const firstRequest = { rawPath: "/.well-known/jwks.json", headers: {}, requestContext: { http: { method: "GET" } } };

  it("will not start with the example config file as it comes", () => {
    // Deployed unedited, it would send people's API keys to an address that is not theirs.
    for (const url of ["https://api.example.com/v1", "https://example.org", "https://api.internal.example"]) {
      expect(() => start(file({ upstream: { url } }))).toThrow(/still has the example address/);
    }
  });

  it.each<[string, Record<string, unknown>, RegExp]>([
    ["a misspelled setting", { upstrem: { url: "https://api.acme.test" } }, /valet\.config\.json\.upstrem is not a setting. Did you mean upstream\?/],
    ["no upstream", { upstream: undefined }, /has no upstream/],
    ["callerHeaders given as text", { upstream: { url: "https://api.acme.test", callerHeaders: "true" } }, /upstream\.callerHeaders must be true or false/],
    ["write given as text", { scopes: [{ name: "a", description: "x", write: "true" }] }, /write must be true or false/],
    ["a platform given a scope the API does not define", { platforms: [{ id: "acme", issuer: "https://agents.acme.test", keys: { discovery: "oauth" }, scopes: ["api.admin"] }] }, /which the API does not define/],
    ["a platform at Valet's own address", { platforms: [{ id: "acme", issuer: "https://valet.acme.test", keys: { discovery: "oauth" }, scopes: ["api.read"] }] }, /Valet's own address/],
    ["providers and nobody to confirm them", { providers: [{ issuer: "https://provider.acme.test", name: "Acme", keys: { discovery: "oidc" } }] }, /no identity was added in extend/],
  ])("will not start with %s", (_name, over, message) => {
    expect(() => start(file(over))).toThrow(message);
  });

  it("will not start with an address that is missing, not a URL, or carries a path", () => {
    expect(() => start(file(), { ...env(), VALET_ISSUER: undefined })).toThrow(/VALET_ISSUER is not set/);
    expect(() => start(file(), { ...env(), VALET_ISSUER: "valet.acme.test" })).toThrow(/VALET_ISSUER must be a full URL/);
    expect(() => start(file(), { ...env(), VALET_ISSUER: "https://valet.acme.test/v1" })).toThrow(/only scheme, host and port/);
    expect(() => start(file(), { ...env(), VALET_ISSUER: "http://valet.acme.test" })).toThrow(/issuer must be an https URL/);
  });

  it("will not start when extend forgets to return the configuration", () => {
    expect(() => start(file(), env(), (() => undefined) as never)).toThrow(/extend must return the configuration/);
  });

  it("refuses the first request, and logs why, when the table does not exist", async () => {
    const lines: string[] = [];
    const original = console.error;
    console.error = (line: string) => void lines.push(line);
    try {
      const handler = start(file(), { ...env(), TABLE_NAME: "no-such-table" });
      const result = await handler(firstRequest);
      expect(result.statusCode).toBe(503);
    } finally {
      console.error = original;
    }
    expect(lines.join("\n")).toMatch(/self-check failed. storage does not behave as Valet needs/);
  });

  it("refuses the first request when a key ID is wrong", async () => {
    const lines: string[] = [];
    const original = console.error;
    console.error = (line: string) => void lines.push(line);
    try {
      const swapped = { ...env(), SIGNING_KEY_ID: kms.encryptionKeyId, ENCRYPTION_KEY_ID: kms.signingKeyId };
      expect((await start(file(), swapped)(firstRequest)).statusCode).toBe(503);
    } finally {
      console.error = original;
    }
    expect(lines.join("\n")).toMatch(/self-check failed. keys cannot sign a pass/);
  });

  it("serves once everything checks out against the table and the keys", async () => {
    const result = await start(file())(firstRequest);
    expect(result.statusCode).toBe(200);
    expect(kms.calls).toEqual(expect.arrayContaining(["Sign", "GetPublicKey", "Encrypt", "Decrypt"]));
  });
});

describe("AWS adapters given the wrong options", () => {
  it("refuse them when they are made", () => {
    const table = dynamo.table;
    expect(() => dynamoStorage({ client: dynamo.client } as never)).toThrow(/dynamoStorage\.table must be text/);
    expect(() => dynamoStorage({ table } as never)).toThrow(/dynamoStorage\.client must be an object/);
    expect(() => dynamoStorage({ client: dynamo.client, table, tableName: "x" } as never)).toThrow(/tableName is not a setting/);
    const ids = { signingKeyId: kms.signingKeyId, encryptionKeyId: kms.encryptionKeyId };
    expect(() => kmsKeys({ ...ids, client: undefined } as never)).toThrow(/kmsKeys\.client must be an object/);
    expect(() => kmsKeys({ client: kms.client, encryptionKeyId: "k" } as never)).toThrow(/kmsKeys\.signingKeyId must be text/);
    expect(() => kmsKeys({ client: kms.client, signingKeyId: "same", encryptionKeyId: "same" })).toThrow(/are the same key/);
    expect(() => kmsKeys({ client: kms.client, ...ids, cacheSeconds: NaN })).toThrow(/cacheSeconds must be 0 or a positive number/);
    expect(() => kmsKeys({ client: kms.client, ...ids, retiredSigningKeyIds: [kms.signingKeyId] })).toThrow(/includes the signing key itself/);
  });
});
