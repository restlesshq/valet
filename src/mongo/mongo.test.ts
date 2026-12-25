import { MongoClient, type Db } from "mongodb";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { sha256Base64url } from "../encoding.js";
import { ALICE, Clock, ISSUER, body, setup, testIdentity } from "../testing/harness.js";
import { startMongo } from "../testing/mongo.js";
import { storageContract } from "../testing/storageContract.js";
import { makeTestAgent, serveAgents } from "../testing/testAgent.js";
import { createMongoIndexes, mongoStorage, type MongoStorageOptions } from "./index.js";

let mongo: Awaited<ReturnType<typeof startMongo>>;
const collection = "valet";
const at = (seconds: number) => new Date(Date.parse("2026-12-19T12:00:00Z") + seconds * 1000);

beforeAll(async () => {
  mongo = await startMongo();
  await createMongoIndexes({ db: mongo.client.db("contract"), collection });
}, 120_000);
afterAll(() => mongo?.stop());

const make = (db: string, over: Partial<MongoStorageOptions> = {}) =>
  mongoStorage({ db: mongo.client.db(db), collection, ...over });

storageContract("mongoStorage", async () => {
  const clock = new Clock();
  return { storage: make("contract", { now: clock.now }), advance: (seconds) => clock.advance(seconds) };
});

const code = (codeHash: string) => ({
  codeHash,
  issuer: ISSUER,
  family: "f1",
  generation: { person: 0, client: 0 },
  clientId: "https://agent.example/agent.json",
  person: { id: "p1" },
  scopes: ["api.read"],
  redirectUri: "https://agent.example/cb",
  codeChallenge: "c",
  expiresAt: at(60),
});
const registration = (id: string) => ({
  id,
  issuer: ISSUER,
  version: 0,
  kind: "identity_assertion" as const,
  createdAt: at(0),
  epoch: 0,
  scopes: [],
  claimTokenHash: "claim",
  attempt: { id: "a", tokenHash: "attempt", codeHash: "h", expiresAt: at(60) },
  provider: { issuer: "https://provider.example", subject: "u1" },
});

/** A database whose first call to `method` goes through `step`, to act out a race or a failure. */
function interrupted(db: Db, method: string, step: (call: () => Promise<unknown>) => Promise<unknown>): Db {
  let pending = true;
  const wrap = (col: object) =>
    new Proxy(col, {
      get(target, name) {
        const value = Reflect.get(target, name, target);
        if (typeof value !== "function") return value;
        return (...args: unknown[]) => {
          const call = () => value.apply(target, args);
          if (name !== method || !pending) return call();
          pending = false;
          return step(call);
        };
      },
    });
  return { collection: (...args: Parameters<Db["collection"]>) => wrap(db.collection(...args)) } as never;
}

describe("mongoStorage, scopes", () => {
  it("shows one scope nothing of another's, and lets it take or change nothing", async () => {
    const [a, b, none] = [make("scopes", { scope: "a" }), make("scopes", { scope: "b" }), make("scopes")];
    await a.grants.createCode(code("same"));
    await a.grants.createRefreshToken({ ...code("same"), tokenHash: "same" });
    await a.registrations.create(registration("same"));
    await a.credentials.save({ issuer: ISSUER, owner: "p1", sealed: "secret-of-a", hint: "1", updatedAt: at(0) });
    await a.agents.admit("acme", "agent-1", at(0));
    await a.counters.increment("same", at(1e9));
    await a.counters.increment("same", at(1e9));

    for (const other of [b, none]) {
      expect(await other.grants.findCode("same")).toBeNull();
      expect(await other.grants.takeCode("same")).toBeNull();
      expect(await other.grants.takeRefreshToken("same")).toBeNull();
      expect(await other.grants.listRefreshTokens("p1")).toEqual([]);
      expect(await other.registrations.find("same")).toBeNull();
      expect(await other.registrations.findByClaimToken("claim")).toBeNull();
      expect(await other.registrations.findByAttemptToken("attempt")).toBeNull();
      expect(await other.registrations.findByProvider("https://provider.example", "u1")).toBeNull();
      await expect(other.registrations.save(registration("same"))).rejects.toThrow();
      expect(await other.credentials.find("p1")).toBeNull();
      await other.credentials.delete("p1");
      expect(await other.agents.find("acme", "agent-1")).toBeNull();
      expect(await other.agents.count("acme")).toBe(0);
      expect(await other.counters.read("same")).toBe(0);
      expect(await other.counters.increment("same", at(1e9))).toBe(1);
    }
    expect(await a.grants.takeCode("same")).toEqual(code("same"));
    expect((await a.grants.listRefreshTokens("p1")).map((token) => token.tokenHash)).toEqual(["same"]);
    expect((await a.credentials.find("p1"))?.sealed).toBe("secret-of-a");
    expect(await a.counters.read("same")).toBe(2);
  });

  it("cannot be talked into another scope by what a scope or key is made of", async () => {
    const plain = make("spelling", { scope: "a" });
    await plain.grants.createCode(code("x"));
    for (const scope of ['a","code', '["a"', "a ", "A", "$scope", "a.b", "a\u0000"]) {
      const odd = make("spelling", { scope });
      expect(await odd.grants.findCode("x")).toBeNull();
      expect(await odd.counters.increment("$total", at(1e9))).toBe(1);
      expect(await odd.counters.increment("$total", at(1e9))).toBe(2);
      // What a caller sends is only ever a value, never a query.
      expect(await odd.grants.findCode({ $ne: "" } as never)).toBeNull();
      expect(await odd.registrations.findByClaimToken({ $ne: "" } as never)).toBeNull();
    }
    const held = await mongo.client.db("spelling").collection(collection).distinct("scope");
    expect(held).toContain("$scope");
  });

  it("lists no token of another scope, whatever the scope or the person's ID is made of", async () => {
    const plain = make("listing", { scope: "a" });
    await plain.grants.createRefreshToken({ ...code("t"), tokenHash: "t" });
    for (const scope of ['a","person', '["a"', "a ", "A", "$scope", "a\u0000"]) {
      expect(await make("listing", { scope }).grants.listRefreshTokens("p1")).toEqual([]);
    }
    const none = make("listing");
    for (const person of ['a","person","p1', '["a","person","p1"]', "$person", ".*", "p1 "]) {
      expect(await none.grants.listRefreshTokens(person)).toEqual([]);
      expect(await plain.grants.listRefreshTokens(person)).toEqual([]);
    }
    // A query, where an ID was expected, matches nothing. It is never handed to the database as one.
    expect(await plain.grants.listRefreshTokens({ $ne: "" } as never)).toEqual([]);
    expect(await plain.grants.listRefreshTokens({ $regex: ".*" } as never)).toEqual([]);
    expect(await plain.grants.listRefreshTokens("p1")).toHaveLength(1);
  });

  it("deletes everything under one scope by its field, and nothing else", async () => {
    for (const scope of ["gone", "kept"]) {
      const storage = make("deleting", { scope });
      await storage.grants.createCode(code("x"));
      await storage.registrations.create(registration("r"));
      await storage.credentials.save({ issuer: ISSUER, owner: "p", sealed: "s", hint: "1", updatedAt: at(0) });
      await storage.agents.admit("acme", "agent-1", at(0));
      await storage.counters.increment("c", at(1e9));
    }
    const col = mongo.client.db("deleting").collection(collection);
    await col.deleteMany({ scope: "gone" });
    expect(await col.distinct("scope")).toEqual(["kept"]);
    expect(await col.countDocuments()).toBe(6);
  });
});

describe("mongoStorage, on its own", () => {
  it("hands one code to one of many, and counts every one of them, across separate connections", async () => {
    const clients = await Promise.all(Array.from({ length: 4 }, () => new MongoClient(mongo.uri).connect()));
    try {
      const servers = clients.map((client) => mongoStorage({ db: client.db("racing"), collection }));
      for (let round = 0; round < 10; round++) {
        await servers[0]!.grants.createCode(code(`c${round}`));
        const callers = Array.from({ length: 24 }, (_, i) => servers[i % 4]!);
        const taken = await Promise.all(callers.map((s) => s.grants.takeCode(`c${round}`)));
        expect(taken.filter(Boolean)).toHaveLength(1);
        const totals = await Promise.all(callers.map((s) => s.counters.increment(`n${round}`, at(1e9))));
        expect(totals.sort((x, y) => x - y)).toEqual(callers.map((_, i) => i + 1));
        // Mixed crowds: the same few agents, many times over, against a cap.
        const admitted = await Promise.all(callers.map((s, i) => s.agents.admit(`p${round}`, `agent-${i % 6}`, at(0), 3)));
        const known = await Promise.all(Array.from({ length: 6 }, (_, i) => servers[0]!.agents.find(`p${round}`, `agent-${i}`)));
        expect(known.filter(Boolean).length).toBeLessThanOrEqual(3);
        expect(await servers[0]!.agents.count(`p${round}`)).toBe(known.filter(Boolean).length);
        callers.forEach((_, i) => admitted[i] && expect(known[i % 6]).not.toBeNull());
      }
      const left = await clients[0]!.db("racing").collection(collection).find({ "joining.0": { $exists: true } }).toArray();
      expect(left).toEqual([]);
    } finally {
      await Promise.all(clients.map((client) => client.close()));
    }
  });

  it("finishes letting an agent in when a server stopped halfway, and counts it once", async () => {
    const storage = make("halfway");
    const col = mongo.client.db("halfway").collection<{ _id: string }>(collection);
    await storage.agents.admit("acme", "agent-1", at(0), 1);
    // As it was left between taking the place and adding the agent.
    const agent = (await col.findOne({ place: { $exists: true } }))!;
    await col.deleteOne({ _id: agent._id });
    await col.updateOne({ total: 1 }, { $push: { joining: { agent: agent._id, place: "p" } } } as never);

    expect(await storage.agents.admit("acme", "agent-2", at(0), 1)).toBe(false);
    expect(await storage.agents.admit("acme", "agent-1", at(5), 1)).toBe(true);
    expect(await storage.agents.count("acme")).toBe(1);
    expect((await storage.agents.find("acme", "agent-1"))?.firstSeenAt).toEqual(at(5));

    // The same with room to spare, where taking a second place would be easy.
    await col.deleteOne({ _id: agent._id });
    await col.updateOne({ total: 1 }, { $push: { joining: { agent: agent._id, place: "q" } } } as never);
    expect(await storage.agents.admit("acme", "agent-1", at(9))).toBe(true);
    expect(await storage.agents.count("acme")).toBe(1);
    expect(await col.countDocuments({ "joining.0": { $exists: true } })).toBe(0);
  });

  it("settles a place a stopped server left, when the agent it was for never comes back", async () => {
    const storage = make("abandoned");
    const col = mongo.client.db("abandoned").collection<{ _id: string }>(collection);
    await storage.agents.admit("acme", "agent-1", at(0), 2);
    // As it was left between taking the place and adding the agent.
    const agent = (await col.findOne({ place: { $exists: true } }))!;
    await col.deleteOne({ _id: agent._id });
    await col.updateOne({ total: 1 }, { $push: { joining: { agent: agent._id, place: "p", at: at(0) } } } as never);

    // A moment later it may only be slow, so it is left alone.
    expect(await storage.agents.admit("acme", "agent-2", at(30), 2)).toBe(true);
    expect(await storage.agents.find("acme", "agent-1")).toBeNull();
    expect(await col.countDocuments({ "joining.0": { $exists: true } })).toBe(1);

    // Later, any new agent's request settles it, let in or not. The count never moved: the place was taken.
    expect(await storage.agents.admit("acme", "agent-3", at(120), 2)).toBe(false);
    expect((await storage.agents.find("acme", "agent-1"))?.firstSeenAt).toEqual(at(0));
    expect(await storage.agents.count("acme")).toBe(2);
    expect(await col.countDocuments({ "joining.0": { $exists: true } })).toBe(0);
    expect(await storage.agents.admit("acme", "agent-1", at(130), 2)).toBe(true);
    expect(await storage.agents.count("acme")).toBe(2);
  });

  it("gives a place back when the agent got in on another request a moment before", async () => {
    const quick = make("overtaken");
    // This one looks for the agent and finds nothing. Then the other request lets it in, start to finish.
    const slow = mongoStorage({
      db: interrupted(mongo.client.db("overtaken"), "updateOne", async (write) => {
        const result = await write();
        await quick.agents.admit("acme", "agent-1", at(0));
        return result;
      }),
      collection,
    });
    expect(await slow.agents.admit("acme", "agent-1", at(1))).toBe(true);
    expect(await quick.agents.count("acme")).toBe(1);
  });

  it("tries again when two first writes of one document collide, and passes on any other failure", async () => {
    const failing = (method: string, code: number) =>
      mongoStorage({
        db: interrupted(mongo.client.db("colliding"), method, async () => {
          throw Object.assign(new Error("refused"), { code });
        }),
        collection,
      });
    expect(await failing("findOneAndUpdate", 11000).counters.increment("c", at(1e9))).toBe(1);
    await failing("replaceOne", 11000).grants.createCode(code("x"));
    expect(await make("colliding").grants.findCode("x")).toEqual(code("x"));
    // A counter that could not be written must not look like a first use.
    await expect(failing("findOneAndUpdate", 91).counters.increment("c", at(1e9))).rejects.toThrow("refused");
    await expect(failing("replaceOne", 91).grants.createCode(code("y"))).rejects.toThrow("refused");
    await expect(failing("insertOne", 91).registrations.create(registration("r"))).rejects.toThrow("refused");
  });

  it("reads from the primary and waits for a majority, whatever the client was made with", async () => {
    const client = new MongoClient(mongo.uri, { readPreference: "secondaryPreferred", writeConcern: { w: 0 }, monitorCommands: true });
    const sent: Record<string, unknown>[] = [];
    client.on("commandStarted", (event) => sent.push(event.command as Record<string, unknown>));
    try {
      const storage = mongoStorage({ db: client.db("concerns"), collection });
      await storage.grants.createCode(code("x"));
      await storage.grants.findCode("x");
      await storage.grants.takeCode("x");
      await storage.counters.increment("c", at(1e9));
      await storage.registrations.create(registration("r"));
      await storage.registrations.save(registration("r"));
      await storage.credentials.delete("p1");
      const reads = sent.filter((command) => command.find);
      const writes = sent.filter((command) => command.insert || command.update || command.delete || command.findAndModify);
      expect(reads).toHaveLength(1);
      for (const read of reads) expect(JSON.stringify(read.$readPreference ?? {})).not.toContain("secondary");
      expect(writes).toHaveLength(6);
      for (const write of writes) expect(write.writeConcern).toEqual({ w: "majority" });
    } finally {
      await client.close();
    }
  });

  it("uses its indexes to find a registration by a secret", async () => {
    const db = mongo.client.db("indexes");
    await createMongoIndexes({ db, collection });
    await createMongoIndexes({ db, collection });
    await make("indexes").registrations.create(registration("r"));
    const plan = await db.collection(collection).find({ keys: "x" }).explain("queryPlanner");
    expect(JSON.stringify(plan)).toContain("valet_keys");
  });

  it("finds a person's tokens by the same index, with nothing new to create", async () => {
    const db = mongo.client.db("listed");
    await createMongoIndexes({ db, collection });
    const storage = make("listed", { scope: "a" });
    await storage.grants.createRefreshToken({ ...code("t"), tokenHash: "t" });
    const [stored] = await db.collection(collection).find({ keys: { $exists: true } }).toArray();
    // The key names the scope and a digest of the person, never the person's ID as it was given.
    expect(stored!.keys).toHaveLength(1);
    expect(stored!.keys[0]).toMatch(/^\["a","person","[0-9a-f]{64}"\]$/);
    const plan = await db.collection(collection).find({ keys: stored!.keys[0] }).explain("queryPlanner");
    expect(JSON.stringify(plan)).toContain("valet_keys");
    expect((await db.collection(collection).indexes()).map((index) => index.name).sort()).toEqual(["_id_", "valet_expires", "valet_keys", "valet_scope"]);
  });

  it("does not list a token stored by an earlier version until the agent uses it again", async () => {
    const db = mongo.client.db("earlier");
    const storage = make("earlier");
    const token = { ...code("old"), tokenHash: "old" };
    await storage.grants.createRefreshToken(token);
    // As it was written before tokens were listed: the same document, with no key.
    await db.collection(collection).updateMany({}, { $unset: { keys: "" } });
    expect(await storage.grants.listRefreshTokens("p1")).toEqual([]);
    expect(await storage.grants.findRefreshToken("old")).toEqual(token);

    // A use takes the old token and stores the next one, which is written with its key.
    expect(await storage.grants.takeRefreshToken("old")).toEqual(token);
    await storage.grants.createRefreshToken({ ...token, tokenHash: "next" });
    expect((await storage.grants.listRefreshTokens("p1")).map((found) => found.tokenHash)).toEqual(["next"]);
  });

  it("says which setting is wrong", () => {
    const db = mongo.client.db("settings");
    expect(() => mongoStorage({ db } as never)).toThrow(/mongoStorage\.collection must be text/);
    expect(() => mongoStorage({ collection } as never)).toThrow(/mongoStorage\.db must be an object/);
    // Left empty by mistake, it would put every customer in the same place.
    expect(() => mongoStorage({ db, collection, scope: "" })).toThrow(/mongoStorage\.scope must be text/);
    expect(() => mongoStorage({ db, collection, scopes: "a" } as never)).toThrow(/scopes is not a setting. Did you mean scope/);
  });
});

describe("Valet on mongoStorage", () => {
  const VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

  it("signs an agent in across two servers, ends it on both, and never honors it in another scope", async () => {
    const clock = new Clock();
    const agent = await makeTestAgent({ audience: ISSUER, now: () => clock.seconds() });
    const server = (scope: string) =>
      setup({
        storage: make("valet", { scope, now: clock.now }),
        now: clock.now,
        selfCheck: true,
        identity: testIdentity,
        agentFetch: serveAgents(agent),
      });
    const [one, two, stranger] = [server("customer-1"), server("customer-1"), server("customer-2")];

    const form = new URLSearchParams({
      response_type: "code",
      client_id: agent.clientId,
      redirect_uri: agent.redirectUri,
      state: "s",
      code_challenge: await sha256Base64url(VERIFIER),
      code_challenge_method: "S256",
      scope: "api.read",
      action: "allow",
      grant_scope: "api.read",
    });
    const headers = { origin: ISSUER, "sec-fetch-site": "same-origin", "x-test-person": JSON.stringify(ALICE) };
    const approved = await one.valet.handle(new Request(`${ISSUER}/oauth/authorize`, { method: "POST", headers, body: form }));
    const issued = new URL(approved.headers.get("location")!).searchParams.get("code")!;

    const redeem = async (at: typeof one) =>
      at.token({
        grant_type: "authorization_code",
        code: issued,
        redirect_uri: agent.redirectUri,
        code_verifier: VERIFIER,
        ...(await agent.assertion()),
      });
    const refresh = async (at: typeof one, token: string) =>
      at.token({ grant_type: "refresh_token", refresh_token: token, ...(await agent.assertion()) });

    expect((await redeem(stranger)).status).toBe(400);
    const first = await body(await redeem(two));
    expect(await one.valet.verifyAccessToken(first.access_token)).not.toBeNull();
    expect((await refresh(stranger, first.refresh_token)).status).toBe(400);

    const second = await body(await refresh(one, first.refresh_token));
    expect(await two.valet.verifyAccessToken(second.access_token)).not.toBeNull();
    // An assertion is good once, whichever server it is shown to.
    const assertion = await agent.assertion();
    const once = { grant_type: "refresh_token", refresh_token: second.refresh_token, ...assertion };
    const third = await one.token(once);
    expect(third.status).toBe(200);
    expect((await two.token(once)).status).toBe(401);

    // Listed on either server, once however often it was refreshed, and not in the other scope.
    const [connected] = await two.valet.signIns({ person: ALICE.id });
    expect(await one.valet.signIns({ person: ALICE.id })).toEqual([{ ...connected!, clientId: agent.clientId, scopes: ["api.read"] }]);
    expect(await stranger.valet.signIns({ person: ALICE.id })).toEqual([]);
    expect(await stranger.valet.endSignIn({ person: ALICE.id, signIn: connected!.id })).toBe(false);

    await one.valet.signOut({ person: ALICE.id });
    expect(await one.valet.signIns({ person: ALICE.id })).toEqual([]);
    expect(await two.valet.verifyAccessToken(second.access_token)).toBeNull();
    expect((await refresh(two, (await body(third)).refresh_token)).status).toBe(400);
    expect([...one.errors, ...two.errors, ...stranger.errors]).toEqual([]);
  });
});

// Last, because it lets the database remove what has expired by today's clock.
describe("mongoStorage, clearing up", () => {
  it("has the database remove what expired, an hour late, and keep the rest", async () => {
    const db = mongo.client.db("expiry");
    await createMongoIndexes({ db, collection });
    const storage = make("expiry");
    const from = (seconds: number) => new Date(Date.now() + seconds * 1000);
    await storage.grants.createCode({ ...code("old"), expiresAt: from(-3700) });
    await storage.grants.createCode({ ...code("just-expired"), expiresAt: from(-60) });
    await storage.registrations.create({ ...registration("unclaimed"), expiresAt: from(-3700) });
    await storage.registrations.create({
      ...registration("claimed"),
      expiresAt: from(-3700),
      claimedBy: { id: "p1", email: "alice@example.com" },
    });
    await storage.credentials.save({ issuer: ISSUER, owner: "p1", sealed: "s", hint: "1", updatedAt: from(-1e6) });
    await mongo.removeExpired();
    await expect.poll(() => db.collection(collection).countDocuments(), { timeout: 15_000 }).toBe(3);
    expect(await storage.grants.findCode("just-expired")).not.toBeNull();
    expect(await storage.registrations.find("claimed")).not.toBeNull();
    expect(await storage.credentials.find("p1")).not.toBeNull();
  }, 20_000);
});
