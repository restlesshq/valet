import type { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { sha256Base64url } from "../encoding.js";
import { ALICE, Clock, ISSUER, body, setup, testIdentity } from "../testing/harness.js";
import { startPostgres } from "../testing/postgres.js";
import { storageContract } from "../testing/storageContract.js";
import { makeTestAgent, serveAgents } from "../testing/testAgent.js";
import { createPostgresTable, deleteExpiredPostgresRows, postgresStorage, type PostgresPool, type PostgresStorageOptions } from "./index.js";

let postgres: Awaited<ReturnType<typeof startPostgres>>;
let pool: Pool;
const at = (seconds: number) => new Date(Date.parse("2026-12-19T12:00:00Z") + seconds * 1000);

beforeAll(async () => {
  postgres = await startPostgres();
  pool = postgres.pool();
  await createPostgresTable({ pool, table: "contract" });
}, 120_000);
afterAll(() => postgres?.stop());

const make = (table: string, over: Partial<PostgresStorageOptions> = {}) => postgresStorage({ pool, table, ...over });
/** A table of its own, so one test's clock never clears up after another's. */
async function fresh(table: string): Promise<string> {
  await createPostgresTable({ pool, table });
  return table;
}
const rows = async (sql: string, values: unknown[] = []) => (await pool.query(sql, values)).rows;

storageContract("postgresStorage", async () => {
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

/** A pool whose first statement that `matches` goes through `step`, to act out a failure. */
function interrupted(matches: (sql: string) => boolean, step: () => Promise<never>): PostgresPool {
  let pending = true;
  return {
    connect: () => pool.connect(),
    query(sql, values) {
      if (!pending || !matches(sql)) return pool.query(sql, values);
      pending = false;
      return step();
    },
  };
}
const refused = (code: string) => async () => {
  throw Object.assign(new Error("refused"), { code });
};

describe("postgresStorage, scopes", () => {
  it("shows one scope nothing of another's, and lets it take or change nothing", async () => {
    const table = await fresh("scopes");
    const [a, b, none] = [make(table, { scope: "a" }), make(table, { scope: "b" }), make(table)];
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
      // A cap is counted within the scope, so one customer's agents never fill another's.
      expect(await other.agents.admit("acme", "agent-2", at(0), 1)).toBe(true);
      expect(await other.counters.read("same")).toBe(0);
      expect(await other.counters.increment("same", at(1e9))).toBe(1);
    }
    expect(await a.grants.takeCode("same")).toEqual(code("same"));
    expect((await a.credentials.find("p1"))?.sealed).toBe("secret-of-a");
    expect(await a.counters.read("same")).toBe(2);
    expect(await a.agents.count("acme")).toBe(1);
  });

  it("cannot be talked into another scope, or into SQL, by what a scope or key is made of", async () => {
    const table = await fresh("spelling");
    const plain = make(table, { scope: "a" });
    await plain.grants.createCode(code("x"));
    await plain.registrations.create(registration("r"));
    const odd = ['a","code', '["a"', "a ", "A", "a.b", "a%", "_", "a' OR '1'='1", `a"; DROP TABLE "spelling"; --`, "a\\", "$1", "\u00e4"];
    for (const scope of odd) {
      const storage = make(table, { scope });
      expect(await storage.grants.findCode("x")).toBeNull();
      expect(await storage.registrations.findByClaimToken("claim")).toBeNull();
      expect(await storage.counters.increment("total", at(1e9))).toBe(1);
      expect(await storage.counters.increment("total", at(1e9))).toBe(2);
    }
    // What a caller sends is only ever a value, never part of a statement.
    for (const key of ["x' OR '1'='1", "x'; DROP TABLE \"spelling\"; --", "%", "x\u0000", "\ud800", "k".repeat(100_000), { $ne: "" } as never]) {
      expect(await plain.grants.findCode(key)).toBeNull();
      expect(await plain.grants.takeCode(key)).toBeNull();
      expect(await plain.registrations.findByClaimToken(key)).toBeNull();
      expect(await plain.registrations.findByProvider(key, key)).toBeNull();
      expect(await plain.credentials.find(key)).toBeNull();
      expect(await plain.agents.admit(key, key, at(0), 1)).toBe(true);
      expect(await plain.agents.admit(key, `${key}2`, at(0), 1)).toBe(false);
      expect(await plain.counters.increment(key, at(1e9))).toBe(1);
    }
    // Two keys that differ only in a character PostgreSQL could not keep are still two keys.
    expect(await plain.counters.increment("x\u0000", at(1e9))).toBe(2);
    expect(await plain.counters.increment("x", at(1e9))).toBe(1);

    const held = (await rows(`SELECT DISTINCT scope FROM "spelling"`)).map((row) => row.scope);
    expect(held.sort()).toEqual(["a", ...odd].sort());
    expect(await plain.grants.findCode("x")).toEqual(code("x"));
  });

  it("deletes everything under one scope by its column, and nothing else", async () => {
    const table = await fresh("deleting");
    for (const scope of ["gone", "kept"]) {
      const storage = make(table, { scope });
      await storage.grants.createCode(code("x"));
      await storage.registrations.create(registration("r"));
      await storage.credentials.save({ issuer: ISSUER, owner: "p", sealed: "s", hint: "1", updatedAt: at(0) });
      await storage.agents.admit("acme", "agent-1", at(0));
      await storage.counters.increment("c", at(1e9));
    }
    await pool.query(`DELETE FROM "deleting" WHERE scope = $1`, ["gone"]);
    expect(await rows(`SELECT scope, count(*)::int AS total FROM "deleting" GROUP BY scope`)).toEqual([{ scope: "kept", total: 5 }]);
  });
});

describe("postgresStorage, on its own", () => {
  const race = async (table: string, pools: Pool[], rounds: number, crowd: number) => {
    const servers = pools.map((each) => postgresStorage({ pool: each, table }));
    for (let round = 0; round < rounds; round++) {
      await servers[0]!.grants.createCode(code(`c${round}`));
      const callers = Array.from({ length: crowd }, (_, i) => servers[i % servers.length]!);
      const taken = await Promise.all(callers.map((s) => s.grants.takeCode(`c${round}`)));
      expect(taken.filter(Boolean)).toHaveLength(1);
      const totals = await Promise.all(callers.map((s) => s.counters.increment(`n${round}`, at(1e9))));
      expect(totals.sort((x, y) => x - y)).toEqual(callers.map((_, i) => i + 1));
      // Mixed crowds: the same few agents, many times over, against a cap.
      const admitted = await Promise.all(callers.map((s, i) => s.agents.admit(`p${round}`, `agent-${i % 6}`, at(0), 3)));
      const known = await Promise.all(Array.from({ length: 6 }, (_, i) => servers[0]!.agents.find(`p${round}`, `agent-${i}`)));
      expect(known.filter(Boolean)).toHaveLength(3);
      expect(await servers[0]!.agents.count(`p${round}`)).toBe(3);
      // Every request for an agent that got in was let in, and no other was.
      callers.forEach((_, i) => expect(admitted[i]).toBe(known[i % 6] !== null));
    }
  };

  it("hands one code to one of many, counts every one of them, and holds the cap, across separate connections", async () => {
    const table = await fresh("racing");
    const pools = Array.from({ length: 4 }, () => postgres.pool({ max: 6 }));
    await race(table, pools, 10, 24);
    // Each pool had several connections of its own open, each a separate session to PostgreSQL.
    expect(pools.every((each) => each.totalCount > 1)).toBe(true);

    // Nothing but new agents, far more than the places.
    const servers = pools.map((each) => postgresStorage({ pool: each, table }));
    const admitted = await Promise.all(Array.from({ length: 60 }, (_, i) => servers[i % 4]!.agents.admit("crowd", `agent-${i}`, at(0), 5)));
    expect(admitted.filter(Boolean)).toHaveLength(5);
    expect(await servers[0]!.agents.count("crowd")).toBe(5);
  });

  it("does the same where the database's own default is stricter than READ COMMITTED", async () => {
    const table = await fresh("strict");
    for (const level of ["repeatable read", "serializable"]) {
      const pools = Array.from({ length: 3 }, () => postgres.pool({ max: 3, options: `-c default_transaction_isolation=${level.replace(" ", "\\ ")}` }));
      expect(await pools[0]!.query("SHOW transaction_isolation")).toMatchObject({ rows: [{ transaction_isolation: level }] });
      await pool.query(`DELETE FROM "strict"`);
      await race(table, pools, 3, 8);
    }
  });

  it("tries a statement again when PostgreSQL refused it for another's sake, and passes on any other failure", async () => {
    const table = await fresh("refusing");
    const failing = (statement: string, sqlState: string) => postgresStorage({ pool: interrupted((sql) => sql.startsWith(statement), refused(sqlState)), table });
    expect(await failing("INSERT", "40001").counters.increment("c", at(1e9))).toBe(1);
    await failing("INSERT", "40P01").grants.createCode(code("x"));
    expect(await failing("DELETE", "40001").grants.takeCode("x")).toEqual(code("x"));
    // A counter that could not be written must not look like a first use.
    await expect(failing("INSERT", "53300").counters.increment("c", at(1e9))).rejects.toThrow("refused");
    await expect(failing("INSERT", "53300").grants.createCode(code("y"))).rejects.toThrow("refused");
    await expect(failing("INSERT", "53300").registrations.create(registration("r"))).rejects.toThrow("refused");
    await expect(failing("DELETE", "53300").grants.takeCode("x")).rejects.toThrow("refused");
  });

  it("lets nobody in when the cap could not be checked, and gives the connection back with nothing held", async () => {
    const table = await fresh("halfway");
    const one = postgres.pool({ max: 1 });
    // The statement that counts and adds fails, after the lock was taken.
    const failing: PostgresPool = {
      query: (sql, values) => one.query(sql, values),
      async connect() {
        const client = await one.connect();
        return {
          query: (sql, values) => (sql.trimStart().startsWith("INSERT") ? refused("53300")() : client.query(sql, values)),
          release: (error) => client.release(error),
        };
      },
    };
    await expect(postgresStorage({ pool: failing, table }).agents.admit("acme", "agent-1", at(0), 1)).rejects.toThrow("refused");
    expect(await rows(`SELECT 1 FROM pg_locks WHERE locktype = 'advisory'`)).toEqual([]);
    expect(one.totalCount - one.idleCount).toBe(0);

    const storage = postgresStorage({ pool: one, table });
    expect(await storage.agents.count("acme")).toBe(0);
    expect(await storage.agents.admit("acme", "agent-2", at(0), 1)).toBe(true);
    expect(await storage.agents.admit("acme", "agent-1", at(0), 1)).toBe(false);
  });

  it("makes its table once however often it is asked, and uses its indexes to find a registration by a secret", async () => {
    await Promise.all(Array.from({ length: 6 }, () => createPostgresTable({ pool: postgres.pool({ max: 1 }), table: "indexes" })));
    await createPostgresTable({ pool, table: "indexes" });
    await make("indexes", { scope: "a" }).registrations.create(registration("r"));
    expect(await make("indexes", { scope: "a" }).registrations.findByProvider("https://provider.example", "u1")).not.toBeNull();
    const client = await pool.connect();
    try {
      // On a table this small PostgreSQL would read it all, so that is ruled out for the question.
      await client.query("BEGIN");
      await client.query("SET LOCAL enable_seqscan = off");
      for (const secret of ["claim", "attempt", "provider"]) {
        const plan = await client.query(`EXPLAIN SELECT data FROM "indexes" WHERE scope = 'a' AND ${secret} = 'x' LIMIT 1`);
        expect(JSON.stringify(plan.rows)).toContain(`indexes_${secret}`);
      }
      const sweep = await client.query(`EXPLAIN DELETE FROM "indexes" WHERE expires <= 2 AND (kind = 'counter' OR expires <= 1)`);
      expect(JSON.stringify(sweep.rows)).toContain("indexes_expires");
    } finally {
      await client.query("ROLLBACK");
      client.release();
    }
  });

  it("keeps a table in the schema it was named with, under exactly the name it was given", async () => {
    await pool.query(`CREATE SCHEMA "Auth"`);
    await createPostgresTable({ pool, table: "Auth.Valet_1" });
    const storage = make("Auth.Valet_1");
    expect(await storage.counters.increment("c", at(1e9))).toBe(1);
    expect(await storage.agents.admit("acme", "agent-1", at(0), 1)).toBe(true);
    const made = await rows(`SELECT schemaname, tablename, indexname FROM pg_indexes WHERE tablename = 'Valet_1' ORDER BY indexname`);
    expect(made.map((row) => `${row.schemaname}.${row.indexname}`)).toEqual([
      "Auth.Valet_1_attempt",
      "Auth.Valet_1_claim",
      "Auth.Valet_1_expires",
      "Auth.Valet_1_person",
      "Auth.Valet_1_pkey",
      "Auth.Valet_1_provider",
    ]);
  });

  it("says which setting is wrong", async () => {
    expect(() => postgresStorage({ pool } as never)).toThrow(/postgresStorage\.table must be text/);
    expect(() => postgresStorage({ table: "valet" } as never)).toThrow(/postgresStorage\.pool must be an object/);
    expect(() => postgresStorage({ pool: { query() {} }, table: "valet" } as never)).toThrow(/postgresStorage\.pool\.connect must be a function.*Pass a Pool from the pg package/);
    // Left empty by mistake, it would put every customer in the same place.
    expect(() => make("valet", { scope: "" })).toThrow(/postgresStorage\.scope must be text/);
    expect(() => make("valet", { scope: "a\u0000" })).toThrow(/postgresStorage\.scope must not contain a NUL/);
    expect(() => make("valet", { scope: "a\ud800" })).toThrow(/postgresStorage\.scope must not contain/);
    expect(() => make("valet", { scope: "\ud83d\ude00" })).not.toThrow();
    expect(() => postgresStorage({ pool, table: "valet", scopes: "a" } as never)).toThrow(/scopes is not a setting. Did you mean scope/);
    expect(() => make("valet", { platforms: [{ id: "a" }] as never })).toThrow(/platform "a"/);
    // A table name is the one thing written into a statement, so it is held to a few safe characters.
    const unsafe = ['valet"; DROP TABLE contract; --', "valet; DROP TABLE contract", "va let", 'va"let', "1valet", "a.b.c", "a.", ".a", "valet\u0000", "v\u00e4let", "v".repeat(49), "$1"];
    for (const table of unsafe) {
      expect(() => make(table)).toThrow(/postgresStorage\.table must be a table name/);
      await expect(createPostgresTable({ pool, table })).rejects.toThrow(/createPostgresTable\.table must be a table name/);
      await expect(deleteExpiredPostgresRows({ pool, table })).rejects.toThrow(/deleteExpiredPostgresRows\.table must be a table name/);
    }
    await expect(createPostgresTable({ pool, table: "valet", scope: "a" } as never)).rejects.toThrow(/createPostgresTable\.scope is not a setting/);
    await expect(deleteExpiredPostgresRows({ table: "valet" } as never)).rejects.toThrow(/deleteExpiredPostgresRows\.pool must be an object/);
    expect(await rows(`SELECT count(*)::int AS total FROM "contract"`)).toHaveLength(1);

    // A table nobody made is PostgreSQL's to report, and it names it.
    await expect(make("never_made").counters.increment("c", at(1e9))).rejects.toThrow(/"never_made" does not exist/);
    // One connection cannot hold a lock while the count is made on another.
    const single = { query: pool.query.bind(pool), connect: async () => undefined } as never;
    await expect(postgresStorage({ pool: single, table: "contract" }).agents.admit(crypto.randomUUID(), "agent-1", at(0), 1)).rejects.toThrow(
      /postgresStorage\.pool must be a Pool from the pg package/,
    );
  });
});

describe("postgresStorage, clearing up", () => {
  const credential = { issuer: ISSUER, owner: "p1", sealed: "s", hint: "1", updatedAt: at(-1e6) };
  const kinds = async (table: string) => (await rows(`SELECT kind FROM "${table}" ORDER BY kind`)).map((row) => row.kind);

  it("removes what expired when asked: counters at once, the rest an hour late, and never what has no end", async () => {
    const table = await fresh("expiry");
    const clock = new Clock();
    const storage = make(table, { now: clock.now, scope: "a" });
    await storage.grants.createCode(code("old"));
    await storage.grants.createRefreshToken({ ...code("kept"), tokenHash: "kept", expiresAt: at(30 * 24 * 3600) });
    await storage.registrations.create({ ...registration("unclaimed"), expiresAt: at(60) });
    await storage.registrations.create({ ...registration("claimed"), expiresAt: at(60), claimedBy: { id: "p1", email: "alice@example.com" } });
    await storage.credentials.save(credential);
    await storage.agents.admit("acme", "agent-1", at(-1e6));
    await storage.counters.increment("c", at(60));

    expect(await deleteExpiredPostgresRows({ pool, table, now: clock.now })).toBe(0);
    clock.advance(61);
    // Expired, and not yet removed: the counter reads as nothing, and the code is still there for
    // the code that reads it to refuse by its date.
    expect(await storage.counters.read("c")).toBe(0);
    expect((await storage.grants.findCode("old"))?.expiresAt).toEqual(at(60));
    expect(await deleteExpiredPostgresRows({ pool, table, now: clock.now })).toBe(1);
    expect(await kinds(table)).toEqual(["agent", "code", "credential", "refresh", "registration", "registration"]);

    clock.advance(3600);
    expect(await deleteExpiredPostgresRows({ pool, table, now: clock.now })).toBe(2);
    expect(await deleteExpiredPostgresRows({ pool, table, now: clock.now })).toBe(0);
    expect(await kinds(table)).toEqual(["agent", "credential", "refresh", "registration"]);
    expect(await storage.registrations.find("claimed")).not.toBeNull();
    expect(await storage.grants.findRefreshToken("kept")).not.toBeNull();
  });

  it("goes by today's clock when it is given none", async () => {
    const table = await fresh("today");
    const storage = make(table);
    const from = (seconds: number) => new Date(Date.now() + seconds * 1000);
    await storage.grants.createCode({ ...code("old"), expiresAt: from(-3700) });
    await storage.grants.createCode({ ...code("just-expired"), expiresAt: from(-60) });
    await storage.grants.createCode({ ...code("live"), expiresAt: from(60) });
    expect(await deleteExpiredPostgresRows({ pool, table })).toBe(1);
    expect(await storage.grants.findCode("just-expired")).not.toBeNull();
    expect(await storage.grants.findCode("live")).not.toBeNull();
  });

  it("removes them as it writes, every ten minutes at most, whichever Valet on the pool is writing", async () => {
    const table = await fresh("sweeping");
    const clock = new Clock();
    // Its own pool, so the first write below is the first this process makes through it.
    const own = postgres.pool();
    const storage = () => postgresStorage({ pool: own, table, now: clock.now, scope: crypto.randomUUID() });
    await storage().grants.createCode(code("old"));
    await storage().counters.increment("old", at(60));
    clock.advance(5 * 60);
    await storage().counters.increment("fresh", at(1e9));
    expect(await kinds(table)).toEqual(["code", "counter", "counter"]);

    clock.advance(2 * 3600);
    await storage().grants.createRefreshToken({ ...code("new"), tokenHash: "new", expiresAt: at(30 * 24 * 3600) });
    expect(await kinds(table)).toEqual(["counter", "refresh"]);
  });

  it("does not fail a write because the clearing up failed", async () => {
    const table = await fresh("untidy");
    const failing = interrupted((sql) => sql.startsWith("DELETE"), refused("57014"));
    const storage = postgresStorage({ pool: failing, table });
    await storage.grants.createCode(code("x"));
    expect(await storage.grants.takeCode("x")).toEqual(code("x"));
  });
});

describe("Valet on postgresStorage", () => {
  const VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

  it("signs an agent in across two servers, ends it on both, and never honors it in another scope", async () => {
    const table = await fresh("valet");
    const clock = new Clock();
    const agent = await makeTestAgent({ audience: ISSUER, now: () => clock.seconds() });
    const server = (scope: string) =>
      setup({
        // Two servers do not share a pool.
        storage: postgresStorage({ pool: postgres.pool(), table, scope, now: clock.now }),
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

    await one.valet.signOut({ person: ALICE.id });
    expect(await two.valet.verifyAccessToken(second.access_token)).toBeNull();
    expect((await refresh(two, (await body(third)).refresh_token)).status).toBe(400);
    expect([...one.errors, ...two.errors, ...stranger.errors]).toEqual([]);
    // The pool is the caller's. Valet left it open.
    expect(pool.ended).toBe(false);
  });
});
