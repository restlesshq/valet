import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterAll, describe, expect, it } from "vitest";

import { Clock } from "../testing/harness.js";
import { storageContract } from "../testing/storageContract.js";
import { sqliteStorage } from "./sqliteStorage.js";

const folder = mkdtempSync(join(tmpdir(), "valet-sqlite-"));
afterAll(() => rmSync(folder, { recursive: true, force: true }));
const newFile = () => join(folder, `${crypto.randomUUID()}.db`);

storageContract("sqliteStorage", async () => {
  const clock = new Clock();
  return { storage: sqliteStorage({ file: newFile(), now: clock.now }), advance: (seconds) => clock.advance(seconds) };
});

describe("sqliteStorage", () => {
  const later = (seconds: number) => new Date(Date.parse("2026-12-19T12:00:00Z") + seconds * 1000);
  const refresh = (tokenHash: string, expiresAt: Date) => ({
    tokenHash,
    issuer: "https://valet.example",
    family: "f1",
    generation: { person: 0, client: 0 },
    clientId: "c",
    person: { id: "p1" },
    scopes: ["api.read"],
    expiresAt,
  });

  it("keeps what it was given when the server starts again", async () => {
    const file = newFile();
    const clock = new Clock();
    const first = sqliteStorage({ file, now: clock.now });
    await first.grants.createRefreshToken(refresh("t1", later(3600)));
    await first.counters.increment("k", later(3600));
    await first.agents.admit("acme", "agent-1", later(0));
    await first.credentials.save({ issuer: "https://valet.example", owner: "p1", sealed: "v1.a.b", hint: "1234", updatedAt: later(0) });
    first.close();

    const second = sqliteStorage({ file, now: clock.now });
    expect((await second.grants.findRefreshToken("t1"))?.expiresAt).toEqual(later(3600));
    expect(await second.counters.increment("k", later(3600))).toBe(2);
    expect(await second.agents.find("acme", "agent-1")).toEqual({ platformId: "acme", subject: "agent-1", firstSeenAt: later(0), lastSeenAt: later(0) });
    expect((await second.credentials.find("p1"))?.updatedAt).toEqual(later(0));
    second.close();
  });

  it("says it was closed when used afterwards, and can be closed twice", async () => {
    const storage = sqliteStorage({ file: newFile() });
    await storage.counters.increment("k", new Date(Date.now() + 60_000));
    storage.close();
    storage.close();
    await expect(storage.counters.read("k")).rejects.toThrow(/sqliteStorage was closed/);
  });

  it("makes a file only its owner can read", () => {
    const file = newFile();
    sqliteStorage({ file }).close();
    expect(statSync(file).mode & 0o777).toBe(0o600);
  });

  it("shares one file between two servers without losing a count or handing a code out twice", async () => {
    const file = newFile();
    const a = sqliteStorage({ file });
    const b = sqliteStorage({ file });
    const totals = await Promise.all(Array.from({ length: 20 }, (_, i) => (i % 2 ? a : b).counters.increment("shared", new Date(Date.now() + 60_000))));
    expect(totals.sort((x, y) => x - y)).toEqual(Array.from({ length: 20 }, (_, i) => i + 1));

    await a.grants.createRefreshToken(refresh("t1", new Date(Date.now() + 60_000)));
    const taken = await Promise.all([a.grants.takeRefreshToken("t1"), b.grants.takeRefreshToken("t1")]);
    expect(taken.filter(Boolean)).toHaveLength(1);

    const admitted = await Promise.all([a.agents.admit("acme", "one", new Date(), 1), b.agents.admit("acme", "two", new Date(), 1)]);
    expect(admitted.filter(Boolean)).toHaveLength(1);
    a.close();
    b.close();
  });

  it("drops what expired long ago, and keeps what has not", async () => {
    const file = newFile();
    const clock = new Clock();
    const storage = sqliteStorage({ file, now: clock.now });
    await storage.grants.createRefreshToken(refresh("old", later(60)));
    await storage.grants.createRefreshToken(refresh("kept", later(30 * 24 * 3600)));
    await storage.counters.increment("gone", later(60));
    clock.advance(2 * 3600);
    await storage.counters.increment("fresh", later(3 * 3600));
    storage.close();

    const db = new DatabaseSync(file);
    expect(db.prepare("SELECT hash FROM refresh_tokens").all()).toEqual([{ hash: "kept" }]);
    expect(db.prepare("SELECT key FROM counters").all()).toEqual([{ key: "fresh" }]);
    db.close();
  });

  it("keeps a claimed registration after the window it was made with has closed", async () => {
    const file = newFile();
    const clock = new Clock();
    const storage = sqliteStorage({ file, now: clock.now });
    const base = { issuer: "https://valet.example", version: 0, kind: "service_auth" as const, createdAt: later(0), epoch: 0, scopes: [], expiresAt: later(60) };
    await storage.registrations.create({ ...base, id: "reg_unclaimed" });
    await storage.registrations.create({ ...base, id: "reg_claimed", claimedBy: { id: "p1", email: "alice@example.com" } });
    clock.advance(2 * 3600);
    await storage.counters.increment("sweep", later(3 * 3600));
    expect(await storage.registrations.find("reg_unclaimed")).toBeNull();
    expect((await storage.registrations.find("reg_claimed"))?.claimedBy?.id).toBe("p1");
    storage.close();
  });

  // The tables as the first version of the file had them, before a person's tokens were indexed.
  const VERSION_1 = `
    CREATE TABLE registrations (
      id TEXT PRIMARY KEY, version INTEGER NOT NULL, claim_token TEXT, attempt_token TEXT,
      provider_issuer TEXT, provider_subject TEXT, expires INTEGER, body TEXT NOT NULL
    ) WITHOUT ROWID;
    CREATE INDEX registrations_claim ON registrations (claim_token) WHERE claim_token IS NOT NULL;
    CREATE INDEX registrations_attempt ON registrations (attempt_token) WHERE attempt_token IS NOT NULL;
    CREATE INDEX registrations_provider ON registrations (provider_issuer, provider_subject) WHERE provider_issuer IS NOT NULL;
    CREATE TABLE codes (hash TEXT PRIMARY KEY, expires INTEGER NOT NULL, body TEXT NOT NULL) WITHOUT ROWID;
    CREATE TABLE refresh_tokens (hash TEXT PRIMARY KEY, expires INTEGER NOT NULL, body TEXT NOT NULL) WITHOUT ROWID;
    CREATE TABLE credentials (owner TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
    CREATE TABLE counters (key TEXT PRIMARY KEY, total INTEGER NOT NULL, expires INTEGER NOT NULL) WITHOUT ROWID;
    CREATE TABLE agents (
      platform TEXT NOT NULL, subject TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
      PRIMARY KEY (platform, subject)
    ) WITHOUT ROWID;
    PRAGMA user_version = 1;
  `;

  it("brings a file from the first version up to date, and lists the tokens that were already in it", async () => {
    const file = newFile();
    const clock = new Clock();
    const old = new DatabaseSync(file);
    old.exec(VERSION_1);
    const row = (hash: string, person: string) => {
      const expires = later(3600);
      const record = { ...refresh(hash, expires), person: { id: person }, expiresAt: { $date: expires.toISOString() } };
      old.prepare("INSERT INTO refresh_tokens (hash, expires, body) VALUES (?, ?, ?)").run(hash, expires.getTime(), JSON.stringify(record));
    };
    row("t1", "p1");
    row("t2", "p1");
    row("t3", "p2");
    old.prepare("INSERT INTO counters (key, total, expires) VALUES ('k', 7, ?)").run(later(3600).getTime());
    old.close();

    const storage = sqliteStorage({ file, now: clock.now });
    const listed = await storage.grants.listRefreshTokens("p1");
    expect(listed.map((token) => token.tokenHash).sort()).toEqual(["t1", "t2"]);
    expect(listed[0]).toEqual({ ...refresh(listed[0]!.tokenHash, later(3600)), person: { id: "p1" } });
    expect(await storage.grants.listRefreshTokens("p2")).toHaveLength(1);
    // What was there is still there, and what is written now is listed beside it.
    expect(await storage.counters.read("k")).toBe(7);
    expect((await storage.grants.takeRefreshToken("t1"))?.person.id).toBe("p1");
    await storage.grants.createRefreshToken({ ...refresh("t4", later(3600)), person: { id: "p1" } });
    expect((await storage.grants.listRefreshTokens("p1")).map((token) => token.tokenHash).sort()).toEqual(["t2", "t4"]);
    storage.close();

    const db = new DatabaseSync(file);
    expect(db.prepare("PRAGMA user_version").get()).toEqual({ user_version: 2 });
    db.close();
    // Opened again, there is nothing left to do, and doing it twice would fail.
    const again = sqliteStorage({ file, now: clock.now });
    expect(await again.grants.listRefreshTokens("p1")).toHaveLength(2);
    again.close();
  });

  it("gives a new file and a migrated one the same tables and indexes", () => {
    const [made, migrated] = [newFile(), newFile()];
    sqliteStorage({ file: made }).close();
    const old = new DatabaseSync(migrated);
    old.exec(VERSION_1);
    old.close();
    sqliteStorage({ file: migrated }).close();

    const shape = (file: string) => {
      const db = new DatabaseSync(file);
      const objects = db.prepare("SELECT type, name, sql FROM sqlite_master ORDER BY name").all();
      const version = db.prepare("PRAGMA user_version").get();
      db.close();
      return { objects: objects.map((object) => ({ ...object, sql: String(object.sql).replace(/\s+/g, " ") })), version };
    };
    expect(shape(migrated)).toEqual(shape(made));
  });

  it("finds a person's tokens by an index, not by reading every row", () => {
    const file = newFile();
    sqliteStorage({ file }).close();
    const db = new DatabaseSync(file);
    const plan = db.prepare("EXPLAIN QUERY PLAN SELECT body FROM refresh_tokens WHERE json_extract(body, '$.person.id') = ?").all("p1");
    db.close();
    expect(JSON.stringify(plan)).toContain("refresh_tokens_person");
  });

  it("is brought up to date by the first of two servers to open an old file, and left alone by the second", async () => {
    const file = newFile();
    const old = new DatabaseSync(file);
    old.exec(VERSION_1);
    old.close();
    const [a, b] = [sqliteStorage({ file }), sqliteStorage({ file })];
    await a.grants.createRefreshToken({ ...refresh("t1", new Date(Date.now() + 60_000)), person: { id: "p9" } });
    expect(await b.grants.listRefreshTokens("p9")).toHaveLength(1);
    a.close();
    b.close();
  });

  it("refuses a file from a newer version, a file that is not a database, and a wrong setting", () => {
    const newer = newFile();
    const db = new DatabaseSync(newer);
    db.exec("PRAGMA user_version = 99");
    db.close();
    expect(() => sqliteStorage({ file: newer })).toThrow(/made by a newer version of Valet/);
    // The refusal let go of the file: nothing is left holding a lock on it.
    const again = new DatabaseSync(newer);
    again.exec("BEGIN IMMEDIATE; COMMIT;");
    again.close();

    expect(() => sqliteStorage({ file: join(folder, "missing", "valet.db") })).toThrow(/sqliteStorage.file could not be opened/);
    expect(() => sqliteStorage({ file: "" })).toThrow(/sqliteStorage.file/);
    expect(() => sqliteStorage({ path: newFile() } as never)).toThrow(/path is not a setting/);
    expect(() => sqliteStorage({ file: newFile(), platforms: [{ id: "a" }] as never })).toThrow(/platform "a"/);
  });
});
