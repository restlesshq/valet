import { closeSync, openSync } from "node:fs";
import { DatabaseSync, type StatementSync } from "node:sqlite";

import { decode, encode } from "../adapters/records.js";
import {
  StaleWrite,
  type Agent,
  type AuthCode,
  type Platform,
  type Provider,
  type RefreshToken,
  type Registration,
  type Storage,
  type StoredCredential,
} from "../storage.js";
import { checkPlatforms, checkProviders } from "../trust.js";
import { fail, optionalFunc, settingsOf, text } from "../validate.js";

export interface SqliteStorageOptions {
  /** Where the database file is kept. It is made if it is not there. ":memory:" keeps nothing. */
  file: string;
  /** Trusted WAG platforms and auth.md providers come from configuration, not from the file. */
  platforms?: Platform[];
  providers?: Provider[];
  now?: () => Date;
}

export interface SqliteStorage extends Storage {
  /** Let go of the file. Nothing can be read or written afterwards. */
  close(): void;
}

const SCHEMA_VERSION = 2;
// Every expiry that matters is checked by the code that reads the record. This only bounds
// what is kept, and how often the file is swept.
const KEEP_AFTER_EXPIRY_MS = 3600 * 1000;
const SWEEP_EVERY_MS = 10 * 60 * 1000;

// The person a refresh token is for, read out of the record. Indexed as written here, so the
// query must spell it the same way. Nothing is stored twice, and rows from before the index have it too.
const PERSON = "json_extract(body, '$.person.id')";

const SCHEMA = `
  CREATE TABLE registrations (
    id TEXT PRIMARY KEY, version INTEGER NOT NULL, claim_token TEXT, attempt_token TEXT,
    provider_issuer TEXT, provider_subject TEXT, expires INTEGER, body TEXT NOT NULL
  ) WITHOUT ROWID;
  CREATE INDEX registrations_claim ON registrations (claim_token) WHERE claim_token IS NOT NULL;
  CREATE INDEX registrations_attempt ON registrations (attempt_token) WHERE attempt_token IS NOT NULL;
  CREATE INDEX registrations_provider ON registrations (provider_issuer, provider_subject) WHERE provider_issuer IS NOT NULL;
  CREATE TABLE codes (hash TEXT PRIMARY KEY, expires INTEGER NOT NULL, body TEXT NOT NULL) WITHOUT ROWID;
  CREATE TABLE refresh_tokens (hash TEXT PRIMARY KEY, expires INTEGER NOT NULL, body TEXT NOT NULL) WITHOUT ROWID;
  CREATE INDEX refresh_tokens_person ON refresh_tokens (${PERSON});
  CREATE TABLE credentials (owner TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
  CREATE TABLE counters (key TEXT PRIMARY KEY, total INTEGER NOT NULL, expires INTEGER NOT NULL) WITHOUT ROWID;
  CREATE TABLE agents (
    platform TEXT NOT NULL, subject TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
    PRIMARY KEY (platform, subject)
  ) WITHOUT ROWID;
`;

// What each version of the file needs to become the next. A file is brought up one step at a time.
const MIGRATIONS: Record<number, string> = {
  1: `CREATE INDEX refresh_tokens_person ON refresh_tokens (${PERSON});`,
};

type Row = Record<string, unknown> | undefined;
const body = <T>(row: Row): T | null => (row ? decode<T>(row.body as string) : null);

/** Switch the file to write-ahead logging, which stays with it. SQLite does not wait its turn
 *  for this one change, so when two servers start together the loser tries again. */
function useWal(db: DatabaseSync): void {
  const pause = new Int32Array(new SharedArrayBuffer(4));
  for (let attempt = 0; ; attempt++) {
    try {
      db.exec("PRAGMA journal_mode = WAL");
      return;
    } catch (error) {
      if (attempt >= 100 || !(error instanceof Error) || !/locked|busy/i.test(error.message)) throw error;
      Atomics.wait(pause, 0, 0, 50);
    }
  }
}

function open(file: string): DatabaseSync {
  try {
    // Made before SQLite sees it, so the file and those beside it are readable by its owner only.
    if (file !== ":memory:") closeSync(openSync(file, "a", 0o600));
    const db = new DatabaseSync(file);
    // Two processes may share the file. One waits for the other instead of failing.
    db.exec("PRAGMA busy_timeout = 5000");
    useWal(db);
    db.exec("PRAGMA synchronous = NORMAL");
    return db;
  } catch (error) {
    fail(`sqliteStorage.file could not be opened: ${error instanceof Error ? error.message : "the file is not usable"}`);
  }
}

/** Storage in one SQLite file, using the SQLite built into Node 22.13 and later. For one server
 *  with a disk that outlives it. Nothing else has to be installed or run. */
export function sqliteStorage(options: SqliteStorageOptions): SqliteStorage {
  settingsOf("sqliteStorage", options, ["file", "platforms", "providers", "now"]);
  const file = text("sqliteStorage.file", options.file);
  optionalFunc("sqliteStorage.now", options.now);
  checkPlatforms(options.platforms ?? []);
  checkProviders(options.providers ?? []);
  const platforms = structuredClone(options.platforms ?? []);
  const providers = structuredClone(options.providers ?? []);
  const now = () => (options.now ?? (() => new Date()))().getTime();

  const db = open(file);
  try {
    // The version is read under the lock the tables are made under. Two servers that start
    // together on a new file would otherwise both find it empty and both try to make them.
    db.exec("BEGIN IMMEDIATE");
    const found = (db.prepare("PRAGMA user_version").get() as { user_version: number }).user_version;
    if (found > SCHEMA_VERSION) {
      fail("sqliteStorage.file was made by a newer version of Valet than this one. Upgrade Valet, or point it at another file.");
    }
    if (found === 0) db.exec(SCHEMA);
    // In the same transaction as the version, so a file is never left between two of them.
    for (let version = found; version > 0 && version < SCHEMA_VERSION; version++) db.exec(MIGRATIONS[version]!);
    if (found < SCHEMA_VERSION) db.exec(`PRAGMA user_version = ${SCHEMA_VERSION}`);
    db.exec("COMMIT");
  } catch (error) {
    // Closing gives up the lock and whatever was half made.
    db.close();
    throw error;
  }
  // Kept here, not asked of the database: Node only learned to answer that in 22.15.
  let closed = false;

  // Each statement is compiled once and kept, since the same few run on every request.
  const statements = new Map<string, StatementSync>();
  function sql(text: string): StatementSync {
    if (closed) throw new Error("Valet: sqliteStorage was closed, so nothing can be read or written.");
    let statement = statements.get(text);
    if (!statement) statements.set(text, (statement = db.prepare(text)));
    return statement;
  }

  /** Several statements as one step, even with another process on the same file. */
  function together<T>(work: () => T): T {
    db.exec("BEGIN IMMEDIATE");
    try {
      const result = work();
      db.exec("COMMIT");
      return result;
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
  }

  let swept = 0;
  /** Drop what expired a while ago. Called on writes, so a quiet server does no work. */
  function sweep(): void {
    const at = now();
    if (at - swept < SWEEP_EVERY_MS) return;
    swept = at;
    const old = at - KEEP_AFTER_EXPIRY_MS;
    for (const table of ["registrations", "codes", "refresh_tokens"]) sql(`DELETE FROM ${table} WHERE expires <= ?`).run(old);
    sql("DELETE FROM counters WHERE expires <= ?").run(at);
  }

  const registrationColumns = (registration: Registration) => [
    registration.version,
    registration.claimTokenHash ?? null,
    registration.attempt?.tokenHash ?? null,
    registration.provider?.issuer ?? null,
    registration.provider?.subject ?? null,
    // An unclaimed registration is dropped after its window. A claimed one is kept.
    registration.claimedBy ? null : (registration.expiresAt?.getTime() ?? null),
    encode(registration),
  ];
  const findRegistration = (where: string, ...values: string[]) =>
    body<Registration>(sql(`SELECT body FROM registrations WHERE ${where}`).get(...values));

  const grant = <T extends AuthCode | RefreshToken>(table: "codes" | "refresh_tokens") => ({
    create(hash: string, record: T): void {
      sweep();
      sql(`INSERT OR REPLACE INTO ${table} (hash, expires, body) VALUES (?, ?, ?)`).run(hash, record.expiresAt.getTime(), encode(record));
    },
    find: (hash: string) => body<T>(sql(`SELECT body FROM ${table} WHERE hash = ?`).get(hash)),
    // One statement, so of two requests that race for it only one is handed the record.
    take: (hash: string) => body<T>(sql(`DELETE FROM ${table} WHERE hash = ? RETURNING body`).get(hash)),
  });
  const codes = grant<AuthCode>("codes");
  const refreshTokens = grant<RefreshToken>("refresh_tokens");

  const agent = (row: Row): Agent | null =>
    row
      ? { platformId: row.platform as string, subject: row.subject as string, firstSeenAt: new Date(row.first_seen as number), lastSeenAt: new Date(row.last_seen as number) }
      : null;

  return {
    close() {
      if (!closed) db.close();
      closed = true;
    },
    platforms: {
      findByIssuer: async (issuer) => structuredClone(platforms.filter((platform) => platform.issuer === issuer)),
      list: async () => structuredClone(platforms),
    },
    providers: {
      findByIssuer: async (issuer) => structuredClone(providers.find((provider) => provider.issuer === issuer) ?? null),
      list: async () => structuredClone(providers),
    },
    agents: {
      async find(platformId, subject) {
        return agent(sql("SELECT * FROM agents WHERE platform = ? AND subject = ?").get(platformId, subject));
      },
      async count(platformId) {
        return (sql("SELECT COUNT(*) AS total FROM agents WHERE platform = ?").get(platformId) as { total: number }).total;
      },
      async admit(platformId, subject, at, max) {
        return together(() => {
          const seen = sql("UPDATE agents SET last_seen = ? WHERE platform = ? AND subject = ?").run(at.getTime(), platformId, subject);
          if (seen.changes > 0) return true;
          const { total } = sql("SELECT COUNT(*) AS total FROM agents WHERE platform = ?").get(platformId) as { total: number };
          if (max !== undefined && total >= max) return false;
          sql("INSERT INTO agents (platform, subject, first_seen, last_seen) VALUES (?, ?, ?, ?)").run(platformId, subject, at.getTime(), at.getTime());
          return true;
        });
      },
    },
    registrations: {
      async create(registration) {
        sweep();
        const made = sql("INSERT OR IGNORE INTO registrations (id, version, claim_token, attempt_token, provider_issuer, provider_subject, expires, body) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
          .run(registration.id, ...registrationColumns(registration));
        if (made.changes === 0) throw new StaleWrite();
      },
      find: async (id) => findRegistration("id = ?", id),
      findByClaimToken: async (hash) => findRegistration("claim_token = ?", hash),
      findByAttemptToken: async (hash) => findRegistration("attempt_token = ?", hash),
      findByProvider: async (issuer, subject) => findRegistration("provider_issuer = ? AND provider_subject = ?", issuer, subject),
      async save(registration) {
        const expected = registration.version;
        const next = { ...registration, version: expected + 1 };
        // The version is checked by the statement that writes, so the two are one step.
        const saved = sql("UPDATE registrations SET version = ?, claim_token = ?, attempt_token = ?, provider_issuer = ?, provider_subject = ?, expires = ?, body = ? WHERE id = ? AND version = ?")
          .run(...registrationColumns(next), registration.id, expected);
        if (saved.changes === 0) {
          if (!sql("SELECT 1 FROM registrations WHERE id = ?").get(registration.id)) throw new Error("Registration does not exist.");
          throw new StaleWrite();
        }
        registration.version = next.version;
      },
    },
    grants: {
      createCode: async (code) => codes.create(code.codeHash, code),
      findCode: async (hash) => codes.find(hash),
      takeCode: async (hash) => codes.take(hash),
      createRefreshToken: async (token) => refreshTokens.create(token.tokenHash, token),
      findRefreshToken: async (hash) => refreshTokens.find(hash),
      takeRefreshToken: async (hash) => refreshTokens.take(hash),
      listRefreshTokens: async (personId) =>
        sql(`SELECT body FROM refresh_tokens WHERE ${PERSON} = ?`).all(personId).map((row) => decode<RefreshToken>(row.body as string)),
    },
    credentials: {
      find: async (owner) => body<StoredCredential>(sql("SELECT body FROM credentials WHERE owner = ?").get(owner)),
      async save(credential) {
        sql("INSERT OR REPLACE INTO credentials (owner, body) VALUES (?, ?)").run(credential.owner, encode(credential));
      },
      async delete(owner) {
        sql("DELETE FROM credentials WHERE owner = ?").run(owner);
      },
    },
    counters: {
      async increment(key, expiresAt) {
        sweep();
        const at = now();
        // A counter must outlive the moment it is made, or every caller would find it expired
        // and start it again at one. So an expiry that has already passed is moved just ahead.
        const expires = Math.max(expiresAt.getTime(), at + 1000);
        const row = sql(
            `INSERT INTO counters (key, total, expires) VALUES (?1, 1, ?2)
             ON CONFLICT (key) DO UPDATE SET
               total = CASE WHEN counters.expires > ?3 THEN counters.total + 1 ELSE 1 END,
               expires = CASE WHEN counters.expires > ?3 THEN counters.expires ELSE ?2 END
             RETURNING total`,
          )
          .get(key, expires, at) as { total: number };
        return row.total;
      },
      async read(key) {
        const row = sql("SELECT total FROM counters WHERE key = ? AND expires > ?").get(key, now()) as { total: number } | undefined;
        return row?.total ?? 0;
      },
    },
  };
}
