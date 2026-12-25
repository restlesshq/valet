import { decode, encode } from "../adapters/records.js";
import { sha256Hex } from "../encoding.js";
import { StaleWrite, type Agent, type Platform, type Provider, type RefreshToken, type Registration, type Storage } from "../storage.js";
import { checkPlatforms, checkProviders } from "../trust.js";
import { fail, methods, optionalFunc, optionalText, settingsOf, text } from "../validate.js";

interface PostgresResult {
  rows: Record<string, unknown>[];
  rowCount: number | null;
}

/** One connection lent by the pool, for the few things that take more than one statement. */
export interface PostgresClient {
  query(text: string, values?: unknown[]): Promise<PostgresResult>;
  release(error?: Error | boolean): void;
}

/** The parts of a `Pool` from the `pg` package that are used. Described here and not imported, so
 *  only those who use this adapter need `pg` installed. */
export interface PostgresPool {
  query(text: string, values?: unknown[]): Promise<PostgresResult>;
  connect(): Promise<PostgresClient>;
}

export interface PostgresStorageOptions {
  /** Your own `Pool` from the `pg` package, connected to the primary. Valet never opens or closes a connection. */
  pool: PostgresPool;
  /** The one table everything is kept in, such as "valet" or "auth.valet". Make it once with `createPostgresTable`. */
  table: string;
  /** Keeps Valets that share a table apart: records made under one scope do not exist in another.
   *  Use an ID that is never given to anyone else, such as a customer's, and not a name or address. */
  scope?: string;
  /** Trusted WAG platforms and auth.md providers come from configuration, not from the table. */
  platforms?: Platform[];
  providers?: Provider[];
  now?: () => Date;
}

// An expired row is kept a little longer, in case this server's clock and another's differ.
// Every expiry that matters is checked again by the code that reads the record.
const KEEP_AFTER_EXPIRY_MS = 3600 * 1000;
const SWEEP_EVERY_MS = 10 * 60 * 1000;

// PostgreSQL refuses a statement with one of these when another got to the same row first, which
// it only does where the database's own default is stricter than READ COMMITTED.
const TRY_AGAIN = new Set(["40001", "40P01"]);
const ATTEMPTS = 10;

const NAME = /^[A-Za-z_][A-Za-z0-9_]{0,47}$/;

/** The table as it is written into a statement: always quoted, and only ever made of safe characters. */
function tableOf(where: string, value: unknown): { quoted: string; index: (suffix: string) => string } {
  const parts = text(where, value).split(".");
  if (parts.length > 2 || !parts.every((part) => NAME.test(part))) {
    fail(`${where} must be a table name made of letters, digits and underscores, 48 at most, such as "valet" or, with a schema, "auth.valet". It was not one.`);
  }
  const name = parts[parts.length - 1]!;
  return { quoted: parts.map((part) => `"${part}"`).join("."), index: (suffix) => `"${name}_${suffix}"` };
}

function poolOf(where: string, value: unknown): PostgresPool {
  methods(where, value, ["query", "connect"], " Pass a Pool from the pg package.");
  return value as PostgresPool;
}

/** A 64-bit number for an advisory lock, from text. Two texts that share one only wait on each other. */
async function lockKey(...parts: string[]): Promise<string> {
  const hex = (await sha256Hex(JSON.stringify(parts))).slice(0, 16);
  return BigInt.asIntN(64, BigInt(`0x${hex}`)).toString();
}

/** Several statements as one step, on one connection. READ COMMITTED is asked for by name: each
 *  statement then sees what was committed before it began, which a lock taken first relies on. */
async function together<T>(pool: PostgresPool, work: (client: PostgresClient) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  if (typeof client?.release !== "function") fail("postgresStorage.pool must be a Pool from the pg package. It looks like a single Client.");
  let broken = false;
  try {
    await client.query("BEGIN ISOLATION LEVEL READ COMMITTED");
    const result = await work(client);
    await client.query("COMMIT");
    return result;
  } catch (error) {
    // A connection that cannot even undo its work is not given back for another request to use.
    await client.query("ROLLBACK").catch(() => (broken = true));
    throw error;
  } finally {
    client.release(broken);
  }
}

/** Make the table and indexes `postgresStorage` needs. Safe to run again, and from two places at once. */
export async function createPostgresTable(options: Pick<PostgresStorageOptions, "pool" | "table">): Promise<void> {
  settingsOf("createPostgresTable", options, ["pool", "table"]);
  const pool = poolOf("createPostgresTable.pool", options.pool);
  const table = tableOf("createPostgresTable.table", options.table);
  const key = await lockKey("valet", "create", table.quoted);
  await together(pool, async (client) => {
    // PostgreSQL can fail two of these run at the same moment, so the second waits for the first.
    await client.query("SELECT pg_advisory_xact_lock($1::bigint)", [key]);
    // Every text column compares byte for byte, whatever the database's own collation would do.
    await client.query(`
      CREATE TABLE IF NOT EXISTS ${table.quoted} (
        scope text COLLATE "C" NOT NULL,
        kind text COLLATE "C" NOT NULL,
        id text COLLATE "C" NOT NULL,
        sub text COLLATE "C" NOT NULL DEFAULT '',
        data text,
        expires bigint,
        version bigint,
        total bigint,
        claim text COLLATE "C",
        attempt text COLLATE "C",
        provider text COLLATE "C",
        person text COLLATE "C",
        first_seen bigint,
        last_seen bigint,
        PRIMARY KEY (scope, kind, id, sub)
      )`);
    await client.query(`CREATE INDEX IF NOT EXISTS ${table.index("expires")} ON ${table.quoted} (expires) WHERE expires IS NOT NULL`);
    for (const secret of ["claim", "attempt", "provider", "person"]) {
      await client.query(`CREATE INDEX IF NOT EXISTS ${table.index(secret)} ON ${table.quoted} (scope, ${secret}) WHERE ${secret} IS NOT NULL`);
    }
  });
}

async function deleteExpired(pool: PostgresPool, quoted: string, at: number): Promise<number> {
  // One statement. A row that is given a new expiry while this waits for it is looked at again
  // by PostgreSQL before it is deleted, and is then kept.
  const gone = await pool.query(`DELETE FROM ${quoted} WHERE expires <= $1 AND (kind = 'counter' OR expires <= $2)`, [at, at - KEEP_AFTER_EXPIRY_MS]);
  return gone.rowCount ?? 0;
}

/** Remove what has expired, under every scope: counters at once, everything else an hour after it
 *  ended. PostgreSQL removes nothing by itself. `postgresStorage` does this now and then as it
 *  writes, so call it on a schedule only if you want it done whether or not anyone is signing in.
 *  Returns how many rows were removed. */
export async function deleteExpiredPostgresRows(options: Pick<PostgresStorageOptions, "pool" | "table" | "now">): Promise<number> {
  settingsOf("deleteExpiredPostgresRows", options, ["pool", "table", "now"]);
  const pool = poolOf("deleteExpiredPostgresRows.pool", options.pool);
  const table = tableOf("deleteExpiredPostgresRows.table", options.table);
  optionalFunc("deleteExpiredPostgresRows.now", options.now);
  return deleteExpired(pool, table.quoted, (options.now ?? (() => new Date()))().getTime());
}

// When each table was last swept from this process, so a Valet made for each request does not sweep on each.
const swept = new WeakMap<object, Map<string, number>>();

/** Storage in one PostgreSQL table. Anything that must happen once is a single statement, or a
 *  short transaction behind a lock. */
export function postgresStorage(options: PostgresStorageOptions): Storage {
  settingsOf("postgresStorage", options, ["pool", "table", "scope", "platforms", "providers", "now"]);
  const pool = poolOf("postgresStorage.pool", options.pool);
  const table = tableOf("postgresStorage.table", options.table);
  optionalText("postgresStorage.scope", options.scope);
  // PostgreSQL cannot keep either, and would store two such scopes as the same one or refuse every request.
  if (/[\u0000\p{Cs}]/u.test(options.scope ?? "")) {
    fail("postgresStorage.scope must not contain a NUL character or half of a surrogate pair. PostgreSQL cannot keep them.");
  }
  optionalFunc("postgresStorage.now", options.now);
  checkPlatforms(options.platforms ?? []);
  checkProviders(options.providers ?? []);
  const platforms = structuredClone(options.platforms ?? []);
  const providers = structuredClone(options.providers ?? []);

  const now = () => (options.now ?? (() => new Date()))().getTime();
  const scope = options.scope ?? "";
  const t = table.quoted;

  // What a caller sends never reaches a statement, or the table, as itself. It is hashed, with JSON
  // keeping the parts apart, so no length or character in it can matter. The scope is its own column.
  const id = (...parts: string[]) => sha256Hex(JSON.stringify(parts));

  /** One statement, tried again if PostgreSQL refused it only because another got there first. */
  async function run(sql: string, values: unknown[]): Promise<PostgresResult> {
    for (let attempt = 1; ; attempt++) {
      try {
        return await pool.query(sql, values);
      } catch (error) {
        if (attempt >= ATTEMPTS || !TRY_AGAIN.has(String((error as { code?: unknown } | null)?.code))) throw error;
        await new Promise((resolve) => setTimeout(resolve, Math.random() * 10 * attempt));
      }
    }
  }

  /** Drop what expired a while ago. Called on writes, so a quiet server does no work. */
  async function sweep(): Promise<void> {
    const at = now();
    let tables = swept.get(pool);
    if (!tables) swept.set(pool, (tables = new Map()));
    const last = tables.get(t);
    if (last !== undefined && Math.abs(at - last) < SWEEP_EVERY_MS) return;
    tables.set(t, at);
    // Tidying up must not be what fails a sign-in. What is left is removed by the next sweep.
    await deleteExpired(pool, t, at).catch(() => undefined);
  }

  async function get<T>(kind: string, key: string): Promise<T | null> {
    const found = await run(`SELECT data FROM ${t} WHERE scope = $1 AND kind = $2 AND id = $3 AND sub = ''`, [scope, kind, key]);
    return found.rows[0] ? decode<T>(found.rows[0].data as string) : null;
  }

  async function put(kind: string, key: string, record: unknown, expires?: Date): Promise<void> {
    await run(
      `INSERT INTO ${t} (scope, kind, id, data, expires) VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (scope, kind, id, sub) DO UPDATE SET data = EXCLUDED.data, expires = EXCLUDED.expires`,
      [scope, kind, key, encode(record), expires?.getTime() ?? null],
    );
  }

  /** Read and delete in one statement, which is what makes a code or token single use. Of two
   *  that race, the second waits for the first and then finds the row gone. */
  async function take<T>(kind: string, key: string): Promise<T | null> {
    const taken = await run(`DELETE FROM ${t} WHERE scope = $1 AND kind = $2 AND id = $3 AND sub = '' RETURNING data`, [scope, kind, key]);
    return taken.rows[0] ? decode<T>(taken.rows[0].data as string) : null;
  }

  async function registrationColumns(registration: Registration) {
    const { claimTokenHash, attempt, provider } = registration;
    return [
      encode(registration),
      // An unclaimed registration is dropped after its window. A claimed one is kept.
      registration.claimedBy ? null : (registration.expiresAt?.getTime() ?? null),
      registration.version,
      // In the same row as the record, so a secret stops finding it in the write that replaces it.
      claimTokenHash ? await id(claimTokenHash) : null,
      attempt ? await id(attempt.tokenHash) : null,
      provider ? await id(provider.issuer, provider.subject) : null,
    ];
  }

  async function findBy(column: "claim" | "attempt" | "provider", key: string): Promise<Registration | null> {
    const found = await run(`SELECT data FROM ${t} WHERE scope = $1 AND ${column} = $2 LIMIT 1`, [scope, key]);
    return found.rows[0] ? decode<Registration>(found.rows[0].data as string) : null;
  }

  return {
    platforms: {
      async findByIssuer(issuer) {
        return structuredClone(platforms.filter((platform) => platform.issuer === issuer));
      },
      async list() {
        return structuredClone(platforms);
      },
    },
    providers: {
      async findByIssuer(issuer) {
        return structuredClone(providers.find((provider) => provider.issuer === issuer) ?? null);
      },
      async list() {
        return structuredClone(providers);
      },
    },
    agents: {
      async find(platformId, subject) {
        const found = await run(`SELECT first_seen, last_seen FROM ${t} WHERE scope = $1 AND kind = 'agent' AND id = $2 AND sub = $3`, [
          scope,
          await id(platformId),
          await id(subject),
        ]);
        const row = found.rows[0];
        return row ? ({ platformId, subject, firstSeenAt: new Date(Number(row.first_seen)), lastSeenAt: new Date(Number(row.last_seen)) } as Agent) : null;
      },
      async count(platformId) {
        const found = await run(`SELECT count(*) AS total FROM ${t} WHERE scope = $1 AND kind = 'agent' AND id = $2`, [scope, await id(platformId)]);
        return Number(found.rows[0]?.total ?? 0);
      },
      async admit(platformId, subject, at, max) {
        const [platform, agent] = [await id(platformId), await id(subject)];
        if (max === undefined) {
          // With no cap there is nothing to count, so adding it or noting it is one statement.
          await run(
            `INSERT INTO ${t} (scope, kind, id, sub, first_seen, last_seen) VALUES ($1, 'agent', $2, $3, $4, $4)
             ON CONFLICT (scope, kind, id, sub) DO UPDATE SET last_seen = EXCLUDED.last_seen`,
            [scope, platform, agent, at.getTime()],
          );
          return true;
        }
        const seen = await run(`UPDATE ${t} SET last_seen = $4 WHERE scope = $1 AND kind = 'agent' AND id = $2 AND sub = $3`, [
          scope,
          platform,
          agent,
          at.getTime(),
        ]);
        if (seen.rowCount) return true;

        // A new agent. Counting and adding in one statement would not hold the cap: two of them
        // running together would each count before the other had added. So one lock for the
        // platform is taken first, and the count is made by a later statement, which sees
        // everything committed by whoever held the lock before.
        const key = await lockKey("valet", "admit", t, scope, platform);
        return together(pool, async (client) => {
          await client.query("SELECT pg_advisory_xact_lock($1::bigint)", [key]);
          const added = await client.query(
            `INSERT INTO ${t} (scope, kind, id, sub, first_seen, last_seen)
             SELECT $1::text, 'agent', $2::text, $3::text, $4::bigint, $4::bigint
             WHERE (SELECT count(*) FROM ${t} WHERE scope = $1 AND kind = 'agent' AND id = $2) < $5::bigint
                OR EXISTS (SELECT 1 FROM ${t} WHERE scope = $1 AND kind = 'agent' AND id = $2 AND sub = $3)
             ON CONFLICT (scope, kind, id, sub) DO UPDATE SET last_seen = EXCLUDED.last_seen`,
            [scope, platform, agent, at.getTime(), max],
          );
          return !!added.rowCount;
        });
      },
    },
    registrations: {
      async create(registration) {
        await sweep();
        const made = await run(
          `INSERT INTO ${t} (scope, kind, id, data, expires, version, claim, attempt, provider) VALUES ($1, 'registration', $2, $3, $4, $5, $6, $7, $8)
           ON CONFLICT (scope, kind, id, sub) DO NOTHING`,
          [scope, await id(registration.id), ...(await registrationColumns(registration))],
        );
        if (!made.rowCount) throw new StaleWrite();
      },
      find: async (registration) => get("registration", await id(registration)),
      findByClaimToken: async (hash) => findBy("claim", await id(hash)),
      findByAttemptToken: async (hash) => findBy("attempt", await id(hash)),
      findByProvider: async (issuer, subject) => findBy("provider", await id(issuer, subject)),
      async save(registration) {
        const version = registration.version;
        const next = { ...registration, version: version + 1 };
        // The version is checked by the statement that writes, so the two are one step.
        const saved = await run(
          `UPDATE ${t} SET data = $3, expires = $4, version = $5, claim = $6, attempt = $7, provider = $8
           WHERE scope = $1 AND kind = 'registration' AND id = $2 AND sub = '' AND version = $9`,
          [scope, await id(registration.id), ...(await registrationColumns(next)), version],
        );
        if (!saved.rowCount) throw new StaleWrite();
        registration.version = next.version;
      },
    },
    grants: {
      async createCode(code) {
        await sweep();
        await put("code", await id(code.codeHash), code, code.expiresAt);
      },
      findCode: async (hash) => get("code", await id(hash)),
      takeCode: async (hash) => take("code", await id(hash)),
      async createRefreshToken(token) {
        await sweep();
        // The person beside the record, hashed like every other key, so their tokens can be listed.
        await run(
          `INSERT INTO ${t} (scope, kind, id, data, expires, person) VALUES ($1, 'refresh', $2, $3, $4, $5)
           ON CONFLICT (scope, kind, id, sub) DO UPDATE SET data = EXCLUDED.data, expires = EXCLUDED.expires, person = EXCLUDED.person`,
          [scope, await id(token.tokenHash), encode(token), token.expiresAt.getTime(), await id(token.person.id)],
        );
      },
      findRefreshToken: async (hash) => get("refresh", await id(hash)),
      takeRefreshToken: async (hash) => take("refresh", await id(hash)),
      async listRefreshTokens(personId) {
        const found = await run(`SELECT data FROM ${t} WHERE scope = $1 AND person = $2 AND kind = 'refresh'`, [scope, await id(personId)]);
        return found.rows
          .map((row) => decode<RefreshToken>(row.data as string))
          // Checked again, whatever was found: this decides whose sign-in can be ended.
          .filter((token) => token.person.id === personId);
      },
    },
    credentials: {
      find: async (owner) => get("credential", await id(owner)),
      save: async (credential) => put("credential", await id(credential.owner), credential),
      async delete(owner) {
        await run(`DELETE FROM ${t} WHERE scope = $1 AND kind = 'credential' AND id = $2 AND sub = ''`, [scope, await id(owner)]);
      },
    },
    counters: {
      async increment(key, expiresAt) {
        await sweep();
        const at = now();
        // A counter must outlive the moment it is made, or every caller would find it expired
        // and start it again at one. So an expiry that has already passed is moved just ahead.
        const expires = Math.max(expiresAt.getTime(), at + 1000);
        // One statement, so no two callers are given the same total. An expired counter that has
        // not been removed yet is started again here.
        const counted = await run(
          `INSERT INTO ${t} AS held (scope, kind, id, total, expires) VALUES ($1, 'counter', $2, 1, $3)
           ON CONFLICT (scope, kind, id, sub) DO UPDATE SET
             total = CASE WHEN held.expires > $4 THEN held.total + 1 ELSE 1 END,
             expires = CASE WHEN held.expires > $4 THEN held.expires ELSE EXCLUDED.expires END
           RETURNING total`,
          [scope, await id(key), expires, at],
        );
        return Number(counted.rows[0]!.total);
      },
      async read(key) {
        const found = await run(`SELECT total FROM ${t} WHERE scope = $1 AND kind = 'counter' AND id = $2 AND sub = '' AND expires > $3`, [
          scope,
          await id(key),
          now(),
        ]);
        return Number(found.rows[0]?.total ?? 0);
      },
    },
  };
}
