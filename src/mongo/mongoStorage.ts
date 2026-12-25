import type { Collection, Db } from "mongodb";

import { decode, encode } from "../adapters/records.js";
import { sha256Hex } from "../encoding.js";
import { StaleWrite, type Agent, type Platform, type Provider, type RefreshToken, type Registration, type Storage } from "../storage.js";
import { checkPlatforms, checkProviders } from "../trust.js";
import { methods, optionalFunc, optionalText, settingsOf, text } from "../validate.js";

export interface MongoStorageOptions {
  /** A database from your own connected `MongoClient`. Valet never opens or closes a connection. */
  db: Db;
  /** The one collection everything is kept in. Give it its indexes once with `createMongoIndexes`. */
  collection: string;
  /** Keeps Valets that share a collection apart: records made under one scope do not exist in another.
   *  Use an ID that is never given to anyone else, such as a customer's, and not a name or address. */
  scope?: string;
  /** Trusted WAG platforms and auth.md providers come from configuration, not from the collection. */
  platforms?: Platform[];
  providers?: Provider[];
  now?: () => Date;
}

/** One document. Everything but `data` is there to be searched, counted or expired. */
interface Row {
  _id: string;
  scope: string;
  /** The record itself, as JSON. */
  data?: string;
  /** When MongoDB may remove the document. */
  expires?: Date;
  /** The secrets a registration can be found by. On a refresh token: the person it is for. */
  keys?: string[];
  version?: number;
  total?: number;
  /** On a platform's count: agents that have a place and may not have a document yet. */
  joining?: Joining[];
  /** On an agent: the place in the count it was given. */
  place?: string;
  firstSeenAt?: Date;
  lastSeenAt?: Date;
}

interface Joining {
  agent: string;
  place: string;
  /** When the place was taken. One still here long after was left by a server that stopped. */
  at?: Date;
}

// No request takes this long between taking a place and settling it, so an older one was abandoned.
const ABANDONED_AFTER_MS = 60_000;

// An expired document is kept a little longer, in case this server's clock and the database's differ.
// Every expiry that matters is checked again by the code that reads the record.
const KEEP_AFTER_EXPIRY_SECONDS = 3600;

function rows(db: Db, collection: string): Collection<Row> {
  // Set here, whatever the client was made with. A secondary could still show a code that was spent
  // or miss a sign-out, and a write only one server has could be undone when another takes over.
  // What must happen once is a write, so it holds through a change of primary. A plain read does not:
  // a primary that has just been replaced can answer from what it had for the few seconds until it learns.
  return db.collection<Row>(collection, { readPreference: "primary", writeConcern: { w: "majority" } });
}

const isDuplicate = (error: unknown) => (error as { code?: unknown } | null)?.code === 11000;

/** Make the indexes `mongoStorage` needs. Safe to run again. Without them it is slow and nothing is
 *  ever removed, but no answer it gives is different. */
export async function createMongoIndexes(options: Pick<MongoStorageOptions, "db" | "collection">): Promise<void> {
  settingsOf("createMongoIndexes", options, ["db", "collection"]);
  methods("createMongoIndexes.db", options.db, ["collection"]);
  text("createMongoIndexes.collection", options.collection);
  await rows(options.db, options.collection).createIndexes([
    { key: { expires: 1 }, name: "valet_expires", expireAfterSeconds: KEEP_AFTER_EXPIRY_SECONDS },
    { key: { keys: 1 }, name: "valet_keys", sparse: true },
    // For deleting everything under one scope.
    { key: { scope: 1 }, name: "valet_scope" },
  ]);
}

/** Storage in one MongoDB collection. Anything that must happen once is a single-document write. */
export function mongoStorage(options: MongoStorageOptions): Storage {
  settingsOf("mongoStorage", options, ["db", "collection", "scope", "platforms", "providers", "now"]);
  methods("mongoStorage.db", options.db, ["collection"]);
  text("mongoStorage.collection", options.collection);
  optionalText("mongoStorage.scope", options.scope);
  optionalFunc("mongoStorage.now", options.now);
  checkPlatforms(options.platforms ?? []);
  checkProviders(options.providers ?? []);
  const platforms = structuredClone(options.platforms ?? []);
  const providers = structuredClone(options.providers ?? []);

  const now = options.now ?? (() => new Date());
  const scope = options.scope ?? "";
  const col = rows(options.db, options.collection);

  // JSON keeps the parts apart whatever characters they hold, so no scope can spell another's ID.
  const id = (kind: string, ...parts: string[]) => JSON.stringify([scope, kind, ...parts]);

  async function get<T>(_id: string): Promise<T | null> {
    const row = await col.findOne({ _id });
    return row?.data ? decode<T>(row.data) : null;
  }

  /** Two upserts of one new document can collide. The loser finds it there the second time. */
  async function again<T>(write: () => Promise<T>): Promise<T> {
    try {
      return await write();
    } catch (error) {
      if (!isDuplicate(error)) throw error;
      return write();
    }
  }

  async function put(_id: string, record: unknown, expires?: Date, keys?: string[]): Promise<void> {
    const row = { scope, data: encode(record), ...(expires ? { expires } : {}), ...(keys ? { keys } : {}) };
    await again(() => col.replaceOne({ _id }, row, { upsert: true }));
  }

  /** Read and delete in one step, which is what makes a code or token single use. */
  async function take<T>(_id: string): Promise<T | null> {
    const row = await col.findOneAndDelete({ _id }, { includeResultMetadata: false });
    return row?.data ? decode<T>(row.data) : null;
  }

  // The scope is part of the key, as it is of every ID, so one scope cannot list another's tokens.
  // Hashed, as a credential's owner is: a person's ID is the owner's to choose, and can be long.
  const personKey = async (personId: string) => id("person", await sha256Hex(personId));

  const registrationId = (registration: Registration) => id("registration", registration.id);

  function registrationRow(registration: Registration) {
    // An unclaimed registration is dropped after its window. A claimed one is kept.
    const expires = registration.claimedBy ? undefined : registration.expiresAt;
    const { claimTokenHash, attempt, provider } = registration;
    // In the same document as the record, so a secret stops finding it in the write that replaces it.
    const keys = [
      ...(claimTokenHash ? [id("claim", claimTokenHash)] : []),
      ...(attempt ? [id("attempt", attempt.tokenHash)] : []),
      ...(provider ? [id("provider", provider.issuer, provider.subject)] : []),
    ];
    return {
      scope,
      data: encode(registration),
      version: registration.version,
      ...(keys.length ? { keys } : {}),
      ...(expires ? { expires } : {}),
    };
  }

  async function findByKey(key: string): Promise<Registration | null> {
    const row = await col.findOne({ keys: key });
    return row?.data ? decode<Registration>(row.data) : null;
  }

  /** Add the agent a place was taken for, and take the place out of the count's list. */
  async function settle(count: string, { agent, place, at }: Joining): Promise<void> {
    const added = { scope, place, firstSeenAt: at, lastSeenAt: at };
    await again(() => col.updateOne({ _id: agent }, { $setOnInsert: added }, { upsert: true }));
    // The agent may have been added under another place while this one was being taken. Then this
    // one is given back. Only the first request to settle a place finds it still there.
    const kept = (await col.findOne({ _id: agent }))?.place === place;
    await col.updateOne(
      { _id: count, "joining.place": place },
      { $pull: { joining: { place } }, ...(kept ? {} : { $inc: { total: -1 } }) },
    );
  }

  const agentId = async (platformId: string, subject: string) => id("agent", platformId, await sha256Hex(subject));
  const countId = (platformId: string) => id("agents", platformId);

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
        const row = await col.findOne({ _id: await agentId(platformId, subject) });
        return row ? ({ platformId, subject, firstSeenAt: row.firstSeenAt, lastSeenAt: row.lastSeenAt } as Agent) : null;
      },
      async count(platformId) {
        return Number((await col.findOne({ _id: countId(platformId) }))?.total ?? 0);
      },
      async admit(platformId, subject, at, max) {
        const agent = await agentId(platformId, subject);
        const count = countId(platformId);
        const seen = async () => (await col.updateOne({ _id: agent }, { $set: { lastSeenAt: at } })).matchedCount > 0;
        if (await seen()) return true;

        // A new agent takes a place in the count first, and the count refuses to pass the cap. That one
        // write holds the cap when many arrive together. The place is named, so requests for the same
        // agent share it, and one left behind by a server that stopped is finished by the next request.
        await again(() => col.updateOne({ _id: count }, { $setOnInsert: { scope, total: 0 } }, { upsert: true }));
        let mine: Joining = { agent, place: crypto.randomUUID(), at };
        const taken = await col.findOneAndUpdate(
          { _id: count, "joining.agent": { $ne: agent }, ...(max === undefined ? {} : { total: { $lt: max } }) },
          { $inc: { total: 1 }, $push: { joining: mine } },
          { returnDocument: "after", includeResultMetadata: false },
        );
        const joining = (taken ?? (await col.findOne({ _id: count })))?.joining ?? [];
        // A place a server took and never settled is settled here, so its agent exists like any other
        // that was let in, whether or not it ever comes back.
        for (const left of joining) {
          if (left.agent !== agent && left.at && at.getTime() - left.at.getTime() >= ABANDONED_AFTER_MS) await settle(count, left);
        }
        if (!taken) {
          const shared = joining.find((entry) => entry.agent === agent);
          // Full. Unless this same agent got in a moment ago, on another request.
          if (!shared) return seen();
          mine = { agent, place: shared.place, at };
        }
        await settle(count, mine);
        return true;
      },
    },
    registrations: {
      async create(registration) {
        try {
          await col.insertOne({ _id: registrationId(registration), ...registrationRow(registration) });
        } catch (error) {
          throw isDuplicate(error) ? new StaleWrite() : error;
        }
      },
      find: (registration) => get(id("registration", registration)),
      findByClaimToken: (hash) => findByKey(id("claim", hash)),
      findByAttemptToken: (hash) => findByKey(id("attempt", hash)),
      findByProvider: (issuer, subject) => findByKey(id("provider", issuer, subject)),
      async save(registration) {
        const version = registration.version;
        const next = { ...registration, version: version + 1 };
        const saved = await col.replaceOne({ _id: registrationId(registration), version }, registrationRow(next));
        if (!saved.matchedCount) throw new StaleWrite();
        registration.version = next.version;
      },
    },
    grants: {
      createCode: (code) => put(id("code", code.codeHash), code, code.expiresAt),
      findCode: (hash) => get(id("code", hash)),
      takeCode: (hash) => take(id("code", hash)),
      createRefreshToken: async (token) =>
        put(id("refresh", token.tokenHash), token, token.expiresAt, [await personKey(token.person.id)]),
      findRefreshToken: (hash) => get(id("refresh", hash)),
      takeRefreshToken: (hash) => take(id("refresh", hash)),
      // A token stored before tokens were listed has no key and is not found here. It gets one
      // the next time the agent uses it, since every use stores a new token.
      async listRefreshTokens(personId) {
        const found = await col.find({ keys: await personKey(personId) }).toArray();
        return found
          .map((row) => (row.data ? decode<RefreshToken>(row.data) : null))
          .filter((token): token is RefreshToken => token?.person.id === personId);
      },
    },
    credentials: {
      find: async (owner) => get(id("credential", await sha256Hex(owner))),
      save: async (credential) => put(id("credential", await sha256Hex(credential.owner)), credential),
      async delete(owner) {
        await col.deleteOne({ _id: id("credential", await sha256Hex(owner)) });
      },
    },
    counters: {
      async increment(key, expiresAt) {
        const current = now();
        // A counter must outlive the moment it is made, or every caller would find it expired
        // and start it again at one. So an expiry that has already passed is moved just ahead.
        const expires = new Date(Math.max(expiresAt.getTime(), current.getTime() + 1000));
        // MongoDB removes an expired counter late, so one found expired is started again here.
        // A counter that does not exist has no `expires`, which sorts before every date.
        const live = { $gt: ["$expires", current] };
        const row = await again(() =>
          col.findOneAndUpdate(
            { _id: id("counter", key) },
            [
              {
                $set: {
                  // Literal, or a scope that starts with "$" would be read as the name of a field.
                  scope: { $literal: scope },
                  total: { $cond: [live, { $add: ["$total", 1] }, 1] },
                  expires: { $cond: [live, "$expires", expires] },
                },
              },
            ],
            { upsert: true, returnDocument: "after", includeResultMetadata: false },
          ),
        );
        if (!row) throw new Error("mongoStorage: a counter could not be updated.");
        return Number(row.total);
      },
      async read(key) {
        const row = await col.findOne({ _id: id("counter", key) });
        return row?.expires && row.expires > now() ? Number(row.total) : 0;
      },
    },
  };
}
