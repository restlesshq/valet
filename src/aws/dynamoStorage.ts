import { ConditionalCheckFailedException, type DynamoDBClient } from "@aws-sdk/client-dynamodb";
import {
  DeleteCommand,
  DynamoDBDocumentClient,
  GetCommand,
  PutCommand,
  QueryCommand,
  UpdateCommand,
} from "@aws-sdk/lib-dynamodb";

import { sha256Hex } from "../encoding.js";
import { StaleWrite, type Agent, type Platform, type Provider, type RefreshToken, type Registration, type Storage } from "../storage.js";
import { checkPlatforms, checkProviders } from "../trust.js";
import { decode, encode } from "../adapters/records.js";
import { methods, optionalFunc, settingsOf, text } from "../validate.js";

export interface DynamoStorageOptions {
  client: DynamoDBClient;
  /** A table with string keys `pk` and `sk`, and time to live on the number attribute `expires`. */
  table: string;
  /** Trusted WAG platforms and auth.md providers come from configuration, not from the table. */
  platforms?: Platform[];
  providers?: Provider[];
  now?: () => Date;
}

const SK = "-";
/** Sorts apart from every agent, whose sort key is a hex digest. */
const COUNT_SK = "#count";
// DynamoDB removes expired items late, sometimes by days. This only bounds what is kept, and
// every expiry that matters is checked again by the code that reads the record.
const KEEP_AFTER_EXPIRY_SECONDS = 3600;

const expiry = (date: Date | undefined) =>
  date ? { expires: Math.floor(date.getTime() / 1000) + KEEP_AFTER_EXPIRY_SECONDS } : {};

/** Storage in one DynamoDB table. Every read is a consistent read, so a write is seen at once. */
export function dynamoStorage(options: DynamoStorageOptions): Storage {
  settingsOf("dynamoStorage", options, ["client", "table", "platforms", "providers", "now"]);
  methods("dynamoStorage.client", options.client, ["send"]);
  text("dynamoStorage.table", options.table);
  optionalFunc("dynamoStorage.now", options.now);
  checkPlatforms(options.platforms ?? []);
  checkProviders(options.providers ?? []);
  const platforms = structuredClone(options.platforms ?? []);
  const providers = structuredClone(options.providers ?? []);

  const now = options.now ?? (() => new Date());
  const TableName = options.table;
  const db = DynamoDBDocumentClient.from(options.client, { marshallOptions: { removeUndefinedValues: true } });

  async function get<T>(pk: string, sk = SK): Promise<T | null> {
    const { Item } = await db.send(new GetCommand({ TableName, Key: { pk, sk }, ConsistentRead: true }));
    return Item?.data ? decode<T>(Item.data as string) : null;
  }

  async function put(pk: string, record: unknown, expires?: Date): Promise<void> {
    await db.send(new PutCommand({ TableName, Item: { pk, sk: SK, data: encode(record), ...expiry(expires) } }));
  }

  /** Read and delete in one request, which is what makes a code or token single use. */
  async function take<T>(pk: string): Promise<T | null> {
    const { Attributes } = await db.send(new DeleteCommand({ TableName, Key: { pk, sk: SK }, ReturnValues: "ALL_OLD" }));
    return Attributes?.data ? decode<T>(Attributes.data as string) : null;
  }

  // A registration is found by a secret through a pointer item. A pointer can outlive the value
  // it was written for, so the registration it leads to is always checked against the secret.
  const pointers = async (registration: Registration): Promise<string[]> => [
    ...(registration.claimTokenHash ? [`claim#${registration.claimTokenHash}`] : []),
    ...(registration.attempt ? [`attempt#${registration.attempt.tokenHash}`] : []),
    ...(registration.provider ? [await providerKey(registration.provider.issuer, registration.provider.subject)] : []),
  ];

  const providerKey = async (issuer: string, subject: string) =>
    `provider#${await sha256Hex(JSON.stringify([issuer, subject]))}`;

  /** `expected` is the version the stored record must still have, or null for a record that must not exist. */
  async function writeRegistration(registration: Registration, expected: number | null): Promise<void> {
    // An unclaimed registration is dropped after its window. A claimed one is kept.
    const expires = registration.claimedBy ? undefined : registration.expiresAt;
    const item = { pk: `reg#${registration.id}`, sk: SK, data: encode(registration), ...expiry(expires) };
    try {
      await db.send(
        new PutCommand({
          TableName,
          Item: { ...item, version: registration.version },
          // The version sits beside the record, so the check and the write are one request.
          ConditionExpression: expected === null ? "attribute_not_exists(pk)" : "#version = :expected",
          ...(expected === null
            ? {}
            : { ExpressionAttributeNames: { "#version": "version" }, ExpressionAttributeValues: { ":expected": expected } }),
        }),
      );
    } catch (error) {
      if (error instanceof ConditionalCheckFailedException) throw new StaleWrite();
      throw error;
    }
    const pointerExpires = expires ?? registration.claimTokenExpiresAt;
    for (const pk of await pointers(registration)) {
      await put(pk, { id: registration.id }, pk.startsWith("provider#") ? expires : pointerExpires);
    }
  }

  async function followPointer(pk: string, matches: (registration: Registration) => boolean) {
    const pointer = await get<{ id: string }>(pk);
    const registration = pointer ? await get<Registration>(`reg#${pointer.id}`) : null;
    return registration && matches(registration) ? registration : null;
  }

  // A person's refresh tokens are found through pointer items that share one partition, with the
  // token's hash as the sort key. That needs no index on the table. A pointer is written before its
  // token and removed after it, so it can be there with no token, and never the other way round.
  const personPk = async (personId: string) => `person#${await sha256Hex(personId)}`;

  async function listRefreshTokens(personId: string): Promise<RefreshToken[]> {
    const pk = await personPk(personId);
    const hashes: string[] = [];
    let start: Record<string, unknown> | undefined;
    do {
      const page = await db.send(
        new QueryCommand({
          TableName,
          KeyConditionExpression: "pk = :pk",
          ExpressionAttributeValues: { ":pk": pk },
          ProjectionExpression: "sk",
          ConsistentRead: true,
          ExclusiveStartKey: start,
        }),
      );
      for (const item of page.Items ?? []) hashes.push(item.sk as string);
      start = page.LastEvaluatedKey;
    } while (start);
    // A pointer whose token is gone is left for its expiry to remove. Deleting it here could
    // take away one whose token is just about to be written.
    const tokens = await Promise.all(hashes.map((hash) => get<RefreshToken>(`refresh#${hash}`)));
    return tokens.filter((token): token is RefreshToken => token?.person.id === personId);
  }

  /** The number of agents a platform has, kept as one item beside them. */
  async function readCount(platformId: string): Promise<number> {
    const pk = `agents#${platformId}`;
    const { Item } = await db.send(new GetCommand({ TableName, Key: { pk, sk: COUNT_SK }, ConsistentRead: true }));
    if (Item) return Number(Item.total ?? 0);
    // No count yet. Agents may be there from before it was kept, so it starts from the rows.
    let total = 0;
    let start: Record<string, unknown> | undefined;
    do {
      const page = await db.send(
        new QueryCommand({
          TableName,
          KeyConditionExpression: "pk = :pk",
          ExpressionAttributeValues: { ":pk": pk },
          Select: "COUNT",
          ConsistentRead: true,
          ExclusiveStartKey: start,
        }),
      );
      total += page.Count ?? 0;
      start = page.LastEvaluatedKey;
    } while (start);
    try {
      await db.send(
        new PutCommand({ TableName, Item: { pk, sk: COUNT_SK, total }, ConditionExpression: "attribute_not_exists(pk)" }),
      );
    } catch (error) {
      // Another request wrote it first. Theirs stands.
      if (!(error instanceof ConditionalCheckFailedException)) throw error;
      return readCount(platformId);
    }
    return total;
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
        return get<Agent>(`agents#${platformId}`, await sha256Hex(subject));
      },
      async count(platformId) {
        return readCount(platformId);
      },
      async admit(platformId, subject, at, max) {
        const key = { pk: `agents#${platformId}`, sk: await sha256Hex(subject) };
        const existing = await get<Agent>(key.pk, key.sk);
        if (existing) {
          const seen: Agent = { ...existing, lastSeenAt: at };
          await db.send(new PutCommand({ TableName, Item: { ...key, data: encode(seen) } }));
          return true;
        }
        // A new agent takes a place in the count first, and the count refuses to pass the cap.
        // That one conditional write is what holds the cap when many arrive together.
        await readCount(platformId);
        const countKey = { pk: key.pk, sk: COUNT_SK };
        try {
          await db.send(
            new UpdateCommand({
              TableName,
              Key: countKey,
              UpdateExpression: "ADD #total :one",
              ...(max === undefined ? {} : { ConditionExpression: "attribute_not_exists(#total) OR #total < :max" }),
              ExpressionAttributeNames: { "#total": "total" },
              ExpressionAttributeValues: { ":one": 1, ...(max === undefined ? {} : { ":max": max }) },
            }),
          );
        } catch (error) {
          if (!(error instanceof ConditionalCheckFailedException)) throw error;
          // Full. Unless this same agent got in a moment ago, on another request.
          return (await get<Agent>(key.pk, key.sk)) !== null;
        }
        try {
          const agent: Agent = { platformId, subject, firstSeenAt: at, lastSeenAt: at };
          await db.send(
            new PutCommand({ TableName, Item: { ...key, data: encode(agent) }, ConditionExpression: "attribute_not_exists(pk)" }),
          );
        } catch (error) {
          if (!(error instanceof ConditionalCheckFailedException)) throw error;
          // Another request added this agent first. The place taken for it here is given back.
          await db.send(
            new UpdateCommand({
              TableName,
              Key: countKey,
              UpdateExpression: "ADD #total :minus",
              ExpressionAttributeNames: { "#total": "total" },
              ExpressionAttributeValues: { ":minus": -1 },
            }),
          );
        }
        return true;
      },
    },
    registrations: {
      async create(registration) {
        await writeRegistration(registration, null);
      },
      async find(id) {
        return get<Registration>(`reg#${id}`);
      },
      async findByClaimToken(hash) {
        return followPointer(`claim#${hash}`, (registration) => registration.claimTokenHash === hash);
      },
      async findByAttemptToken(hash) {
        return followPointer(`attempt#${hash}`, (registration) => registration.attempt?.tokenHash === hash);
      },
      async findByProvider(issuer, subject) {
        return followPointer(
          await providerKey(issuer, subject),
          (registration) => registration.provider?.issuer === issuer && registration.provider.subject === subject,
        );
      },
      async save(registration) {
        const expected = registration.version;
        registration.version += 1;
        try {
          await writeRegistration(registration, expected);
        } catch (error) {
          registration.version = expected;
          throw error;
        }
      },
    },
    grants: {
      async createCode(code) {
        await put(`code#${code.codeHash}`, code, code.expiresAt);
      },
      async findCode(hash) {
        return get(`code#${hash}`);
      },
      async takeCode(hash) {
        return take(`code#${hash}`);
      },
      async createRefreshToken(token) {
        const pointer = { pk: await personPk(token.person.id), sk: token.tokenHash, ...expiry(token.expiresAt) };
        await db.send(new PutCommand({ TableName, Item: pointer }));
        await put(`refresh#${token.tokenHash}`, token, token.expiresAt);
      },
      async findRefreshToken(hash) {
        return get(`refresh#${hash}`);
      },
      async takeRefreshToken(hash) {
        const token = await take<RefreshToken>(`refresh#${hash}`);
        if (!token) return null;
        try {
          await db.send(new DeleteCommand({ TableName, Key: { pk: await personPk(token.person.id), sk: hash } }));
        } catch {
          // The token is spent either way, and a pointer left behind leads nowhere. Failing here
          // would lose the agent its sign-in over a row that expires by itself.
        }
        return token;
      },
      listRefreshTokens,
    },
    credentials: {
      async find(owner) {
        return get(`credential#${await sha256Hex(owner)}`);
      },
      async save(credential) {
        await put(`credential#${await sha256Hex(credential.owner)}`, credential);
      },
      async delete(owner) {
        await db.send(new DeleteCommand({ TableName, Key: { pk: `credential#${await sha256Hex(owner)}`, sk: SK } }));
      },
    },
    counters: {
      async increment(key, expiresAt) {
        const Key = { pk: `counter#${key}`, sk: SK };
        const names = { "#total": "total", "#expires": "expires" };
        // Whole seconds, rounded so that a counter always outlives the second it is made in.
        // One that looked expired at once would be started again by every caller and never count.
        const current = Math.floor(now().getTime() / 1000);
        const expires = Math.max(Math.ceil(expiresAt.getTime() / 1000), current + 1);
        // DynamoDB removes an expired counter late, so one found expired is started again here.
        // Each step is a single conditional request, and a lost race simply goes round again.
        for (let attempt = 0; attempt < 5; attempt++) {
          try {
            const { Attributes } = await db.send(
              new UpdateCommand({
                TableName,
                Key,
                UpdateExpression: "ADD #total :one SET #expires = if_not_exists(#expires, :expires)",
                ConditionExpression: "attribute_not_exists(#expires) OR #expires > :now",
                ExpressionAttributeNames: names,
                ExpressionAttributeValues: { ":one": 1, ":expires": expires, ":now": current },
                ReturnValues: "UPDATED_NEW",
              }),
            );
            return Number(Attributes?.total ?? 1);
          } catch (error) {
            if (!(error instanceof ConditionalCheckFailedException)) throw error;
          }
          try {
            await db.send(
              new UpdateCommand({
                TableName,
                Key,
                UpdateExpression: "SET #total = :one, #expires = :expires",
                ConditionExpression: "#expires <= :now",
                ExpressionAttributeNames: names,
                ExpressionAttributeValues: { ":one": 1, ":expires": expires, ":now": current },
              }),
            );
            return 1;
          } catch (error) {
            if (!(error instanceof ConditionalCheckFailedException)) throw error;
          }
        }
        throw new Error("dynamoStorage: a counter could not be updated.");
      },
      async read(key) {
        const { Item } = await db.send(
          new GetCommand({ TableName, Key: { pk: `counter#${key}`, sk: SK }, ConsistentRead: true }),
        );
        if (!Item || Number(Item.expires) <= Math.floor(now().getTime() / 1000)) return 0;
        return Number(Item.total ?? 0);
      },
    },
  };
}
