import type { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import {
  DeleteCommand,
  DynamoDBDocumentClient,
  GetCommand,
  PutCommand,
  QueryCommand,
  UpdateCommand,
} from "@aws-sdk/lib-dynamodb";

import { sha256Hex } from "../encoding.js";
import type { Agent, Platform, Provider, Registration, Storage } from "../storage.js";
import { checkPlatforms, checkProviders } from "../trust.js";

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
// DynamoDB removes expired items late, sometimes by days. This only bounds what is kept, and
// every expiry that matters is checked again by the code that reads the record.
const KEEP_AFTER_EXPIRY_SECONDS = 3600;

/** Records are stored as JSON. Dates are tagged, so they come back as dates. */
function encode(record: unknown): string {
  return JSON.stringify(record, function (this: Record<string, unknown>, key, value) {
    const raw = this[key];
    return raw instanceof Date ? { $date: raw.toISOString() } : value;
  });
}

function decode<T>(data: string): T {
  return JSON.parse(data, (_key, value) =>
    value && typeof value === "object" && typeof value.$date === "string" ? new Date(value.$date) : value,
  ) as T;
}

const expiry = (date: Date | undefined) =>
  date ? { expires: Math.floor(date.getTime() / 1000) + KEEP_AFTER_EXPIRY_SECONDS } : {};

/** Storage in one DynamoDB table. Every read is a consistent read, so a write is seen at once. */
export function dynamoStorage(options: DynamoStorageOptions): Storage {
  const platforms = structuredClone(options.platforms ?? []);
  const providers = structuredClone(options.providers ?? []);
  checkPlatforms(platforms);
  checkProviders(providers);

  const now = options.now ?? (() => new Date());
  const TableName = options.table;
  const db = DynamoDBDocumentClient.from(options.client, { marshallOptions: { removeUndefinedValues: true } });

  async function get<T>(pk: string, sk = SK): Promise<T | null> {
    const { Item } = await db.send(new GetCommand({ TableName, Key: { pk, sk }, ConsistentRead: true }));
    return Item?.data ? decode<T>(Item.data as string) : null;
  }

  async function put(pk: string, record: unknown, expires?: Date, condition?: string): Promise<void> {
    await db.send(
      new PutCommand({
        TableName,
        Item: { pk, sk: SK, data: encode(record), ...expiry(expires) },
        ...(condition ? { ConditionExpression: condition } : {}),
      }),
    );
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

  async function writeRegistration(registration: Registration, condition: string): Promise<void> {
    // An unclaimed registration is dropped after its window. A claimed one is kept.
    const expires = registration.claimedBy ? undefined : registration.expiresAt;
    await put(`reg#${registration.id}`, registration, expires, condition);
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

  return {
    platforms: {
      async findByIssuer(issuer) {
        return structuredClone(platforms.filter((platform) => platform.issuer === issuer));
      },
    },
    providers: {
      async findByIssuer(issuer) {
        return structuredClone(providers.find((provider) => provider.issuer === issuer) ?? null);
      },
    },
    agents: {
      async find(platformId, subject) {
        return get<Agent>(`agents#${platformId}`, await sha256Hex(subject));
      },
      async count(platformId) {
        let total = 0;
        let start: Record<string, unknown> | undefined;
        do {
          const page = await db.send(
            new QueryCommand({
              TableName,
              KeyConditionExpression: "pk = :pk",
              ExpressionAttributeValues: { ":pk": `agents#${platformId}` },
              Select: "COUNT",
              ConsistentRead: true,
              ExclusiveStartKey: start,
            }),
          );
          total += page.Count ?? 0;
          start = page.LastEvaluatedKey;
        } while (start);
        return total;
      },
      async seen(platformId, subject, at) {
        const key = { pk: `agents#${platformId}`, sk: await sha256Hex(subject) };
        const existing = await get<Agent>(key.pk, key.sk);
        const agent: Agent = { platformId, subject, firstSeenAt: existing?.firstSeenAt ?? at, lastSeenAt: at };
        await db.send(new PutCommand({ TableName, Item: { ...key, data: encode(agent) } }));
      },
    },
    registrations: {
      async create(registration) {
        await writeRegistration(registration, "attribute_not_exists(pk)");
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
        await writeRegistration(registration, "attribute_exists(pk)");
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
        await put(`refresh#${token.tokenHash}`, token, token.expiresAt);
      },
      async findRefreshToken(hash) {
        return get(`refresh#${hash}`);
      },
      async takeRefreshToken(hash) {
        return take(`refresh#${hash}`);
      },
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
        // ADD is atomic on the server, so two requests can never both read the same total.
        const { Attributes } = await db.send(
          new UpdateCommand({
            TableName,
            Key: { pk: `counter#${key}`, sk: SK },
            UpdateExpression: "ADD #total :one SET #expires = if_not_exists(#expires, :expires)",
            ExpressionAttributeNames: { "#total": "total", "#expires": "expires" },
            ExpressionAttributeValues: { ":one": 1, ":expires": Math.floor(expiresAt.getTime() / 1000) },
            ReturnValues: "UPDATED_NEW",
          }),
        );
        return Number(Attributes?.total ?? 1);
      },
      async read(key) {
        const { Item } = await db.send(
          new GetCommand({ TableName, Key: { pk: `counter#${key}`, sk: SK }, ConsistentRead: true }),
        );
        if (!Item || Number(Item.expires) * 1000 <= now().getTime()) return 0;
        return Number(Item.total ?? 0);
      },
    },
  };
}
