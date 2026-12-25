import { sha256Hex } from "./encoding.js";
import type { Storage } from "./storage.js";

/** Storage as one issuer sees it. A record made under another issuer reads as not there. */
export function scopedStorage(storage: Storage, issuer: string): Storage {
  // A deployment should give each issuer its own storage. This is for the one that does not:
  // a code, token, registration or key from one issuer must never be honored at another.
  const mine = <T extends { issuer: string }>(record: T | null): T | null =>
    record && record.issuer === issuer ? record : null;
  let tag: Promise<string> | undefined;
  const counterKey = async (key: string) => `${(await (tag ??= sha256Hex(issuer))).slice(0, 16)}:${key}`;
  const { registrations, grants, credentials, counters } = storage;

  return {
    platforms: storage.platforms,
    providers: storage.providers,
    agents: storage.agents,
    registrations: {
      create: (registration) => registrations.create(registration),
      save: (registration) => registrations.save(registration),
      find: async (id) => mine(await registrations.find(id)),
      findByClaimToken: async (hash) => mine(await registrations.findByClaimToken(hash)),
      findByAttemptToken: async (hash) => mine(await registrations.findByAttemptToken(hash)),
      findByProvider: async (providerIssuer, subject) => mine(await registrations.findByProvider(providerIssuer, subject)),
    },
    grants: {
      createCode: (code) => grants.createCode(code),
      findCode: async (hash) => mine(await grants.findCode(hash)),
      // Looked at before it is taken, so another issuer's code is left where it is.
      takeCode: async (hash) => (mine(await grants.findCode(hash)) ? mine(await grants.takeCode(hash)) : null),
      createRefreshToken: (token) => grants.createRefreshToken(token),
      findRefreshToken: async (hash) => mine(await grants.findRefreshToken(hash)),
      takeRefreshToken: async (hash) =>
        mine(await grants.findRefreshToken(hash)) ? mine(await grants.takeRefreshToken(hash)) : null,
      // The same person ID at another issuer is someone else's account.
      listRefreshTokens: async (personId) =>
        (await grants.listRefreshTokens(personId)).filter((token) => token.issuer === issuer),
    },
    credentials: {
      find: async (owner) => mine(await credentials.find(owner)),
      save: (credential) => credentials.save(credential),
      delete: (owner) => credentials.delete(owner),
    },
    counters: {
      increment: async (key, expiresAt) => counters.increment(await counterKey(key), expiresAt),
      read: async (key) => counters.read(await counterKey(key)),
    },
  };
}
