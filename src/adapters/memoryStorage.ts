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
import { optionalFunc, settingsOf } from "../validate.js";

export interface MemoryStorageOptions {
  platforms?: Platform[];
  providers?: Provider[];
  now?: () => Date;
}

/** Storage that lives in this process: for tests, demos and one small server. */
export function memoryStorage(options: MemoryStorageOptions = {}): Storage {
  settingsOf("memoryStorage", options, ["platforms", "providers", "now"]);
  optionalFunc("memoryStorage.now", options.now);
  checkPlatforms(options.platforms ?? []);
  checkProviders(options.providers ?? []);
  const platforms = structuredClone(options.platforms ?? []);
  const providers = structuredClone(options.providers ?? []);

  const now = options.now ?? (() => new Date());
  const agents = new Map<string, Agent>();
  const registrations = new Map<string, Registration>();
  const counters = new Map<string, { total: number; expiresAt: Date }>();
  const codes = new Map<string, AuthCode>();
  const refreshTokens = new Map<string, RefreshToken>();
  const credentials = new Map<string, StoredCredential>();

  const take = <T>(map: Map<string, T>, hash: string): T | null => {
    const found = map.get(hash) ?? null;
    map.delete(hash);
    return found;
  };

  // JSON keeps the pair unambiguous whatever characters a subject holds.
  const agentKey = (platformId: string, subject: string) => JSON.stringify([platformId, subject]);

  const findRegistration = (match: (registration: Registration) => boolean) => {
    for (const registration of registrations.values()) {
      if (match(registration)) return structuredClone(registration);
    }
    return null;
  };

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
        return structuredClone(agents.get(agentKey(platformId, subject)) ?? null);
      },
      async count(platformId) {
        let total = 0;
        for (const agent of agents.values()) if (agent.platformId === platformId) total++;
        return total;
      },
      async admit(platformId, subject, at, max) {
        const key = agentKey(platformId, subject);
        const existing = agents.get(key);
        if (existing) {
          existing.lastSeenAt = at;
          return true;
        }
        // Nothing is awaited between the count and the insert, so the two are one step.
        let total = 0;
        for (const agent of agents.values()) if (agent.platformId === platformId) total++;
        if (max !== undefined && total >= max) return false;
        agents.set(key, { platformId, subject, firstSeenAt: at, lastSeenAt: at });
        return true;
      },
    },
    registrations: {
      async create(registration) {
        if (registrations.has(registration.id)) throw new StaleWrite();
        registrations.set(registration.id, structuredClone(registration));
      },
      async find(id) {
        return structuredClone(registrations.get(id) ?? null);
      },
      async findByClaimToken(hash) {
        return findRegistration((registration) => registration.claimTokenHash === hash);
      },
      async findByAttemptToken(hash) {
        return findRegistration((registration) => registration.attempt?.tokenHash === hash);
      },
      async findByProvider(issuer, subject) {
        return findRegistration(
          (registration) => registration.provider?.issuer === issuer && registration.provider.subject === subject,
        );
      },
      async save(registration) {
        const stored = registrations.get(registration.id);
        if (!stored) throw new Error("Registration does not exist.");
        if (stored.version !== registration.version) throw new StaleWrite();
        registration.version += 1;
        registrations.set(registration.id, structuredClone(registration));
      },
    },
    grants: {
      async createCode(code) {
        codes.set(code.codeHash, structuredClone(code));
      },
      async findCode(hash) {
        return structuredClone(codes.get(hash) ?? null);
      },
      async takeCode(hash) {
        return take(codes, hash);
      },
      async createRefreshToken(token) {
        refreshTokens.set(token.tokenHash, structuredClone(token));
      },
      async findRefreshToken(hash) {
        return structuredClone(refreshTokens.get(hash) ?? null);
      },
      async takeRefreshToken(hash) {
        return take(refreshTokens, hash);
      },
      async listRefreshTokens(personId) {
        return structuredClone([...refreshTokens.values()].filter((token) => token.person.id === personId));
      },
    },
    credentials: {
      async find(owner) {
        return structuredClone(credentials.get(owner) ?? null);
      },
      async save(credential) {
        credentials.set(credential.owner, structuredClone(credential));
      },
      async delete(owner) {
        credentials.delete(owner);
      },
    },
    counters: {
      async increment(key, expiresAt) {
        const current = now();
        for (const [name, counter] of counters) {
          if (counter.expiresAt <= current) counters.delete(name);
        }
        // A counter must outlive the moment it is made, or every caller would find it expired
        // and start it again at one. So an expiry that has already passed is moved just ahead.
        const soonest = new Date(current.getTime() + 1000);
        const counter = counters.get(key) ?? { total: 0, expiresAt: expiresAt > soonest ? expiresAt : soonest };
        counter.total++;
        counters.set(key, counter);
        return counter.total;
      },
      async read(key) {
        const counter = counters.get(key);
        return counter && counter.expiresAt > now() ? counter.total : 0;
      },
    },
  };
}
