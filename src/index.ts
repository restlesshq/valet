export { createValet, type Valet } from "./valet.js";
export type { Lifetimes, Limits, Scope, ValetConfig, ValetEvent } from "./config.js";

export type { Identity, Person } from "./identity.js";
export type { Keys } from "./keys.js";
export type {
  Agent,
  AgentStore,
  ClaimAttempt,
  CounterStore,
  IssuerKeys,
  Platform,
  PlatformStore,
  Provider,
  ProviderStore,
  Registration,
  RegistrationKind,
  RegistrationStore,
  Storage,
} from "./storage.js";

export { memoryStorage, type MemoryStorageOptions } from "./adapters/memoryStorage.js";
export { generateSigningKey, localKeys, type LocalKeysOptions } from "./adapters/localKeys.js";

export { checkPlatforms, checkProviders } from "./trust.js";
export { createKeyCache, type KeyCache } from "./jwt/issuerKeys.js";
export { hasScope, subjectOf, type AccessTokenClaims, type Principal } from "./token/accessToken.js";
