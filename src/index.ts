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

export { isValidChallenge, verifyPkceS256 } from "./oauth/pkce.js";
export { isAgentClientId, redirectUriAllowed, resolveAgentClient, type AgentClient } from "./oauth/agentClient.js";
export {
  CLIENT_ASSERTION_ALGS,
  CLIENT_ASSERTION_TYPE,
  ClientAssertionError,
  verifyClientAssertion,
  type VerifyClientAssertionInput,
} from "./oauth/clientAssertion.js";
export {
  findAgentKey,
  loadAgentIdentity,
  loadAgentKeys,
  type AgentIdentity,
  type FetchAgentJson,
} from "./poppy/agentIdentity.js";
export { AgentDocumentError, createAgentFetcher, type AgentFetcherOptions } from "./poppy/fetchAgentDocument.js";
export {
  PoppySessionError,
  verifyPoppySession,
  type PoppyErrorCode,
  type VerifiedPoppySession,
  type VerifyPoppySessionInput,
} from "./poppy/session.js";
