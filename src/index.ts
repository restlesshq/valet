export { createValet, type Valet } from "./valet.js";
export type { SignIn } from "./oauth/signins.js";
export type {
  ApiKeys,
  ApprovedAgent,
  CallAttempt,
  CallLimiter,
  CallRecord,
  CallerKey,
  CapturedBody,
  CredentialRequest,
  CredentialSource,
  KeyApproval,
  KeyCheck,
  KeyPlace,
  KeyVerifier,
  Lifetimes,
  Limits,
  OpenApiDocument,
  PassThrough,
  Scope,
  Upstream,
  ValetConfig,
  ValetEvent,
} from "./config.js";

export type { Identity, NewPerson, Person } from "./identity.js";
export type { Keys } from "./keys.js";
export type {
  Agent,
  AgentStore,
  AuthCode,
  ClaimAttempt,
  CounterStore,
  CredentialStore,
  Grant,
  GrantStore,
  IssuerKeys,
  Platform,
  PlatformStore,
  Provider,
  ProviderStore,
  RefreshToken,
  Registration,
  RegistrationKind,
  RegistrationStore,
  Storage,
  StoredCredential,
} from "./storage.js";

export { StaleWrite } from "./storage.js";
export { memoryStorage, type MemoryStorageOptions } from "./adapters/memoryStorage.js";
export { generateSigningKey, localKeys, type LocalKeysOptions } from "./adapters/localKeys.js";

export { checkPlatforms, checkProviders } from "./trust.js";
export { guardedUpstreamFetch } from "./forward/upstreamFetch.js";
export { maskKey } from "./forward/security.js";
export { keyHeaderProblem } from "./forward/headers.js";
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
export { DPOP_ALGS, DpopError, verifyDpopProof, type VerifiedDpopProof, type VerifyDpopProofInput } from "./oauth/dpop.js";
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
export { POPPY_PROTOCOL_VERSION, poppyAudiences, poppyCompanyIdentifier } from "./poppy/document.js";
