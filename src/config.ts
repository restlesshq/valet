import type { Identity } from "./identity.js";
import type { KeyCache } from "./jwt/issuerKeys.js";
import { createKeyCache } from "./jwt/issuerKeys.js";
import type { Keys } from "./keys.js";
import type { FetchAgentJson } from "./poppy/agentIdentity.js";
import { createAgentFetcher } from "./poppy/fetchAgentDocument.js";
import type { RegistrationKind, Storage } from "./storage.js";
import { isIssuerIdentifier } from "./trust.js";

/** One permission an agent can hold. */
export interface Scope {
  name: string;
  /** Shown to the person approving, so write it for them. */
  description: string;
  /** True when the scope lets an agent change things. A person must tick it. */
  write?: boolean;
}

export interface Lifetimes {
  accessTokenSeconds: number;
  /** How long an auth.md identity assertion can be exchanged for tokens. */
  identityAssertionSeconds: number;
  authCodeSeconds: number;
  /** A refresh token unused for this long stops working. */
  refreshTokenSeconds: number;
  claimWindowSeconds: number;
  userCodeSeconds: number;
  pollIntervalSeconds: number;
  /** The oldest sign-in at a provider that an ID-JAG may rest on. */
  maxAuthAgeSeconds: number;
  /** The furthest ahead an incoming assertion may expire. */
  maxAssertionSeconds: number;
  clockSkewSeconds: number;
}

export interface Limits {
  /** New registrations an hour with no provider behind them, in total and per address. */
  openRegistrationsPerHour: number;
  openRegistrationsPerHourPerIp: number;
  /** ID-JAG registrations an hour, in total and per address. */
  providerRegistrationsPerHour: number;
  providerRegistrationsPerHourPerIp: number;
  /** Wrong codes allowed before a claim link stops working. */
  userCodeAttempts: number;
  /** Requests a minute from one address that can cost a fetch of a URL the caller chose. */
  agentFetchesPerMinutePerIp: number;
}

export type ValetEvent =
  | { type: "token.issued"; standard: "wag" | "auth.md" | "poppy"; subject: string; scopes: string[] }
  | { type: "signin.approved"; clientId: string; personId: string; scopes: string[] }
  /** An agent's documents or signature did not check out. `detail` is for the owner only. */
  | { type: "agent.refused"; where: "authorize" | "token" | "session"; detail: string }
  | { type: "registration.created"; registrationId: string; kind: RegistrationKind }
  | { type: "claim.requested"; registrationId: string }
  | { type: "claim.confirmed"; registrationId: string; personId: string };

export interface ValetConfig {
  /** Where Valet is served, and its issuer identifier. No trailing slash. */
  issuer: string;
  /** The API's identifier: the audience of every access token. Defaults to `issuer`. */
  resource?: string;
  /** The API's name, shown to the person approving. */
  name: string;
  scopes: Scope[];
  storage: Storage;
  keys: Keys;
  /** Without it nobody can approve, so only WAG and anonymous agents get in. */
  identity?: Identity;
  /** Let agents register with no person behind them, limited to these read scopes. */
  anonymous?: { scopes: string[] };
  lifetimes?: Partial<Lifetimes>;
  limits?: Partial<Limits>;
  /** The caller's address, for per-address limits. Read it from a header you trust. */
  clientIp?: (request: Request) => string | undefined;
  onEvent?: (event: ValetEvent) => void;
  onError?: (error: unknown) => void;
  /** Used to fetch the keys of trusted issuers. */
  fetch?: typeof fetch;
  /** Fetches a Personal Agent's metadata and keys. The default refuses private addresses. */
  agentFetch?: FetchAgentJson;
  /** Share one between Valet instances to keep fetched keys across calls. */
  keyCache?: KeyCache;
  now?: () => Date;
}

const DEFAULT_LIFETIMES: Lifetimes = {
  accessTokenSeconds: 300,
  identityAssertionSeconds: 3600,
  authCodeSeconds: 60,
  refreshTokenSeconds: 30 * 24 * 3600,
  claimWindowSeconds: 24 * 3600,
  userCodeSeconds: 600,
  pollIntervalSeconds: 5,
  maxAuthAgeSeconds: 3600,
  maxAssertionSeconds: 3600,
  clockSkewSeconds: 60,
};

const DEFAULT_LIMITS: Limits = {
  openRegistrationsPerHour: 100,
  openRegistrationsPerHourPerIp: 5,
  providerRegistrationsPerHour: 1000,
  providerRegistrationsPerHourPerIp: 60,
  userCodeAttempts: 5,
  agentFetchesPerMinutePerIp: 30,
};

/** A checked config with every default filled in. */
export interface Context {
  issuer: string;
  resource: string;
  name: string;
  /** The path Valet is mounted at, with no trailing slash. Empty at the root. */
  basePath: string;
  scopes: Scope[];
  scopeNames: Set<string>;
  storage: Storage;
  keys: Keys;
  identity: Identity | null;
  anonymousScopes: string[] | null;
  lifetimes: Lifetimes;
  limits: Limits;
  clientIp: (request: Request) => string | undefined;
  emit: (event: ValetEvent) => void;
  onError: (error: unknown) => void;
  keyCache: KeyCache;
  agentFetch: FetchAgentJson;
  /** True when the issuer is http on this machine. A local test agent is then allowed too. */
  local: boolean;
  now: () => Date;
  /** The current time in whole seconds. */
  nowSeconds: () => number;
}

// RFC 6749 section 3.3: printable ASCII with no space, quote or backslash.
const SCOPE_TOKEN = /^[\x21\x23-\x5B\x5D-\x7E]+$/;

export function createContext(config: ValetConfig): Context {
  if (!isIssuerIdentifier(config.issuer) || config.issuer.endsWith("/")) {
    throw new Error("Valet: issuer must be an https URL with no query, fragment or trailing slash.");
  }
  if (!config.name) throw new Error("Valet: name is required.");
  if (config.scopes.length === 0) throw new Error("Valet: at least one scope is required.");

  const scopeNames = new Set<string>();
  for (const scope of config.scopes) {
    if (!SCOPE_TOKEN.test(scope.name)) throw new Error(`Valet: "${scope.name}" is not a valid scope name.`);
    if (scopeNames.has(scope.name)) throw new Error(`Valet: scope "${scope.name}" is listed twice.`);
    scopeNames.add(scope.name);
  }

  const anonymousScopes = config.anonymous?.scopes ?? null;
  for (const name of anonymousScopes ?? []) {
    const scope = config.scopes.find((candidate) => candidate.name === name);
    if (!scope) throw new Error(`Valet: anonymous scope "${name}" is not in scopes.`);
    if (scope.write) throw new Error(`Valet: anonymous scope "${name}" is a write scope. A person must grant those.`);
  }
  if (anonymousScopes?.length === 0) throw new Error("Valet: anonymous needs at least one scope.");

  const local = config.issuer.startsWith("http:");
  const now = config.now ?? (() => new Date());
  const onEvent = config.onEvent;
  const onError = config.onError ?? (() => {});

  return {
    issuer: config.issuer,
    resource: config.resource ?? config.issuer,
    name: config.name,
    basePath: new URL(config.issuer).pathname.replace(/\/$/, ""),
    scopes: config.scopes,
    scopeNames,
    storage: config.storage,
    keys: config.keys,
    identity: config.identity ?? null,
    anonymousScopes,
    lifetimes: { ...DEFAULT_LIFETIMES, ...config.lifetimes },
    limits: { ...DEFAULT_LIMITS, ...config.limits },
    clientIp: config.clientIp ?? (() => undefined),
    // A listener that throws must not turn an issued token into a 500.
    emit(event) {
      try {
        onEvent?.(event);
      } catch (error) {
        onError(error);
      }
    },
    onError,
    keyCache: config.keyCache ?? createKeyCache(config.fetch),
    agentFetch: config.agentFetch ?? createAgentFetcher({ allowLoopback: local }),
    local,
    now,
    nowSeconds: () => Math.floor(now().getTime() / 1000),
  };
}
