import { adapterClientIp } from "./clientIp.js";
import type { Identity } from "./identity.js";
import type { KeyCache } from "./jwt/issuerKeys.js";
import { createKeyCache, guardedKeyFetch } from "./jwt/issuerKeys.js";
import type { Keys } from "./keys.js";
import type { FetchAgentJson } from "./poppy/agentIdentity.js";
import { createAgentFetcher } from "./poppy/fetchAgentDocument.js";
import { scopedStorage } from "./scopedStorage.js";
import type { RegistrationKind, Storage } from "./storage.js";
import type { Principal } from "./token/accessToken.js";
import { isIssuerIdentifier, isLoopbackHost } from "./trust.js";

/** One permission an agent can hold. */
export interface Scope {
  name: string;
  /** Shown to the person approving, so write it for them. */
  description: string;
  /** True when the scope lets an agent change things. A person must tick it. */
  write?: boolean;
  /** The parts of the API this scope covers, as path prefixes such as "/orders". Without it,
   *  the scope covers every path, and only one viewing and one write scope may do that. */
  paths?: string[];
  /** Told to agents before they ask. Defaults assume the most: a write cannot be undone. */
  changes?: "none" | "reversible" | "irreversible";
  personalData?: boolean;
}

/** Where calls are forwarded, and how the API's own credential is sent with them. */
export interface Upstream {
  /** Your API's base URL. A call to `<issuer>/api/...` is forwarded under it. */
  url: string;
  /** Where the credential goes. Defaults to `Authorization: Bearer <key>`. */
  auth?: { header: string; prefix?: string };
  /** Allow an `http:` address. The credential then crosses that link unencrypted, so it must be private. */
  allowInsecure?: boolean;
  timeoutSeconds?: number;
}

/** Who a call is for, handed to the function that supplies the API's credential. */
export interface CredentialRequest {
  principal: Principal;
  /** The person the agent acts for. Absent for a WAG agent and an unclaimed registration. */
  person?: { id: string; email?: string };
  scopes: string[];
}

/** Returns the credential the API accepts for this caller, or null when there is none. */
export type CredentialSource = (request: CredentialRequest) => Promise<string | null>;

export type OpenApiDocument = Record<string, unknown>;

export interface Lifetimes {
  accessTokenSeconds: number;
  /** How long an auth.md identity assertion can be exchanged for tokens. */
  identityAssertionSeconds: number;
  authCodeSeconds: number;
  /** How long a browser is remembered when the pasted key is the sign-in. */
  keySessionSeconds: number;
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
  /** Failed checks of an agent's documents or signature, a minute from one address, before it is cut off. */
  agentFetchesPerMinutePerIp: number;
}

export type ValetEvent =
  | { type: "token.issued"; standard: "wag" | "auth.md" | "poppy"; subject: string; scopes: string[] }
  | { type: "signin.approved"; clientId: string; personId: string; scopes: string[] }
  | { type: "call.forwarded"; subject: string; method: string; path: string; status: number }
  /** An agent's documents or signature did not check out. `detail` is for the owner only. */
  | { type: "agent.refused"; where: "authorize" | "token" | "session"; detail: string }
  | { type: "registration.created"; registrationId: string; kind: RegistrationKind }
  | { type: "claim.requested"; registrationId: string }
  | { type: "claim.confirmed"; registrationId: string; personId: string }
  /** An account was created on a trusted provider's word, with no person confirming. */
  | { type: "account.created"; registrationId: string; personId: string };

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
  /** Who is approving. Without it the pasted API key is the sign-in, and auth.md's
   *  email and provider flows are off, because nobody's email is ever verified. */
  identity?: Identity;
  /** Let agents register with no person behind them, limited to these read scopes. */
  anonymous?: { scopes: string[] };
  /** Your API. Without it Valet issues tokens and forwards nothing. */
  upstream?: Upstream;
  /** Supplies the API's credential. Without it, each person pastes their own key when approving. */
  credential?: CredentialSource;
  /** Your OpenAPI document. Agents are given a copy whose `servers` is Valet. */
  openapi?: OpenApiDocument | (() => Promise<OpenApiDocument>);
  /** Sends the forwarded call. Pass a guarded fetch when you do not choose the upstream yourself. */
  upstreamFetch?: typeof fetch;
  lifetimes?: Partial<Lifetimes>;
  limits?: Partial<Limits>;
  /** The caller's address, for per-address limits. Defaults to what the built-in adapters report.
   *  Behind a proxy, read the header that proxy sets, and no other. */
  clientIp?: (request: Request) => string | undefined;
  onEvent?: (event: ValetEvent) => void;
  onError?: (error: unknown) => void;
  /** Fetches the keys of trusted issuers. The default refuses private addresses and plain http. */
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
  keySessionSeconds: 30 * 24 * 3600,
  refreshTokenSeconds: 30 * 24 * 3600,
  claimWindowSeconds: 24 * 3600,
  userCodeSeconds: 600,
  pollIntervalSeconds: 5,
  maxAuthAgeSeconds: 3600,
  maxAssertionSeconds: 3600,
  clockSkewSeconds: 60,
};

const MAX_ACCESS_TOKEN_SECONDS = 3600;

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
  /** True when the pasted key is the sign-in: no identity plug-in, and each person brings a key. */
  keySignIn: boolean;
  /** True when a Personal Agent can sign a person in, by either means. */
  canSignIn: boolean;
  anonymousScopes: string[] | null;
  upstream: Upstream | null;
  credential: CredentialSource | null;
  openapi: (() => Promise<OpenApiDocument>) | null;
  upstreamFetch: typeof fetch;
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

/** The defaults with the owner's settings over them. Each must be a real, positive number. */
function settings<T extends Lifetimes | Limits>(name: string, defaults: T, given: Partial<T> | undefined): T {
  const merged = { ...defaults };
  for (const [key, value] of Object.entries(given ?? {})) {
    if (!(key in defaults)) throw new Error(`Valet: ${name}.${key} is not a setting.`);
    // An unset or mistyped value must never win. Compared against NaN, every check would pass:
    // codes would not expire, and the limits would not limit.
    if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
      throw new Error(`Valet: ${name}.${key} must be between 1 and whatever you need. It was ${String(value)}.`);
    }
    (merged as unknown as Record<string, number>)[key] = value;
  }
  return merged;
}

// RFC 6749 section 3.3: printable ASCII with no space, quote or backslash.
const SCOPE_TOKEN = /^[\x21\x23-\x5B\x5D-\x7E]+$/;

export function createContext(config: ValetConfig): Context {
  if (!isIssuerIdentifier(config.issuer) || config.issuer.endsWith("/")) {
    throw new Error("Valet: issuer must be an https URL with no query, fragment or trailing slash.");
  }
  // The issuer is compared as one exact string everywhere, by us and by every agent. A form a
  // URL parser would rewrite, such as an upper-case host, would never match what they compute.
  const parsed = new URL(config.issuer);
  if (`${parsed.origin}${parsed.pathname.replace(/\/$/, "")}` !== config.issuer) {
    throw new Error(`Valet: issuer must be written the way a URL parser would write it: ${parsed.origin}${parsed.pathname.replace(/\/$/, "")}`);
  }
  if (config.resource !== undefined && !URL.canParse(config.resource)) {
    throw new Error("Valet: resource must be an absolute URL.");
  }
  if (!config.name) throw new Error("Valet: name is required.");
  if (config.scopes.length === 0) throw new Error("Valet: at least one scope is required.");

  const scopeNames = new Set<string>();
  for (const scope of config.scopes) {
    if (!SCOPE_TOKEN.test(scope.name)) throw new Error(`Valet: "${scope.name}" is not a valid scope name.`);
    if (scopeNames.has(scope.name)) throw new Error(`Valet: scope "${scope.name}" is listed twice.`);
    scopeNames.add(scope.name);
    for (const path of scope.paths ?? []) {
      if (!/^\/[^?#]*$/.test(path) || (path.length > 1 && path.endsWith("/"))) {
        throw new Error(`Valet: scope "${scope.name}" has the path "${path}". Paths start with "/" and do not end with one.`);
      }
    }
  }
  // Two scopes that each cover every path cannot be told apart when a call arrives, so the
  // consent page would promise a narrower grant than is enforced.
  for (const write of [false, true]) {
    const everywhere = config.scopes.filter((scope) => !!scope.write === write && !scope.paths);
    if (everywhere.length > 1) {
      const names = everywhere.map((scope) => `"${scope.name}"`).join(" and ");
      throw new Error(`Valet: scopes ${names} would each allow the same calls. Give each one \`paths\`, or keep one.`);
    }
  }

  const anonymousScopes = config.anonymous?.scopes ?? null;
  for (const name of anonymousScopes ?? []) {
    const scope = config.scopes.find((candidate) => candidate.name === name);
    if (!scope) throw new Error(`Valet: anonymous scope "${name}" is not in scopes.`);
    if (scope.write) throw new Error(`Valet: anonymous scope "${name}" is a write scope. A person must grant those.`);
  }
  if (anonymousScopes?.length === 0) throw new Error("Valet: anonymous needs at least one scope.");

  if (config.upstream) {
    const upstream = new URL(config.upstream.url);
    if (upstream.protocol !== "https:" && upstream.protocol !== "http:") {
      throw new Error("Valet: upstream.url must be an http or https URL.");
    }
    if (upstream.search || upstream.hash) throw new Error("Valet: upstream.url must not have a query or fragment.");
    if (upstream.username || upstream.password) throw new Error("Valet: upstream.url must not hold a user name or password.");
    if (upstream.protocol === "http:" && !isLoopbackHost(upstream.hostname) && !config.upstream.allowInsecure) {
      throw new Error(
        "Valet: upstream.url is http, so the API's credential would cross the network unencrypted. " +
          "Use https, or set upstream.allowInsecure if that link is private.",
      );
    }
    const header = config.upstream.auth?.header;
    if (header !== undefined && !/^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/.test(header)) {
      throw new Error("Valet: upstream.auth.header is not a valid header name.");
    }
  }
  const openapi = config.openapi;
  const keySignIn = !config.identity && !!config.upstream && !config.credential;
  const lifetimes = settings("lifetimes", DEFAULT_LIFETIMES, config.lifetimes);
  const limits = settings("limits", DEFAULT_LIMITS, config.limits);
  // A pass cannot be taken back once issued, so its lifetime is the damage a stolen one can do.
  if (lifetimes.accessTokenSeconds > MAX_ACCESS_TOKEN_SECONDS) {
    throw new Error(`Valet: lifetimes.accessTokenSeconds must be between 1 and ${MAX_ACCESS_TOKEN_SECONDS}.`);
  }
  const local = parsed.protocol === "http:";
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
    storage: scopedStorage(config.storage, config.issuer),
    keys: config.keys,
    identity: config.identity ?? null,
    keySignIn,
    canSignIn: keySignIn || !!config.identity,
    anonymousScopes,
    upstream: config.upstream ?? null,
    credential: config.credential ?? null,
    openapi: typeof openapi === "function" ? (openapi as () => Promise<OpenApiDocument>) : openapi ? async () => openapi : null,
    upstreamFetch: config.upstreamFetch ?? ((input, init) => fetch(input, init)),
    lifetimes,
    limits,
    clientIp: config.clientIp ?? adapterClientIp,
    // A listener that throws must not turn an issued token into a 500.
    emit(event) {
      try {
        onEvent?.(event);
      } catch (error) {
        onError(error);
      }
    },
    onError,
    keyCache: config.keyCache ?? createKeyCache(config.fetch ?? guardedKeyFetch(local)),
    agentFetch: config.agentFetch ?? createAgentFetcher({ allowLoopback: local }),
    local,
    now,
    nowSeconds: () => Math.floor(now().getTime() / 1000),
  };
}
