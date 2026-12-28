import { adapterClientIp } from "./clientIp.js";
import type { Identity, Person } from "./identity.js";
import type { KeyCache } from "./jwt/issuerKeys.js";
import { createKeyCache, guardedKeyFetch } from "./jwt/issuerKeys.js";
import type { Keys } from "./keys.js";
import type { FetchAgentJson } from "./poppy/agentIdentity.js";
import { createAgentFetcher } from "./poppy/fetchAgentDocument.js";
import { defaultUpstreamFetch } from "./forward/upstreamFetch.js";
import { checkedApiKeys, checkedCredential, checkedIdentity, checkedKeyFingerprint, checkedOpenApi, checkedVerifyKey } from "./plugins.js";
import { scopedStorage } from "./scopedStorage.js";
import type { RegistrationKind, Storage } from "./storage.js";
import type { Principal } from "./token/accessToken.js";
import { describe, fail, settingsOf, wholeNumber } from "./validate.js";
import { validateConfig } from "./validateConfig.js";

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
  /** Tell the API who is calling, in headers added to each forwarded call: `Valet-Standard`,
   *  `Valet-Agent`, `Valet-Person` when the agent acts for someone, and `Valet-Scopes`. Off unless
   *  set. A value is percent-encoded wherever it is not visible ASCII. Headers of these names sent
   *  by an agent are always dropped, but the API can only believe them on a call that came through
   *  Valet: it must be reachable through Valet alone, or check the credential Valet sends. */
  callerHeaders?: boolean;
  /** The path under the issuer that calls to your API arrive at. `/api` unless set. `/` takes
   *  every path that is not one of Valet's own, so the API is served from the issuer itself. */
  mount?: string;
  /** Pass each caller's own API key through to your API, and issue no pass. See `PassThrough`. */
  passThrough?: boolean | PassThrough;
  /** Whether a call may go to this machine or a private network, checked as the connection is made.
   *  Left out: false with `passThrough`, true without. Not for use with your own `upstreamFetch`. */
  allowPrivateNetwork?: boolean;
  /** Request headers that are never sent on, beside the ones Valet always drops: a name, or the
   *  start of one followed by `*`. List what your own host adds to a request, such as `x-vercel-*`. */
  dropHeaders?: string[];
  /** The largest request body sent on, in bytes. With `passThrough` it is 10 MB unless set.
   *  Without, there is no limit unless set. */
  maxRequestBytes?: number;
  /** The largest answer passed back, in bytes. With `passThrough` it is 50 MB unless set.
   *  Without, there is no limit unless set. */
  maxResponseBytes?: number;
}

/** One place an API takes a key. A `prefix` is the scheme word in front of it, such as "Bearer ". */
export type KeyPlace =
  | { in: "header"; name: string; prefix?: string }
  | { in: "query"; name: string }
  | { in: "cookie"; name: string };

/** Pass-through: a caller sends the API's own key, and Valet sends it on unchanged and keeps nothing.
 *  No pass is issued or taken, so there is no sign-in, and your API alone decides what a key may do. */
export interface PassThrough {
  /** The places your API takes a key. Any one is enough. Left out, they are read from `openapi`.
   *  With neither, Valet cannot tell a call that lacks a key, and sends every call on. */
  accepts?: KeyPlace[];
  /** Where a person makes a key. Told to a caller that arrives without one. */
  keysUrl?: string;
  /** Say true to run with no `limitCall`. One or the other is required, so that a Valet anyone
   *  can try keys through is never set up by forgetting. */
  unlimited?: boolean;
}

/** The key a call arrived with, as it may be written down. The key itself is never here. */
export interface CallerKey {
  in: "header" | "query" | "cookie";
  /** The header, query parameter or cookie it arrived in. */
  name: string;
  /** The last four characters after "...", or only "..." for a key under 16 characters. */
  masked: string;
  /** What your `keyFingerprint` returned for this key. */
  fingerprint?: string;
}

/** The start of a body, handed to `onCall` when `captureBodies` is set. */
export interface CapturedBody {
  bytes: Uint8Array;
  /** True when the body was longer than what was kept. */
  truncated: boolean;
}

/** One call to the forwarder from start to end, handed to `onCall`. */
export interface CallRecord {
  /** The `X-Request-Id` the call was sent on with, or would have been. */
  requestId: string;
  method: string;
  /** The path under the mount, as your API sees it. */
  path: string;
  /** The query as the caller wrote it, with no "?" in front, less every parameter that holds a key
   *  or is named like one. Empty when there was none. */
  query: string;
  /** The operation in `openapi` this call matched: its path as the document writes it, and its
   *  `operationId` if it has one. Absent with no document, or when nothing in it matched. */
  operation?: { id?: string; path: string };
  /** What the caller was answered with. */
  status: number;
  /** True when the answer is your API's. False when it is Valet's: a refusal, a limit, an API out
   *  of reach, or an answer of the API's that Valet replaced. `upstreamMs` says if the API was reached. */
  forwarded: boolean;
  /** Valet's own error code, when the answer's body is Valet's. */
  error?: string;
  startedAt: Date;
  /** How long your API took to start answering, in milliseconds. Null when it never did. */
  upstreamMs: number | null;
  /** From the call arriving to the last byte of the answer being passed back. */
  durationMs: number;
  /** The size of the body sent on to your API. */
  requestBytes: number;
  /** The size of the body passed back to the caller. */
  responseBytes: number;
  /** False when the answer was cut short: the caller hung up, the API stopped, or a limit was reached. */
  complete: boolean;
  /** The caller's `User-Agent`, cut to 512 characters. Null when the caller's key is in it. */
  userAgent: string | null;
  /** The caller's headers that were sent on to your API, less every one that holds a key or is
   *  named like one: `Authorization`, `Cookie`, `X-API-Key` and whatever your document names. */
  requestHeaders: Record<string, string>;
  /** The answer's headers as the caller was sent them, less any that hands out a credential. */
  responseHeaders: Record<string, string>;
  /** With `passThrough`: the key the call arrived with, masked. Null when it had none. */
  key: CallerKey | null;
  /** Without `passThrough`: who the pass was issued to. Absent when no good pass arrived. */
  subject?: string;
  /** Only with `captureBodies`. Neither is given for a call whose key is under 8 characters:
   *  one that short cannot be found in a body to take it out. */
  requestBody?: CapturedBody;
  responseBody?: CapturedBody;
}

/** A pass-through call about to be sent, handed to `limitCall`. */
export interface CallAttempt {
  requestId: string;
  method: string;
  path: string;
  operation?: { id?: string; path: string };
  userAgent: string | null;
  key: CallerKey | null;
  /** The caller's address, as `clientIp` reports it. */
  ip?: string;
}

/** Resolves to how long the caller must wait, or to nothing when the call may be sent. */
export type CallLimiter = (attempt: CallAttempt) => Promise<{ retryAfterSeconds: number } | null | undefined | void>;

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
  /** Keys one address may have checked by `verifyKey` in a minute. Past it, a pasted key is not
   *  checked and nothing is approved, so the page cannot be used to try keys against your API. */
  keyChecksPerMinutePerIp: number;
  /** The same across every address. It is what still holds when Valet cannot see the caller's
   *  address, which is the case behind a proxy until you name the header the proxy sets. */
  keyChecksPerMinute: number;
  /** Forwarded calls a minute from one caller: one agent for one person, one registration, or
   *  one agent of one platform. Off unless set. */
  callsPerMinutePerCaller?: number;
  /** Forwarded calls a day from one caller that are not a GET, HEAD or OPTIONS. Off unless set. */
  writesPerDayPerCaller?: number;
}

export type ValetEvent =
  | { type: "token.issued"; standard: "wag" | "auth.md" | "poppy"; subject: string; scopes: string[] }
  /** One pass was ended early, by whoever held it. */
  | { type: "token.revoked"; standard: "wag" | "auth.md" | "poppy"; subject: string }
  | { type: "signin.approved"; clientId: string; personId: string; scopes: string[] }
  /** One agent was disconnected from one person, by that person or by the owner for them. */
  | { type: "signin.ended"; clientId: string; personId: string }
  /** The API answered a call. `requestId` is the `X-Request-Id` the call was sent on with, and
   *  `durationMs` is how long the API took to start answering. */
  | { type: "call.forwarded"; subject: string; method: string; path: string; status: number; requestId: string; durationMs: number }
  /** A caller went over a limit on forwarded calls, and this call was not sent to the API.
   *  `clientId` tells a person's agents apart, which `subject` alone does not. */
  | { type: "call.limited"; subject: string; clientId: string; limit: "callsPerMinutePerCaller" | "writesPerDayPerCaller"; method: string; path: string }
  /** An agent's documents or signature did not check out. `detail` is for the owner only. */
  | { type: "agent.refused"; where: "authorize" | "token" | "session"; detail: string }
  | { type: "registration.created"; registrationId: string; kind: RegistrationKind }
  | { type: "claim.requested"; registrationId: string }
  | { type: "claim.confirmed"; registrationId: string; personId: string }
  /** A provider said a person's sign-in there had ended. Everything issued on it stopped working. */
  | { type: "registration.revoked"; registrationId: string; issuer: string }
  /** An account was created on a trusted provider's word, with no person confirming. */
  | { type: "account.created"; registrationId: string; personId: string };

/** Plug point: where people's API keys are kept, when that is not Valet. */
export interface ApiKeys {
  /** The permissions that use the key. It is asked about only when the agent asks for one of them. */
  scopes: string[];
  /** Set when `connect` finds or makes a key by itself. Shown in place of the field to paste one into. */
  automatic?: string;
  /** The last few characters of the key a person has connected, or null. Shown on the page. */
  hint?(person: Person): Promise<string | null>;
  /** Called once a person allows a permission that uses the key, before the agent is given anything.
   *  Keep the key encrypted. If this throws, nothing is approved.
   *
   *  The approval is saved after this returns, and saving can still fail. The person is then told
   *  nothing was approved and may try again, so the key can be connected with no agent approved, and
   *  this can be called more than once with the same key. Make it safe to repeat. */
  connect(approval: KeyApproval): Promise<void>;
}

export interface KeyApproval {
  person: Person;
  /** The key they pasted. Null when `automatic` is set. */
  key: string | null;
  /** The form post, for reading your own session. Its body has been read already. */
  request: Request;
  /** The permissions the person allowed, not the ones the agent asked for. */
  scopes: string[];
  /** The agent the key is being connected for. Use it to keep a key per agent, or to write an audit line. */
  agent: ApprovedAgent;
}

/** The agent a person approved, as far as its standard names it. */
export type ApprovedAgent =
  /** Approved on the consent page. `name` is the one shown there. It is the agent's own word for
   *  itself, so do not trust it for more than display. */
  | { standard: "poppy"; clientId: string; name: string }
  /** Approved on the claim page. auth.md gives an agent no client ID, so its registration stands
   *  for it. `providerIssuer` is set when a trusted provider vouched for the person. */
  | { standard: "auth.md"; registrationId: string; providerIssuer?: string };

/** A key a person just pasted, handed to `verifyKey` before anything is approved. */
export interface KeyCheck {
  /** Who pasted it. With no `identity` this is only an ID for their browser, with no email. */
  person: Person;
  /** The key as it would be sent: trimmed, with any leading "Bearer " removed. */
  key: string;
  /** The form post, for reading your own session. Its body has been read already. */
  request: Request;
}

/** Resolves to true when the key works and false when it does not. The person is asked for another
 *  key on false. If this throws, nothing is approved and the reason goes to `onError`.
 *
 *  Anyone who can submit the approval page can make this run, so keep it to one cheap call to
 *  your API. It is given ten seconds. After that it counts as having failed: nothing is approved,
 *  and the person is told to try again. */
export type KeyVerifier = (check: KeyCheck) => Promise<boolean>;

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
  /** Lets a person connect an API key you keep yourself while they approve an agent. For a Valet with
   *  no `upstream`: with one, Valet asks for the key and keeps it. Leaving the field blank is allowed. */
  apiKeys?: ApiKeys;
  /** Checks a key a person pastes while they are still on the page, so a mistyped one is caught
   *  there and not on the agent's first call. It is a setting of its own, not part of `upstream`
   *  or `apiKeys`, because a key is pasted under either. Not called when the field is left blank. */
  verifyKey?: KeyVerifier;
  /** Whether a Personal Agent's tokens are bound to a key it holds (DPoP, RFC 9449), so a copied
   *  token is useless without that key. An agent that sends a proof gets bound tokens, and one
   *  that sends none gets plain ones. On by default with an `upstream`, where Valet is the one
   *  checking each call. Off by default without one: your own code would have to check the proofs. */
  dpop?: boolean;
  /** Your OpenAPI document. Agents are given a copy whose `servers` is Valet. */
  openapi?: OpenApiDocument | (() => Promise<OpenApiDocument>);
  /** Sends the forwarded call, in place of Valet's own fetch. Yours then decides where a call may
   *  go: with `passThrough` the default refuses private addresses, and one given here is not checked. */
  upstreamFetch?: typeof fetch;
  /** Told of every call to the forwarder once it has ended, sent on or refused. For a log of
   *  your own. Valet does not wait for it, and a call is never held up or failed by it. */
  onCall?: (call: CallRecord) => void | Promise<void>;
  /** Hand `onCall` the first bytes of each request and answer body. Off unless set, because a
   *  body can hold anything: a password, a token, someone's records. */
  captureBodies?: { maxBytes: number };
  /** With `passThrough`: names a caller's key for a log. The one place your code is handed the key.
   *  Never return the key. A keyed hash is best: a plain hash of a short key can be reversed. */
  keyFingerprint?: (key: string) => string | Promise<string>;
  /** With `passThrough`: asked before each call is sent, so you can cap calls by key or address.
   *  Required, unless `passThrough.unlimited`. If it throws or takes over 5 seconds, the call is refused. */
  limitCall?: CallLimiter;
  lifetimes?: Partial<Lifetimes>;
  limits?: Partial<Limits>;
  /** The caller's address, for per-address limits. Defaults to what the built-in adapters report.
   *  Behind a proxy, read the header that proxy sets, and no other. */
  clientIp?: (request: Request) => string | undefined;
  onEvent?: (event: ValetEvent) => void;
  onError?: (error: unknown) => void;
  /** Valet tests its keys and storage on the first request, and refuses to serve if they do not
   *  work. Set to false when you build a Valet per request, and call `check()` yourself at startup. */
  selfCheck?: boolean;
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

// The longest each of these may be, and why going further is a mistake and not a preference.
const CEILINGS: [keyof Lifetimes, number, string][] = [
  ["accessTokenSeconds", 3600, "A gateway that checks a pass by its signature cannot see it revoked, so its lifetime is the damage a stolen one can do."],
  ["authCodeSeconds", 600, "A code is used within seconds. One that lives longer is only useful to someone who stole it."],
  ["clockSkewSeconds", 300, "This much is added to every expiry. More than a few minutes means expired things are accepted."],
  ["pollIntervalSeconds", 60, "An agent waits this long between polls, so a person would wait that long after approving."],
];

const DEFAULT_LIMITS: Limits = {
  openRegistrationsPerHour: 100,
  openRegistrationsPerHourPerIp: 5,
  providerRegistrationsPerHour: 1000,
  providerRegistrationsPerHourPerIp: 60,
  userCodeAttempts: 5,
  agentFetchesPerMinutePerIp: 30,
  keyChecksPerMinutePerIp: 10,
  keyChecksPerMinute: 60,
};

// With pass-through the caller is anyone at all, so a body has a size it may not pass.
const PASS_THROUGH_MAX_REQUEST_BYTES = 10 * 1024 * 1024;
const PASS_THROUGH_MAX_RESPONSE_BYTES = 50 * 1024 * 1024;

// These have no default. Left out, nothing is counted and no call is ever refused for them.
const OPTIONAL_LIMITS = ["callsPerMinutePerCaller", "writesPerDayPerCaller"] as const satisfies readonly (keyof Limits)[];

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
  /** True when a Personal Agent that sends a DPoP proof is issued tokens bound to its key. */
  dpop: boolean;
  anonymousScopes: string[] | null;
  upstream: Upstream | null;
  /** Where under the issuer's path the forwarder is, with no trailing slash. Empty at the root. */
  mount: string;
  /** The forwarder's public address: the issuer and the mount. Null with no upstream. */
  forwarder: string | null;
  /** Set when each caller's own key is passed through. `accepts` is null when the owner named none. */
  passThrough: { accepts: KeyPlace[] | null; keysUrl: string | null } | null;
  /** Checks a request header's lower-cased name against `upstream.dropHeaders`. */
  isOwnerDroppedHeader: (name: string) => boolean;
  maxRequestBytes: number | null;
  maxResponseBytes: number | null;
  onCall: ((call: CallRecord) => void | Promise<void>) | null;
  captureBytes: number | null;
  keyFingerprint: ((key: string) => Promise<string>) | null;
  limitCall: CallLimiter | null;
  credential: CredentialSource | null;
  apiKeys: ApiKeys | null;
  verifyKey: KeyVerifier | null;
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
  selfCheck: boolean;
  now: () => Date;
  /** The current time in whole seconds. */
  nowSeconds: () => number;
}

/** The defaults with the owner's settings over them. Each must be a real, positive number. */
function settings<T extends Lifetimes | Limits>(
  name: string,
  defaults: T,
  given: Partial<T> | undefined,
  optional: readonly string[] = [],
): T {
  const merged = { ...defaults };
  if (given === undefined) return merged;
  for (const [key, value] of Object.entries(settingsOf(name, given, [...Object.keys(defaults), ...optional]))) {
    // An unset or mistyped value must never win. Compared against NaN, every check would pass:
    // codes would not expire, and the limits would not limit.
    if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
      fail(`${name}.${key} must be a positive number. It was ${typeof value === "number" ? value : describe(value)}.`);
    }
    (merged as unknown as Record<string, number>)[key] = value;
  }
  return merged;
}

export function createContext(config: ValetConfig): Context {
  validateConfig(config);
  const parsed = new URL(config.issuer);
  const scopeNames = new Set(config.scopes.map((scope) => scope.name));
  const anonymousScopes = config.anonymous?.scopes ?? null;
  const openapi = config.openapi;
  const upstream = config.upstream ?? null;
  const passThrough = upstream?.passThrough ? (upstream.passThrough === true ? {} : upstream.passThrough) : null;
  // A passed-through key is the caller's own, so there is nobody to sign in and no pass to issue.
  const keySignIn = !config.identity && !!upstream && !config.credential && !passThrough;
  const mount = upstream ? (upstream.mount ?? "/api").replace(/\/$/, "") : "";
  const dropped = (upstream?.dropHeaders ?? []).map((name) => name.toLowerCase());
  const lifetimes = settings("lifetimes", DEFAULT_LIFETIMES, config.lifetimes);
  const limits = settings("limits", DEFAULT_LIMITS, config.limits, OPTIONAL_LIMITS);
  for (const [name, value] of Object.entries(limits)) wholeNumber(`limits.${name}`, value);
  for (const [name, most, why] of CEILINGS) {
    if (lifetimes[name] > most) fail(`lifetimes.${name} must be between 1 and ${most}. ${why}`);
  }
  if (lifetimes.userCodeSeconds > lifetimes.claimWindowSeconds) {
    fail("lifetimes.userCodeSeconds is longer than lifetimes.claimWindowSeconds. A code cannot outlast the claim it belongs to.");
  }
  if (lifetimes.pollIntervalSeconds >= lifetimes.userCodeSeconds) {
    fail("lifetimes.pollIntervalSeconds must be shorter than lifetimes.userCodeSeconds, or an agent could never poll in time.");
  }
  const local = parsed.protocol === "http:";
  const now = config.now ?? (() => new Date());
  const onEvent = config.onEvent;
  // With nothing configured, an error still has to reach someone. Only its text is printed,
  // since an error object can carry the request that caused it.
  const onError = config.onError ?? ((error: unknown) => console.error(error instanceof Error ? (error.stack ?? error.message) : String(error)));

  return {
    issuer: config.issuer,
    resource: config.resource ?? config.issuer,
    name: config.name,
    basePath: new URL(config.issuer).pathname.replace(/\/$/, ""),
    scopes: config.scopes,
    scopeNames,
    storage: scopedStorage(config.storage, config.issuer),
    keys: config.keys,
    identity: config.identity ? checkedIdentity(config.identity, config.issuer) : null,
    keySignIn,
    canSignIn: keySignIn || !!config.identity,
    dpop: (keySignIn || !!config.identity) && (config.dpop ?? !!config.upstream),
    anonymousScopes,
    upstream,
    mount,
    forwarder: upstream ? `${config.issuer}${mount}` : null,
    passThrough: passThrough ? { accepts: passThrough.accepts ?? null, keysUrl: passThrough.keysUrl ?? null } : null,
    isOwnerDroppedHeader: (name) => dropped.some((entry) => (entry.endsWith("*") ? name.startsWith(entry.slice(0, -1)) : name === entry)),
    maxRequestBytes: upstream?.maxRequestBytes ?? (passThrough ? PASS_THROUGH_MAX_REQUEST_BYTES : null),
    maxResponseBytes: upstream?.maxResponseBytes ?? (passThrough ? PASS_THROUGH_MAX_RESPONSE_BYTES : null),
    onCall: config.onCall ?? null,
    captureBytes: config.captureBodies?.maxBytes ?? null,
    keyFingerprint: config.keyFingerprint ? checkedKeyFingerprint(config.keyFingerprint) : null,
    limitCall: config.limitCall ?? null,
    credential: config.credential ? checkedCredential(config.credential) : null,
    apiKeys: config.apiKeys ? checkedApiKeys(config.apiKeys) : null,
    verifyKey: config.verifyKey ? checkedVerifyKey(config.verifyKey) : null,
    openapi: openapi ? checkedOpenApi(openapi) : null,
    upstreamFetch: config.upstreamFetch ?? defaultUpstreamFetch(upstream, !!passThrough),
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
    selfCheck: config.selfCheck ?? true,
    now,
    nowSeconds: () => Math.floor(now().getTime() / 1000),
  };
}
