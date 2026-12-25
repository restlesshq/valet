import type { JWK } from "jose";

/** How Valet gets the public keys of an issuer it trusts. */
export type IssuerKeys =
  | { jwks: { keys: JWK[] } }
  | { jwksUri: string }
  | { discovery: "oauth" | "oidc" };

/** A WAG platform an admin chose to trust (WAG section 6). */
export interface Platform {
  /** Admin-chosen stable ID. Agent records hang off this, not the issuer. */
  id: string;
  name?: string;
  /** Compared to the assertion's `iss` as one exact string. */
  issuer: string;
  keys: IssuerKeys;
  /** Tells platforms apart when they share one issuer (WAG section 6.3). */
  tenant?: { claim: string; value: string };
  /** The most an agent of this platform can be granted. */
  scopes: string[];
  /** Once this many agents exist, an agent not seen before is refused. */
  maxAgents?: number;
  /** The `typ` header this platform sets on its assertions, if any. */
  assertionType?: string;
}

/** An auth.md agent provider whose ID-JAGs are accepted. */
export interface Provider {
  issuer: string;
  /** Shown to the person approving. Never taken from the provider's token. */
  name: string;
  keys: IssuerKeys;
}

/** One WAG agent. The pair of platform and subject is its identity. */
export interface Agent {
  platformId: string;
  subject: string;
  firstSeenAt: Date;
  lastSeenAt: Date;
}

export type RegistrationKind = "anonymous" | "service_auth" | "identity_assertion";

/** One run of the claim ceremony: a link and a six-digit code. */
export interface ClaimAttempt {
  id: string;
  tokenHash: string;
  codeHash: string;
  expiresAt: Date;
}

/** Thrown by `save` when the stored record changed after this copy was read, and by `create`
 *  when the record already exists. Either way another request got there first. */
export class StaleWrite extends Error {
  constructor() {
    super("The record changed since it was read.");
  }
}

/** An auth.md registration: one agent, and the person it acts for once claimed. */
export interface Registration {
  id: string;
  /** The Valet issuer this belongs to. It is never honored at another. */
  issuer: string;
  /** Raised by storage on every save. A save of a copy with an older number is refused. */
  version: number;
  kind: RegistrationKind;
  createdAt: Date;
  /** Raised when a claim completes, so older assertions and tokens stop working. */
  epoch: number;
  /** What a token for this registration carries today. */
  scopes: string[];
  /** While unclaimed the registration ends here, and may then be deleted. */
  expiresAt?: Date;
  claimTokenHash?: string;
  claimTokenExpiresAt?: Date;
  /** Only the person signed in with this email may complete the claim. */
  claimEmail?: string;
  attempt?: ClaimAttempt;
  /** For an ID-JAG registration: the provider and its ID for the person. */
  provider?: { issuer: string; subject: string };
  claimedBy?: { id: string; email: string };
  claimedAt?: Date;
  /** How many times the person had been signed out of everything when they claimed this. */
  claimedGeneration?: number;
  /** When the provider last revoked this, by the provider's clock. An ID-JAG minted at or
   *  before it is refused, so one made just ahead of the revocation cannot undo it. */
  revokedAt?: Date;
}

/** What a person approved for one agent when it signed in (Poppy). */
export interface Grant {
  /** The Valet issuer that made this grant. It is never honored at another. */
  issuer: string;
  /** The agent's `client_id`: the URL of its metadata. */
  clientId: string;
  person: { id: string; email?: string };
  scopes: string[];
  /** The one resource the sign-in named. Absent when it covers every resource. */
  resource?: string;
  /** Shared by the code, every refresh token and every pass that came from one approval. */
  family: string;
  /** The thumbprint of the agent's DPoP key, when the sign-in is bound to one. A refresh token
   *  that has it is good only with a proof from that key. Never set on a code. */
  dpopJkt?: string;
  /** Sign-out-everywhere counts for the person and the agent when this was approved. */
  generation: { person: number; client: number };
  expiresAt: Date;
}

/** A single-use authorization code. Only its hash is kept. */
export interface AuthCode extends Grant {
  codeHash: string;
  redirectUri: string;
  codeChallenge: string;
}

/** A refresh token, replaced each time it is used. Only its hash is kept. */
export interface RefreshToken extends Grant {
  tokenHash: string;
}

export interface GrantStore {
  createCode(code: AuthCode): Promise<void>;
  findCode(hash: string): Promise<AuthCode | null>;
  /** Find and delete in one step, so a code redeems once. This must be atomic. */
  takeCode(hash: string): Promise<AuthCode | null>;
  createRefreshToken(token: RefreshToken): Promise<void>;
  findRefreshToken(hash: string): Promise<RefreshToken | null>;
  /** Find and delete in one step, so two uses of one token cannot both succeed. */
  takeRefreshToken(hash: string): Promise<RefreshToken | null>;
  /** Every refresh token on file for a person, by the person's ID. One that was taken is not among
   *  them. Expired ones may be: whoever asks checks the dates. */
  listRefreshTokens(personId: string): Promise<RefreshToken[]>;
}

/** A person's API key for the API, encrypted before it gets here. */
export interface StoredCredential {
  /** The Valet issuer this key was stored under. */
  issuer: string;
  /** The person's ID from the identity plug-in. */
  owner: string;
  sealed: string;
  /** The last few characters, so the person can tell which key is connected. */
  hint: string;
  updatedAt: Date;
}

export interface CredentialStore {
  find(owner: string): Promise<StoredCredential | null>;
  /** Create the record, or replace the one this owner has. */
  save(credential: StoredCredential): Promise<void>;
  /** Deleting a key cuts off every agent acting for that person at once. */
  delete(owner: string): Promise<void>;
}

export interface PlatformStore {
  /** Every registration for this issuer. More than one when they share it. */
  findByIssuer(issuer: string): Promise<Platform[]>;
  /** Optional. Every platform, so Valet can check them against the scopes the API defines. */
  list?(): Promise<Platform[]>;
}

export interface ProviderStore {
  findByIssuer(issuer: string): Promise<Provider | null>;
  /** Optional. Every provider, so Valet can tell when they are listed and nobody can sign in. */
  list?(): Promise<Provider[]>;
}

export interface AgentStore {
  find(platformId: string, subject: string): Promise<Agent | null>;
  /** For an owner's own screens. Valet does not call it: `admit` does the counting that matters. */
  count(platformId: string): Promise<number>;
  /** Note that an agent was seen, adding it if it is new. A new one is added only while the
   *  platform has fewer than `max`, and that check and the adding must be one atomic step. */
  admit(platformId: string, subject: string, at: Date, max?: number): Promise<boolean>;
}

export interface RegistrationStore {
  /** Throws `StaleWrite` if a registration with this ID exists. */
  create(registration: Registration): Promise<void>;
  find(id: string): Promise<Registration | null>;
  findByClaimToken(hash: string): Promise<Registration | null>;
  findByAttemptToken(hash: string): Promise<Registration | null>;
  findByProvider(issuer: string, subject: string): Promise<Registration | null>;
  /** Replace the record, raising `version` on it. Throws `StaleWrite` if it changed since it was read. */
  save(registration: Registration): Promise<void>;
}

export interface CounterStore {
  /** Add one and return the new total. This must be atomic. */
  increment(key: string, expiresAt: Date): Promise<number>;
  /** The current total, or 0 for a counter that does not exist or has expired. */
  read(key: string): Promise<number>;
}

/** Plug point: everything Valet remembers between requests. */
export interface Storage {
  platforms: PlatformStore;
  providers: ProviderStore;
  agents: AgentStore;
  registrations: RegistrationStore;
  grants: GrantStore;
  credentials: CredentialStore;
  counters: CounterStore;
}
