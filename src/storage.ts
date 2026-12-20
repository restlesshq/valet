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

/** An auth.md registration: one agent, and the person it acts for once claimed. */
export interface Registration {
  id: string;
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
}

export interface PlatformStore {
  /** Every registration for this issuer. More than one when they share it. */
  findByIssuer(issuer: string): Promise<Platform[]>;
}

export interface ProviderStore {
  findByIssuer(issuer: string): Promise<Provider | null>;
}

export interface AgentStore {
  find(platformId: string, subject: string): Promise<Agent | null>;
  count(platformId: string): Promise<number>;
  /** Create the record, or move `lastSeenAt` on the one that exists. */
  seen(platformId: string, subject: string, at: Date): Promise<void>;
}

export interface RegistrationStore {
  create(registration: Registration): Promise<void>;
  find(id: string): Promise<Registration | null>;
  findByClaimToken(hash: string): Promise<Registration | null>;
  findByAttemptToken(hash: string): Promise<Registration | null>;
  findByProvider(issuer: string, subject: string): Promise<Registration | null>;
  /** Replace the stored record that has this ID. */
  save(registration: Registration): Promise<void>;
}

export interface CounterStore {
  /** Add one and return the new total. This must be atomic. */
  increment(key: string, expiresAt: Date): Promise<number>;
}

/** Plug point: everything Valet remembers between requests. */
export interface Storage {
  platforms: PlatformStore;
  providers: ProviderStore;
  agents: AgentStore;
  registrations: RegistrationStore;
  counters: CounterStore;
}
