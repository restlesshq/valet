import { SignJWT, exportJWK, generateKeyPair, type JWK } from "jose";

import { generateSigningKey, localKeys } from "../adapters/localKeys.js";
import { memoryStorage } from "../adapters/memoryStorage.js";
import type { Scope, ValetConfig, ValetEvent } from "../config.js";
import { base64url, randomBytes } from "../encoding.js";
import type { Identity, Person } from "../identity.js";
import type { Platform, Provider } from "../storage.js";
import { createValet } from "../valet.js";

export const ISSUER = "https://valet.example";
export const RESOURCE = "https://api.example/";
export const JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer";
export const CLAIM_GRANT = "urn:workos:agent-auth:grant-type:claim";

export const SCOPES: Scope[] = [
  { name: "api.read", description: "View your projects" },
  { name: "api.write", description: "Change your projects", write: true },
];

// One RSA key for the whole run: generating it is the slow part.
const signingKey = await generateSigningKey();
export const keys = localKeys({ signingKey, encryptionSecret: base64url(randomBytes(32)) });

export class Clock {
  ms = Date.parse("2026-12-19T12:00:00Z");
  now = () => new Date(this.ms);
  seconds = () => Math.floor(this.ms / 1000);
  advance(seconds: number) {
    this.ms += seconds * 1000;
  }
}

export interface Signer {
  issuer: string;
  jwks: { keys: JWK[] };
  sign(claims: Record<string, unknown>, header?: Record<string, unknown>): Promise<string>;
}

/** A stand-in for a platform or provider: an issuer with its own signing key. */
export async function makeSigner(issuer: string): Promise<Signer> {
  const { publicKey, privateKey } = await generateKeyPair("ES256", { extractable: true });
  const jwk = { ...(await exportJWK(publicKey)), kid: "key-1", alg: "ES256" };
  return {
    issuer,
    jwks: { keys: [jwk] },
    sign: (claims, header = {}) =>
      new SignJWT(claims).setProtectedHeader({ alg: "ES256", kid: "key-1", ...header }).sign(privateKey),
  };
}

/** Signed in when the request carries the person as a header. */
export const testIdentity: Identity = {
  async current(request) {
    const raw = request.headers.get("x-test-person");
    return raw ? (JSON.parse(raw) as Person) : null;
  },
  signInUrl: (returnTo) => `https://login.example/?return_to=${encodeURIComponent(returnTo)}`,
};

export const ALICE: Person = { id: "user_alice", email: "alice@example.com", emailVerified: true };
export const MALLORY: Person = { id: "user_mallory", email: "mallory@example.com", emailVerified: true };

export interface ClaimBlock {
  user_code: string;
  expires_in: number;
  verification_uri: string;
  interval: number;
}

type SetupOptions = Partial<ValetConfig> & { platforms?: Platform[]; providers?: Provider[] };

export function setup(options: SetupOptions = {}) {
  const { platforms, providers, ...config } = options;
  const clock = new Clock();
  const events: ValetEvent[] = [];
  const errors: unknown[] = [];
  const storage = memoryStorage({ platforms, providers, now: clock.now });
  const issuer = config.issuer ?? ISSUER;
  const valet = createValet({
    issuer,
    resource: RESOURCE,
    name: "Example API",
    scopes: SCOPES,
    storage,
    keys,
    now: clock.now,
    // Off by default here: tests break one thing at a time, often before the first request.
    selfCheck: false,
    onEvent: (event) => events.push(event),
    onError: (error) => errors.push(error),
    ...config,
  });

  const token = (params: Record<string, string>) =>
    valet.handle(new Request(`${issuer}/oauth/token`, { method: "POST", body: new URLSearchParams(params) }));

  const postJson = (path: string, body: unknown, headers: Record<string, string> = {}) =>
    valet.handle(
      new Request(`${issuer}${path}`, {
        method: "POST",
        headers: { "content-type": "application/json", ...headers },
        body: JSON.stringify(body),
      }),
    );

  const claimPage = (block: ClaimBlock, person?: Person) =>
    valet.handle(
      new Request(block.verification_uri, { headers: person ? { "x-test-person": JSON.stringify(person) } : {} }),
    );

  /** Submit the claim form the way the person's browser would. */
  const approve = (
    block: ClaimBlock,
    person: Person | null,
    { code = block.user_code, scopes = [] as string[], origin = new URL(issuer).origin as string | null } = {},
  ) => {
    const body = new URLSearchParams({
      claim_attempt_token: new URL(block.verification_uri).searchParams.get("claim_attempt_token")!,
      user_code: code,
    });
    for (const scope of scopes) body.append("scope", scope);
    const headers: Record<string, string> = {};
    if (origin) headers.origin = origin;
    if (person) headers["x-test-person"] = JSON.stringify(person);
    return valet.handle(new Request(`${issuer}/agent/identity/claim/complete`, { method: "POST", headers, body }));
  };

  return { valet, storage, clock, events, errors, token, postJson, claimPage, approve };
}

export type Harness = ReturnType<typeof setup>;

export async function body(response: Response): Promise<Record<string, any>> {
  return (await response.json()) as Record<string, any>;
}
