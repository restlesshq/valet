import type { JWK } from "jose";

/** Plug point: the secrets Valet signs and encrypts with. */
export interface Keys {
  /** Sign a JWT with the current key. The header must carry `kid` and `typ`. */
  signJwt(claims: Record<string, unknown>, options: { typ: string }): Promise<string>;
  /** Public keys to publish: the current one, and retired ones still in use. */
  jwks(): Promise<{ keys: JWK[] }>;
  /** Encrypt a stored API key. `context` must be given again to open it. */
  seal(plaintext: string, context: string): Promise<string>;
  open(sealed: string, context: string): Promise<string>;
}
