import { SignJWT, calculateJwkThumbprint, exportJWK, generateKeyPair, importJWK, type JWK } from "jose";

import { base64url, fromBase64url, randomBytes } from "../encoding.js";
import type { Keys } from "../keys.js";

export interface LocalKeysOptions {
  /** The private key tokens are signed with, as a JWK. */
  signingKey: JWK;
  /** Public keys of earlier signing keys, kept until their tokens expire. */
  retiredKeys?: JWK[];
  /** At least 32 random bytes, base64url. Stored API keys are encrypted with it. */
  encryptionSecret?: string;
}

const PRIVATE_PARTS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function algorithmFor(jwk: JWK): string {
  if (jwk.alg) return jwk.alg;
  if (jwk.kty === "RSA") return "RS256";
  if (jwk.kty === "EC" && jwk.crv === "P-256") return "ES256";
  if (jwk.kty === "EC" && jwk.crv === "P-384") return "ES384";
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519") return "EdDSA";
  throw new Error("localKeys: cannot tell which algorithm the signing key uses. Set `alg` on the JWK.");
}

function publicPart(jwk: JWK): JWK {
  const copy: Record<string, unknown> = { ...jwk };
  for (const part of PRIVATE_PARTS) delete copy[part];
  return copy as JWK;
}

/** A new RS256 signing key. RSA, because API Gateway verifies nothing else. */
export async function generateSigningKey(): Promise<JWK> {
  const { privateKey } = await generateKeyPair("RS256", { modulusLength: 2048, extractable: true });
  const jwk = await exportJWK(privateKey);
  return { ...jwk, alg: "RS256", use: "sig", kid: await calculateJwkThumbprint(jwk) };
}

/** Keys held in this process, read from configuration or a secret store. */
export function localKeys(options: LocalKeysOptions): Keys {
  const { signingKey } = options;
  if (!signingKey.d) throw new Error("localKeys: signingKey must be a private key.");
  const alg = algorithmFor(signingKey);
  if (alg.startsWith("HS")) throw new Error("localKeys: signingKey must be an asymmetric key.");

  const ready = (async () => {
    const kid = signingKey.kid ?? (await calculateJwkThumbprint(signingKey));
    const key = await importJWK(signingKey, alg);
    return { kid, key };
  })();

  const secret = options.encryptionSecret ? fromBase64url(options.encryptionSecret) : null;
  if (secret && secret.length < 32) throw new Error("localKeys: encryptionSecret must be at least 32 bytes.");

  const aesKey = async (): Promise<CryptoKey> => {
    if (!secret) throw new Error("localKeys: encryptionSecret is not set, so nothing can be stored encrypted.");
    const base = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: encoder.encode("valet seal v1") },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  };

  return {
    async signJwt(claims, { typ }) {
      const { kid, key } = await ready;
      return new SignJWT(claims).setProtectedHeader({ alg, kid, typ }).sign(key);
    },
    async jwks() {
      const { kid } = await ready;
      const current = { ...publicPart(signingKey), kid, alg, use: "sig" };
      return { keys: [current, ...(options.retiredKeys ?? []).map(publicPart)] };
    },
    async seal(plaintext, context) {
      const iv = randomBytes(12);
      const sealed = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: encoder.encode(context) },
        await aesKey(),
        encoder.encode(plaintext),
      );
      return `v1.${base64url(iv)}.${base64url(new Uint8Array(sealed))}`;
    },
    async open(sealed, context) {
      const [version, iv, body] = sealed.split(".");
      if (version !== "v1" || !iv || !body) throw new Error("localKeys: not a sealed value.");
      const opened = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: fromBase64url(iv), additionalData: encoder.encode(context) },
        await aesKey(),
        fromBase64url(body),
      );
      return decoder.decode(opened);
    },
  };
}
