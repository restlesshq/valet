import { createPublicKey } from "node:crypto";

import {
  DecryptCommand,
  EncryptCommand,
  GetPublicKeyCommand,
  SignCommand,
  type KMSClient,
} from "@aws-sdk/client-kms";
import { calculateJwkThumbprint, type JWK } from "jose";

import { base64url, fromBase64url, sha256Hex } from "../encoding.js";
import type { Keys } from "../keys.js";
import { fail, methods, settingsOf, text, textList } from "../validate.js";

export interface KmsKeysOptions {
  client: KMSClient;
  /** An asymmetric KMS key for signing: RSA_2048, usage SIGN_VERIFY. The private half never leaves KMS. */
  signingKeyId: string;
  /** Signing keys no longer used, published until the tokens they signed have expired. */
  retiredSigningKeyIds?: string[];
  /** A symmetric KMS key. Pasted API keys are locked with it. */
  encryptionKeyId: string;
  /** How long an opened key is kept in memory, to save a KMS call per forwarded request. 0 turns it off. */
  cacheSeconds?: number;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const CACHE_MAX = 500;

/** Keys held in AWS KMS. Signing and unlocking are KMS calls, so the key material is never in this process. */
export function kmsKeys(options: KmsKeysOptions): Keys {
  settingsOf("kmsKeys", options, ["client", "signingKeyId", "retiredSigningKeyIds", "encryptionKeyId", "cacheSeconds"]);
  methods("kmsKeys.client", options.client, ["send"]);
  text("kmsKeys.signingKeyId", options.signingKeyId);
  text("kmsKeys.encryptionKeyId", options.encryptionKeyId);
  if (options.retiredSigningKeyIds !== undefined) {
    const retired = textList("kmsKeys.retiredSigningKeyIds", options.retiredSigningKeyIds);
    if (retired.includes(options.signingKeyId)) fail("kmsKeys.retiredSigningKeyIds includes the signing key itself. List only keys that are no longer signed with.");
  }
  // One key cannot do both jobs: KMS makes a key either for signing or for encrypting.
  if (options.signingKeyId === options.encryptionKeyId) fail("kmsKeys.signingKeyId and kmsKeys.encryptionKeyId are the same key. They must be two.");
  const cacheSeconds = options.cacheSeconds ?? 300;
  if (typeof cacheSeconds !== "number" || !Number.isFinite(cacheSeconds) || cacheSeconds < 0) {
    fail("kmsKeys.cacheSeconds must be 0 or a positive number.");
  }
  const { client } = options;
  const cacheMs = cacheSeconds * 1000;
  const opened = new Map<string, { value: string; until: number }>();
  const published = new Map<string, Promise<JWK>>();

  /** The public half of a KMS signing key, as a JWK. Fetched once and kept. */
  function publicJwk(keyId: string): Promise<JWK> {
    let jwk = published.get(keyId);
    if (!jwk) {
      jwk = (async () => {
        const { PublicKey } = await client.send(new GetPublicKeyCommand({ KeyId: keyId }));
        if (!PublicKey) throw new Error("kmsKeys: KMS returned no public key.");
        const key = createPublicKey({ key: Buffer.from(PublicKey), format: "der", type: "spki" }).export({ format: "jwk" });
        if (key.kty !== "RSA") throw new Error("kmsKeys: the signing key must be an RSA key.");
        return { ...key, alg: "RS256", use: "sig", kid: await calculateJwkThumbprint(key as JWK) } as JWK;
      })();
      // A failed fetch is not remembered, so the next call tries again.
      jwk.catch(() => published.delete(keyId));
      published.set(keyId, jwk);
    }
    return jwk;
  }

  // The context is logged by AWS in the clear, so it is a hash and never a person's ID.
  const contextOf = async (context: string) => ({ valet: await sha256Hex(context) });

  return {
    async signJwt(claims, { typ }) {
      const { kid } = await publicJwk(options.signingKeyId);
      const header = base64url(encoder.encode(JSON.stringify({ alg: "RS256", kid, typ })));
      const payload = base64url(encoder.encode(JSON.stringify(claims)));
      const input = encoder.encode(`${header}.${payload}`);
      // KMS takes at most 4096 bytes of message, so it is given the digest instead.
      const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", input));
      const { Signature } = await client.send(
        new SignCommand({
          KeyId: options.signingKeyId,
          Message: digest,
          MessageType: "DIGEST",
          SigningAlgorithm: "RSASSA_PKCS1_V1_5_SHA_256",
        }),
      );
      if (!Signature) throw new Error("kmsKeys: KMS returned no signature.");
      return `${header}.${payload}.${base64url(Signature)}`;
    },
    async jwks() {
      const ids = [options.signingKeyId, ...(options.retiredSigningKeyIds ?? [])];
      return { keys: await Promise.all(ids.map(publicJwk)) };
    },
    async seal(plaintext, context) {
      const { CiphertextBlob } = await client.send(
        new EncryptCommand({
          KeyId: options.encryptionKeyId,
          Plaintext: encoder.encode(plaintext),
          EncryptionContext: await contextOf(context),
        }),
      );
      if (!CiphertextBlob) throw new Error("kmsKeys: KMS returned no ciphertext.");
      return `kms1.${base64url(CiphertextBlob)}`;
    },
    async open(sealed, context) {
      const cacheKey = `${context} ${sealed}`;
      const hit = opened.get(cacheKey);
      if (hit && hit.until > Date.now()) return hit.value;

      const [version, body] = sealed.split(".");
      if (version !== "kms1" || !body) throw new Error("kmsKeys: not a sealed value.");
      const { Plaintext } = await client.send(
        new DecryptCommand({
          // Naming the key means a ciphertext made under some other key is refused.
          KeyId: options.encryptionKeyId,
          CiphertextBlob: fromBase64url(body),
          EncryptionContext: await contextOf(context),
        }),
      );
      if (!Plaintext) throw new Error("kmsKeys: KMS returned no plaintext.");
      const value = decoder.decode(Plaintext);
      if (cacheMs > 0) {
        if (opened.size >= CACHE_MAX) opened.delete(opened.keys().next().value as string);
        opened.set(cacheKey, { value, until: Date.now() + cacheMs });
      }
      return value;
    },
  };
}
