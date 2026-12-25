import { SignJWT, calculateJwkThumbprint, exportJWK, generateKeyPair, importJWK, type JWK } from "jose";

import { base64url, fromBase64url, randomBytes } from "../encoding.js";
import { ALGORITHMS } from "../jwt/assertion.js";
import type { Keys } from "../keys.js";
import { describe, fail, isRecord, list, settingsOf } from "../validate.js";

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
  throw new Error("Valet: cannot tell which algorithm the signing key uses. Set `alg` on the JWK.");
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

/** Which signing algorithms go with which kind of key. */
function fits(jwk: JWK, alg: string): boolean {
  if (jwk.kty === "RSA") return /^(RS|PS)(256|384|512)$/.test(alg);
  if (jwk.kty === "EC") return { "P-256": "ES256", "P-384": "ES384", "P-521": "ES512" }[jwk.crv ?? ""] === alg;
  return jwk.kty === "OKP" && jwk.crv === "Ed25519" && (alg === "EdDSA" || alg === "Ed25519");
}

function checkSigningKey(given: unknown): { signingKey: JWK; alg: string } {
  if (!isRecord(given)) {
    fail(`localKeys.signingKey must be a private key in JWK form, such as generateSigningKey() returns. It was ${describe(given)}.`);
  }
  const signingKey = given as JWK;
  if (signingKey.kty === "oct" || String(signingKey.alg ?? "").startsWith("HS")) {
    fail("localKeys.signingKey must be an asymmetric key. A shared secret cannot be published for others to check passes with.");
  }
  if (!signingKey.d) fail("localKeys.signingKey must be a private key. This one has only the public half.");
  let alg: string;
  try {
    alg = algorithmFor(signingKey);
  } catch {
    fail(`localKeys.signingKey has kty ${JSON.stringify(signingKey.kty)}, which Valet cannot sign with. Use an RSA, P-256, P-384 or Ed25519 key.`);
  }
  // Valet checks its own passes against the same list, so one signed any other way would never be accepted.
  if (!ALGORITHMS.includes(alg)) fail(`localKeys.signingKey names the algorithm ${alg}, which Valet does not accept.`);
  if (!fits(signingKey, alg)) fail(`localKeys.signingKey names the algorithm ${alg}, which does not go with its key type.`);
  // 2048 bits is 342 characters of base64url.
  if (signingKey.kty === "RSA" && (typeof signingKey.n !== "string" || signingKey.n.length < 342)) {
    fail("localKeys.signingKey is an RSA key of less than 2048 bits. A pass signed with it could be forged.");
  }
  return { signingKey, alg };
}

function checkSecret(given: unknown): Uint8Array<ArrayBuffer> | null {
  if (given === undefined) return null;
  // An empty value is nearly always an environment variable that was never set.
  if (typeof given !== "string" || given === "") {
    fail(`localKeys.encryptionSecret must be 32 or more random bytes, as base64url text. It was ${given === "" ? "empty" : describe(given)}.`);
  }
  // Either alphabet is taken, since `openssl rand -base64 32` is how many people make one.
  const body = given.replace(/=+$/, "");
  const wrong = "localKeys.encryptionSecret must be base64 or base64url text, as `openssl rand -base64 32` makes.";
  if (!/^[A-Za-z0-9_+/-]+$/.test(body)) fail(wrong);
  let secret: Uint8Array<ArrayBuffer>;
  try {
    secret = fromBase64url(body);
  } catch {
    fail(`${wrong} This one is cut short or has a character too many.`);
  }
  if (secret.length < 32) fail(`localKeys.encryptionSecret must be at least 32 bytes. It was ${secret.length}.`);
  return secret;
}

/** Keys held in this process, read from configuration or a secret store. */
export function localKeys(given: LocalKeysOptions): Keys {
  const options = settingsOf("localKeys", given, ["signingKey", "retiredKeys", "encryptionSecret"]) as unknown as LocalKeysOptions;
  const { signingKey, alg } = checkSigningKey(options.signingKey);
  const retired = options.retiredKeys === undefined ? [] : list("localKeys.retiredKeys", options.retiredKeys);
  retired.forEach((key, index) => {
    if (!isRecord(key) || typeof key.kty !== "string") fail(`localKeys.retiredKeys[${index}] must be a key in JWK form.`);
    // Published twice under one ID, neither copy could be picked to check a pass with.
    const same = (signingKey.kid !== undefined && key.kid === signingKey.kid) || (key.n !== undefined && key.n === signingKey.n);
    if (same) fail(`localKeys.retiredKeys[${index}] is the signing key itself. List only keys that are no longer signed with.`);
  });
  const secret = checkSecret(options.encryptionSecret);

  const ready = (async () => {
    try {
      const kid = signingKey.kid ?? (await calculateJwkThumbprint(signingKey));
      const key = await importJWK(signingKey, alg);
      // Some versions of Node import a key whose numbers are nonsense and only fail when it signs,
      // with a message that names nothing. So it signs once here, where the failure can say which key.
      await new SignJWT({}).setProtectedHeader({ alg }).sign(key);
      return { kid, key };
    } catch (error) {
      throw new Error(`Valet: localKeys.signingKey could not be loaded or does not sign: ${error instanceof Error ? error.message : "it is not a usable key"}`);
    }
  })();
  // The failure is reported when the key is first used. Until then it must not count as unhandled.
  ready.catch(() => {});

  const aesKey = async (): Promise<CryptoKey> => {
    if (!secret) throw new Error("Valet: localKeys.encryptionSecret is not set, so nothing can be encrypted.");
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
      return { keys: [current, ...(retired as JWK[]).map(publicPart)] };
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
      if (version !== "v1" || !iv || !body) throw new Error("Valet: this value was not locked by localKeys.");
      const opened = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: fromBase64url(iv), additionalData: encoder.encode(context) },
        await aesKey(),
        fromBase64url(body),
      );
      return decoder.decode(opened);
    },
  };
}
