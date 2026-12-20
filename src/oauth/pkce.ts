import { safeEqual, sha256Base64url } from "../encoding.js";

/** PKCE S256 (RFC 7636). `plain` is never accepted. */
export async function verifyPkceS256(verifier: string, challenge: string): Promise<boolean> {
  if (typeof verifier !== "string" || typeof challenge !== "string") return false;
  // RFC 7636 section 4.1: 43 to 128 characters. Checked first, so junk is never hashed.
  if (verifier.length < 43 || verifier.length > 128) return false;
  return safeEqual(await sha256Base64url(verifier), challenge);
}

/** True for a challenge the authorize endpoint should accept: base64url, 43 to 128 characters. */
export function isValidChallenge(challenge: unknown): challenge is string {
  return (
    typeof challenge === "string" &&
    challenge.length >= 43 &&
    challenge.length <= 128 &&
    /^[A-Za-z0-9\-_]+$/.test(challenge)
  );
}
