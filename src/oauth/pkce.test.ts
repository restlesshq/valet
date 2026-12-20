import { describe, expect, it } from "vitest";

import { sha256Base64url } from "../encoding.js";
import { isValidChallenge, verifyPkceS256 } from "./pkce.js";

describe("verifyPkceS256", () => {
  const verifier = "a".repeat(64);

  it("accepts a verifier that hashes to the challenge", async () => {
    // The RFC 7636 appendix B pair, so the hash is checked against a known answer.
    expect(await sha256Base64url("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")).toBe(
      "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    );
    expect(await verifyPkceS256(verifier, await sha256Base64url(verifier))).toBe(true);
  });

  it("refuses a wrong verifier", async () => {
    expect(await verifyPkceS256("b".repeat(64), await sha256Base64url(verifier))).toBe(false);
  });

  it("refuses a verifier that is too short or too long", async () => {
    expect(await verifyPkceS256("short", await sha256Base64url("short"))).toBe(false);
    const long = "a".repeat(129);
    expect(await verifyPkceS256(long, await sha256Base64url(long))).toBe(false);
  });

  it("refuses empty inputs, so there is no `plain` fallback", async () => {
    expect(await verifyPkceS256("", await sha256Base64url(verifier))).toBe(false);
    expect(await verifyPkceS256(verifier, "")).toBe(false);
    expect(await verifyPkceS256(verifier, verifier)).toBe(false);
  });
});

describe("isValidChallenge", () => {
  it("accepts base64url within the length bounds", () => {
    expect(isValidChallenge("a".repeat(43))).toBe(true);
    expect(isValidChallenge("A-_9".padEnd(50, "x"))).toBe(true);
  });

  it("refuses the wrong length, alphabet or type", () => {
    expect(isValidChallenge("a".repeat(42))).toBe(false);
    expect(isValidChallenge("a".repeat(129))).toBe(false);
    expect(isValidChallenge("has spaces and +/=".padEnd(43, " "))).toBe(false);
    expect(isValidChallenge(123)).toBe(false);
    expect(isValidChallenge(undefined)).toBe(false);
  });
});
