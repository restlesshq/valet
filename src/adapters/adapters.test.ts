import { describe, expect, it } from "vitest";

import type { Platform } from "../storage.js";
import { Clock, keys, makeSigner } from "../testing/harness.js";
import { generateSigningKey, localKeys } from "./localKeys.js";
import { memoryStorage } from "./memoryStorage.js";

describe("localKeys", () => {
  it("publishes the public half only", async () => {
    const { keys: published } = await keys.jwks();
    expect(published).toHaveLength(1);
    expect(published[0]).toMatchObject({ kty: "RSA", alg: "RS256", use: "sig" });
    expect(published[0]!.kid).toBeTruthy();
    for (const part of ["d", "p", "q", "dp", "dq", "qi"]) expect(published[0]).not.toHaveProperty(part);
  });

  it("keeps retired keys published, without their private parts", async () => {
    const retired = await generateSigningKey();
    const rotated = localKeys({ signingKey: await generateSigningKey(), retiredKeys: [retired] });
    const { keys: published } = await rotated.jwks();
    expect(published.map((key) => key.kid)).toContain(retired.kid);
    expect(published.every((key) => !("d" in key))).toBe(true);
  });

  it("refuses a public or symmetric signing key", async () => {
    const { d: _d, ...publicOnly } = await generateSigningKey();
    expect(() => localKeys({ signingKey: publicOnly })).toThrow(/private key/);
    expect(() => localKeys({ signingKey: { kty: "oct", k: "c2VjcmV0", d: "x", alg: "HS256" } })).toThrow(/asymmetric/);
  });

  it("seals a value so only the same context opens it", async () => {
    const sealed = await keys.seal("sk_live_123", "alice");
    expect(sealed).not.toContain("sk_live_123");
    expect(await keys.open(sealed, "alice")).toBe("sk_live_123");
    await expect(keys.open(sealed, "mallory")).rejects.toThrow();
    await expect(keys.open(`${sealed.slice(0, -2)}AA`, "alice")).rejects.toThrow();
    expect(await keys.seal("sk_live_123", "alice")).not.toBe(sealed);
  });

  it("says so when there is no encryption secret", async () => {
    const signingOnly = localKeys({ signingKey: await generateSigningKey() });
    await expect(signingOnly.seal("x", "y")).rejects.toThrow(/encryptionSecret/);
  });
});

describe("memoryStorage", () => {
  it("counts atomically per key, and forgets a counter once it expires", async () => {
    const clock = new Clock();
    const { counters } = memoryStorage({ now: clock.now });
    const later = new Date(clock.ms + 60_000);
    expect(await Promise.all([counters.increment("a", later), counters.increment("a", later)])).toEqual([1, 2]);
    expect(await counters.increment("b", later)).toBe(1);
    expect(await counters.read("a")).toBe(2);
    expect(await counters.read("never")).toBe(0);
    clock.advance(61);
    expect(await counters.read("a")).toBe(0);
    expect(await counters.increment("a", new Date(clock.ms + 60_000))).toBe(1);
  });

  it("hands out copies, so a caller cannot change what is stored", async () => {
    const storage = memoryStorage();
    await storage.registrations.create({ id: "reg_1", issuer: "https://valet.example", version: 0, kind: "anonymous", createdAt: new Date(), epoch: 0, scopes: ["a"] });
    const copy = await storage.registrations.find("reg_1");
    copy!.scopes.push("b");
    expect((await storage.registrations.find("reg_1"))!.scopes).toEqual(["a"]);
  });

  it("keeps agents apart by platform and subject together", async () => {
    const { agents } = memoryStorage();
    const at = new Date();
    await agents.admit("one", "a:b", at);
    await agents.admit("one:a", "b", at);
    expect(await agents.count("one")).toBe(1);
    expect(await agents.find("one", "b")).toBeNull();
  });

  describe("platform registrations", () => {
    const signer = makeSigner("https://platform.example");
    const platform = async (overrides: Partial<Platform>): Promise<Platform> => ({
      id: "p1",
      issuer: "https://platform.example",
      keys: { jwks: (await signer).jwks },
      scopes: ["api.read"],
      ...overrides,
    });

    it("must not let one assertion match two of them", async () => {
      const plain = await platform({});
      const tenantOne = await platform({ id: "p2", tenant: { claim: "tenant", value: "one" } });
      expect(() => memoryStorage({ platforms: [plain, tenantOne] })).toThrow(/tenant claim/);
      expect(() => memoryStorage({ platforms: [tenantOne, { ...tenantOne, id: "p3" }] })).toThrow(/same tenant/);
      expect(() => memoryStorage({ platforms: [plain, plain] })).toThrow(/twice/);
    });

    it("must name a usable issuer, ID and keys", async () => {
      expect(() => memoryStorage({ platforms: [{ ...p(), issuer: "http://platform.example" }] })).toThrow(/https/);
      expect(() => memoryStorage({ platforms: [{ ...p(), issuer: "https://platform.example?x=1" }] })).toThrow(/query/);
      expect(() => memoryStorage({ platforms: [{ ...p(), id: "a:b" }] })).toThrow(/id may only/);
      expect(() => memoryStorage({ platforms: [{ ...p(), keys: { jwksUri: "http://platform.example/keys" } }] })).toThrow(/https/);
      expect(() => memoryStorage({ platforms: [{ ...p(), keys: { jwks: { keys: [{ kty: "EC", d: "secret" }] } } }] })).toThrow(/Only public keys/);
      function p(): Platform {
        return { id: "p1", issuer: "https://platform.example", keys: { discovery: "oauth" }, scopes: ["api.read"] };
      }
    });
  });
});
