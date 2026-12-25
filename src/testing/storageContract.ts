import { describe, expect, it } from "vitest";

import { StaleWrite, type Registration, type Storage } from "../storage.js";

/** What every storage adapter must do. Run it against each one. */
export function storageContract(name: string, make: () => Promise<{ storage: Storage; advance(seconds: number): void }>) {
  const later = (seconds: number) => new Date(Date.parse("2026-12-19T12:00:00Z") + seconds * 1000);
  const unique = () => crypto.randomUUID();
  const ISSUER = "https://valet.example";

  const registration = (over: Partial<Registration> = {}): Registration => ({
    id: `reg_${unique()}`,
    issuer: ISSUER,
    version: 0,
    kind: "service_auth",
    createdAt: later(0),
    epoch: 0,
    scopes: [],
    expiresAt: later(86400),
    ...over,
  });

  describe(`${name}: the storage contract`, () => {
    it("counts atomically, one total per key", async () => {
      const { storage } = await make();
      const key = unique();
      const totals = await Promise.all(Array.from({ length: 20 }, () => storage.counters.increment(key, later(60))));
      expect(totals.sort((a, b) => a - b)).toEqual(Array.from({ length: 20 }, (_, i) => i + 1));
      expect(await storage.counters.increment(unique(), later(60))).toBe(1);
    });

    it("reads a counter without changing it, and reads 0 once it has expired", async () => {
      const { storage, advance } = await make();
      const key = unique();
      expect(await storage.counters.read(key)).toBe(0);
      await storage.counters.increment(key, later(60));
      await storage.counters.increment(key, later(60));
      expect(await storage.counters.read(key)).toBe(2);
      expect(await storage.counters.read(key)).toBe(2);
      advance(61);
      expect(await storage.counters.read(key)).toBe(0);
    });

    it("hands a code to exactly one of two requests that race for it", async () => {
      const { storage } = await make();
      const codeHash = unique();
      const code = {
        codeHash,
        issuer: ISSUER,
        family: "f1",
        generation: { person: 0, client: 0 },
        clientId: "https://agent.example/agent.json",
        person: { id: "p1", email: "alice@example.com" },
        scopes: ["api.read"],
        redirectUri: "https://agent.example/cb",
        codeChallenge: "c".repeat(43),
        expiresAt: later(60),
      };
      await storage.grants.createCode(code);
      expect(await storage.grants.findCode(codeHash)).toEqual(code);
      const taken = await Promise.all([storage.grants.takeCode(codeHash), storage.grants.takeCode(codeHash)]);
      expect(taken.filter(Boolean)).toEqual([code]);
      expect(await storage.grants.findCode(codeHash)).toBeNull();
    });

    it("keeps a refresh token until it is taken, dates and optional fields intact", async () => {
      const { storage } = await make();
      const token = { tokenHash: unique(), issuer: ISSUER, family: "f1", generation: { person: 0, client: 0 }, clientId: "c", person: { id: "p1" }, scopes: ["a", "b"], resource: "https://r/", expiresAt: later(3600) };
      await storage.grants.createRefreshToken(token);
      const found = await storage.grants.findRefreshToken(token.tokenHash);
      expect(found).toEqual(token);
      expect(found!.expiresAt).toBeInstanceOf(Date);
      expect(await storage.grants.takeRefreshToken(token.tokenHash)).toEqual(token);
      expect(await storage.grants.takeRefreshToken(token.tokenHash)).toBeNull();
      expect(await storage.grants.findRefreshToken(unique())).toBeNull();
    });

    it("lists a person's refresh tokens: each one once, none that was taken, and nobody else's", async () => {
      const { storage } = await make();
      // Odd characters, since a person's ID is whatever the owner's sign-in system uses.
      const [alice, bob] = [`alice ${unique()}`, `bob|${unique()}#"'$.person`];
      const token = (person: string, family: string, over: Record<string, unknown> = {}) => ({
        tokenHash: unique(),
        issuer: ISSUER,
        family,
        generation: { person: 0, client: 0 },
        clientId: "https://agent.example/agent.json",
        person: { id: person, email: "alice@example.com" },
        scopes: ["api.read"],
        expiresAt: later(3600),
        ...over,
      });
      const byHash = (tokens: { tokenHash: string }[]) => [...tokens].sort((a, b) => (a.tokenHash < b.tokenHash ? -1 : 1));
      expect(await storage.grants.listRefreshTokens(alice)).toEqual([]);

      const [first, second, bobs] = [token(alice, "f1"), token(alice, "f2", { resource: "https://r/" }), token(bob, "f3")];
      for (const each of [first, second, bobs]) await storage.grants.createRefreshToken(each);
      const listed = await storage.grants.listRefreshTokens(alice);
      expect(byHash(listed)).toEqual(byHash([first, second]));
      expect(listed[0]!.expiresAt).toBeInstanceOf(Date);
      expect(await storage.grants.listRefreshTokens(bob)).toEqual([bobs]);

      // Used, as the token endpoint does it: the old one is taken and a new one stored in its place.
      const rotated = token(alice, "f1", { expiresAt: later(7200) });
      await storage.grants.takeRefreshToken(first.tokenHash);
      await storage.grants.createRefreshToken(rotated);
      expect(byHash(await storage.grants.listRefreshTokens(alice))).toEqual(byHash([rotated, second]));

      await storage.grants.takeRefreshToken(second.tokenHash);
      await storage.grants.takeRefreshToken(rotated.tokenHash);
      expect(await storage.grants.listRefreshTokens(alice)).toEqual([]);
      expect(await storage.grants.listRefreshTokens(bob)).toEqual([bobs]);
    });

    it("does not list a person's tokens under an ID that only resembles theirs", async () => {
      const { storage } = await make();
      const person = `user_${unique()}`;
      const stored = { tokenHash: unique(), issuer: ISSUER, family: "f1", generation: { person: 0, client: 0 }, clientId: "c", person: { id: person }, scopes: ["a"], expiresAt: later(3600) };
      await storage.grants.createRefreshToken(stored);
      // A code for the same person is not a refresh token, and is not listed as one.
      await storage.grants.createCode({ ...stored, codeHash: unique(), redirectUri: "https://agent.example/cb", codeChallenge: "c".repeat(43) } as never);
      for (const near of [person.toUpperCase(), `${person} `, person.slice(0, -1), `${person}%`, "", "%", "*"]) {
        expect(await storage.grants.listRefreshTokens(near)).toEqual([]);
      }
      expect(await storage.grants.listRefreshTokens(person)).toEqual([stored]);
    });

    it("finds a registration by its ID and by each of its secrets", async () => {
      const { storage } = await make();
      const stored = registration({
        claimTokenHash: unique(),
        claimTokenExpiresAt: later(86400),
        claimEmail: "alice@example.com",
        attempt: { id: "cla_1", tokenHash: unique(), codeHash: "h", expiresAt: later(600) },
        provider: { issuer: "https://provider.example", subject: "user#1" },
        revokedAt: later(-60),
      });
      await storage.registrations.create(stored);
      expect(await storage.registrations.find(stored.id)).toEqual(stored);
      expect(await storage.registrations.findByClaimToken(stored.claimTokenHash!)).toEqual(stored);
      expect(await storage.registrations.findByAttemptToken(stored.attempt!.tokenHash)).toEqual(stored);
      expect(await storage.registrations.findByProvider("https://provider.example", "user#1")).toEqual(stored);
      expect(await storage.registrations.findByProvider("https://provider.example", "user")).toBeNull();
      expect(await storage.registrations.findByClaimToken(unique())).toBeNull();
      expect(await storage.registrations.find("reg_missing")).toBeNull();
    });

    it("stops finding a registration by a secret it no longer has", async () => {
      const { storage } = await make();
      const first = { id: "cla_1", tokenHash: unique(), codeHash: "h", expiresAt: later(600) };
      const stored = registration({ claimTokenHash: unique(), claimTokenExpiresAt: later(86400), attempt: first });
      await storage.registrations.create(stored);

      const second = { id: "cla_2", tokenHash: unique(), codeHash: "h2", expiresAt: later(600) };
      const oldClaim = stored.claimTokenHash!;
      await storage.registrations.save({ ...stored, attempt: second, claimTokenHash: unique() });
      expect(await storage.registrations.findByAttemptToken(first.tokenHash)).toBeNull();
      expect(await storage.registrations.findByClaimToken(oldClaim)).toBeNull();
      expect((await storage.registrations.findByAttemptToken(second.tokenHash))?.attempt?.id).toBe("cla_2");

      const current = (await storage.registrations.find(stored.id))!;
      const { attempt: _gone, ...claimed } = { ...current, claimedBy: { id: "p1", email: "alice@example.com" }, epoch: 1 };
      await storage.registrations.save(claimed);
      expect(await storage.registrations.findByAttemptToken(second.tokenHash)).toBeNull();
      expect((await storage.registrations.find(stored.id))?.claimedBy).toEqual({ id: "p1", email: "alice@example.com" });
    });

    it("refuses to save over a newer copy, so one writer cannot undo another", async () => {
      const { storage } = await make();
      const stored = registration();
      await storage.registrations.create(stored);

      // Two requests read the same record. One approves a claim, the other starts a new attempt.
      const approving = (await storage.registrations.find(stored.id))!;
      const restarting = (await storage.registrations.find(stored.id))!;
      await storage.registrations.save({ ...approving, claimedBy: { id: "p1", email: "alice@example.com" }, epoch: 1 });
      await expect(storage.registrations.save({ ...restarting, claimEmail: "other@example.com" })).rejects.toThrow(StaleWrite);

      const kept = (await storage.registrations.find(stored.id))!;
      expect(kept.claimedBy).toEqual({ id: "p1", email: "alice@example.com" });
      expect(kept.version).toBe(1);
      // A copy read after the change saves fine, and the version on it moves with each save.
      await storage.registrations.save(kept);
      await storage.registrations.save(kept);
      expect((await storage.registrations.find(stored.id))!.version).toBe(3);
    });

    it("keeps counting a counter made in the last moment before its expiry, or already past it", async () => {
      // Otherwise something used once could be used again and again in its final second.
      const { storage } = await make();
      for (const expiry of [later(0.2), later(0), later(-5)]) {
        const key = unique();
        expect(await storage.counters.increment(key, expiry)).toBe(1);
        expect(await storage.counters.increment(key, expiry)).toBe(2);
        expect(await storage.counters.read(key)).toBe(2);
      }
    });

    it("starts a counter again once it has expired", async () => {
      const { storage, advance } = await make();
      const key = unique();
      await storage.counters.increment(key, later(60));
      expect(await storage.counters.increment(key, later(60))).toBe(2);
      advance(61);
      expect(await storage.counters.increment(key, later(180))).toBe(1);
      expect(await storage.counters.increment(key, later(180))).toBe(2);
      expect(await storage.counters.read(key)).toBe(2);
    });

    it("will not create a registration twice, or save one that does not exist", async () => {
      const { storage } = await make();
      const stored = registration();
      await storage.registrations.create(stored);
      await expect(storage.registrations.create(stored)).rejects.toThrow();
      await expect(storage.registrations.save(registration())).rejects.toThrow();
    });

    it("keeps agents by platform and subject together, and counts them per platform", async () => {
      const { storage } = await make();
      const [one, two] = [`p${unique()}`, `p${unique()}`];
      await storage.agents.admit(one, "agent/1", later(0));
      await storage.agents.admit(one, "agent/1", later(60));
      await storage.agents.admit(one, "agent/2", later(0));
      await storage.agents.admit(two, "agent/1", later(0));
      expect(await storage.agents.count(one)).toBe(2);
      expect(await storage.agents.count(two)).toBe(1);
      expect(await storage.agents.find(one, "agent/1")).toEqual({
        platformId: one,
        subject: "agent/1",
        firstSeenAt: later(0),
        lastSeenAt: later(60),
      });
      expect(await storage.agents.find(two, "agent/2")).toBeNull();
    });

    it("holds a platform to its cap when many new agents arrive together", async () => {
      const { storage } = await make();
      const platform = `p${unique()}`;
      const admitted = await Promise.all(
        Array.from({ length: 12 }, (_, i) => storage.agents.admit(platform, `agent-${i}`, later(0), 2)),
      );
      expect(admitted.filter(Boolean)).toHaveLength(2);
      expect(await storage.agents.count(platform)).toBe(2);
    });

    it("counts one agent once however many of its requests arrive together, and knows it afterwards", async () => {
      const { storage } = await make();
      const platform = `p${unique()}`;
      const same = await Promise.all(Array.from({ length: 6 }, () => storage.agents.admit(platform, "agent-1", later(0), 1)));
      expect(same.every(Boolean)).toBe(true);
      expect(await storage.agents.count(platform)).toBe(1);
      // Full for anyone new, and still open to the agent it knows.
      expect(await storage.agents.admit(platform, "agent-2", later(0), 1)).toBe(false);
      expect(await storage.agents.admit(platform, "agent-1", later(60), 1)).toBe(true);
      expect((await storage.agents.find(platform, "agent-1"))?.lastSeenAt).toEqual(later(60));
    });

    it("lets new agents in again when the cap is raised, however many were refused before", async () => {
      const { storage } = await make();
      const platform = `p${unique()}`;
      expect(await storage.agents.admit(platform, "agent-1", later(0), 1)).toBe(true);
      for (let i = 0; i < 20; i++) expect(await storage.agents.admit(platform, `refused-${i}`, later(0), 1)).toBe(false);
      expect(await storage.agents.admit(platform, "agent-2", later(0), 3)).toBe(true);
      expect(await storage.agents.admit(platform, "agent-3", later(0), 3)).toBe(true);
      expect(await storage.agents.admit(platform, "agent-4", later(0), 3)).toBe(false);
      expect(await storage.agents.count(platform)).toBe(3);
      // With no cap, everyone is let in and still counted.
      expect(await storage.agents.admit(platform, "agent-5", later(0))).toBe(true);
      expect(await storage.agents.count(platform)).toBe(4);
    });

    it("keeps one stored credential per owner, until it is deleted", async () => {
      const { storage } = await make();
      const owner = `user ${unique()}`;
      await storage.credentials.save({ issuer: ISSUER, owner, sealed: "s1", hint: "1234", updatedAt: later(0) });
      await storage.credentials.save({ issuer: ISSUER, owner, sealed: "s2", hint: "5678", updatedAt: later(60) });
      expect(await storage.credentials.find(owner)).toEqual({ issuer: ISSUER, owner, sealed: "s2", hint: "5678", updatedAt: later(60) });
      await storage.credentials.delete(owner);
      expect(await storage.credentials.find(owner)).toBeNull();
    });
  });
}
