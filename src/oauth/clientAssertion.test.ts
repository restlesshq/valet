import { exportJWK, generateKeyPair, SignJWT, type JWK } from "jose";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";

import { CLIENT_ASSERTION_TYPE, verifyClientAssertion } from "./clientAssertion.js";

const CLIENT_ID = "https://agent.example/agent.json";
const JWKS_URI = "https://agent.example/jwks.json";
const ISSUER = "https://valet.example";

const keys: Record<string, { key: CryptoKey; jwk: JWK }> = {};
let docs: Record<string, unknown>;
let fetched: Array<{ url: string; fresh: boolean }>;

const fetchJson = async (url: string, opts?: { fresh?: boolean }) => {
  fetched.push({ url, fresh: !!opts?.fresh });
  if (!(url in docs)) throw new Error("status 404");
  return docs[url];
};

beforeAll(async () => {
  for (const alg of ["ES256", "PS384"]) {
    const pair = await generateKeyPair(alg);
    keys[alg] = { key: pair.privateKey, jwk: { ...(await exportJWK(pair.publicKey)), kid: `root-${alg}` } };
  }
});

beforeEach(() => {
  fetched = [];
  docs = {
    [CLIENT_ID]: { client_id: CLIENT_ID, jwks_uri: JWKS_URI },
    [JWKS_URI]: { keys: Object.values(keys).map((k) => k.jwk) },
  };
});

async function assertion(claims: Record<string, unknown> = {}, alg = "ES256", kid = `root-${alg}`) {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({ iss: CLIENT_ID, sub: CLIENT_ID, aud: ISSUER, iat: now, exp: now + 300, jti: "a1", ...claims })
    .setProtectedHeader({ alg, kid })
    .sign(keys[alg]!.key);
}

const verify = async (jwt: string) =>
  verifyClientAssertion({ assertionType: CLIENT_ASSERTION_TYPE, assertion: jwt, issuer: ISSUER, fetchJson });

describe("verifyClientAssertion", () => {
  it.each(["ES256", "PS384"])("accepts a %s assertion addressed to the issuer", async (alg) => {
    expect(await verify(await assertion({}, alg))).toMatchObject({ clientId: CLIENT_ID, jti: "a1" });
  });

  it.each([
    ["the token endpoint as aud", { aud: `${ISSUER}/oauth/token` }],
    ["an aud array that names us", { aud: [ISSUER, "https://other.example"] }],
    ["another issuer as aud", { aud: "https://other.example" }],
    ["a sub that is not the iss", { sub: "https://other.example/agent.json" }],
    ["an iss that is not a URL", { iss: "client_abc", sub: "client_abc" }],
    // Well over, so a second ticking by between building this table and signing cannot hide it.
    ["a lifetime over five minutes", { exp: Math.floor(Date.now() / 1000) + 400 }],
    ["an expired assertion", { iat: Math.floor(Date.now() / 1000) - 600, exp: Math.floor(Date.now() / 1000) - 300 }],
    ["no jti", { jti: undefined }],
  ])("refuses %s without fetching anything", async (_name, claims) => {
    await expect(verify(await assertion(claims))).rejects.toThrow();
    expect(fetched).toEqual([]);
  });

  it("accepts an assertion that names no key, by trying the ones the agent publishes", async () => {
    const now = Math.floor(Date.now() / 1000);
    const unnamed = await new SignJWT({ iss: CLIENT_ID, sub: CLIENT_ID, aud: ISSUER, iat: now, exp: now + 60, jti: "n1" })
      .setProtectedHeader({ alg: "PS384" })
      .sign(keys.PS384!.key);
    expect((await verify(unnamed)).clientId).toBe(CLIENT_ID);

    const stranger = await generateKeyPair("ES256");
    const forged = await new SignJWT({ iss: CLIENT_ID, sub: CLIENT_ID, aud: ISSUER, iat: now, exp: now + 60, jti: "n2" })
      .setProtectedHeader({ alg: "ES256" })
      .sign(stranger.privateKey);
    await expect(verify(forged)).rejects.toThrow("client assertion did not verify");
  });

  it("refuses another kind of JWT the agent's key signed, such as a delegation", async () => {
    const now = Math.floor(Date.now() / 1000);
    const sign = (typ: string) =>
      new SignJWT({ iss: CLIENT_ID, sub: CLIENT_ID, aud: ISSUER, iat: now, exp: now + 60, jti: "d1" })
        .setProtectedHeader({ alg: "ES256", kid: "root-ES256", typ })
        .sign(keys.ES256!.key);
    await expect(verify(await sign("poppy-delegation+jwt"))).rejects.toThrow("wrong typ");
    expect(fetched).toEqual([]);
    expect((await verify(await sign("JWT"))).clientId).toBe(CLIENT_ID);
  });

  it("refuses another assertion type", async () => {
    await expect(
      verifyClientAssertion({ assertionType: "urn:other", assertion: await assertion(), issuer: ISSUER, fetchJson }),
    ).rejects.toThrow("unsupported client_assertion_type");
  });

  it("refuses a signature from a key the agent does not publish, after one fresh look", async () => {
    const stranger = await generateKeyPair("ES256");
    const now = Math.floor(Date.now() / 1000);
    const forged = await new SignJWT({ iss: CLIENT_ID, sub: CLIENT_ID, aud: ISSUER, iat: now, exp: now + 60, jti: "f1" })
      .setProtectedHeader({ alg: "ES256", kid: "unknown" })
      .sign(stranger.privateKey);
    const err = await verify(forged).catch((e) => e);
    expect(err.message).toBe("client assertion did not verify");
    expect(err.detail).toBe("signing key is not in jwks_uri");
    expect(fetched.filter((f) => f.url === JWKS_URI).map((f) => f.fresh)).toEqual([false, true]);
  });

  it("gives one message whether the agent's document is missing or its signature is wrong", async () => {
    const stranger = await generateKeyPair("ES256");
    const now = Math.floor(Date.now() / 1000);
    const wrongKey = await new SignJWT({ iss: CLIENT_ID, sub: CLIENT_ID, aud: ISSUER, iat: now, exp: now + 60, jti: "w1" })
      .setProtectedHeader({ alg: "ES256", kid: "root-ES256" })
      .sign(stranger.privateKey);
    const badSignature = await verify(wrongKey).catch((e) => e.message);
    delete docs[CLIENT_ID];
    const missing = await verify(await assertion()).catch((e) => e.message);
    expect(badSignature).toBe(missing);
  });
});
