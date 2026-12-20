import { calculateJwkThumbprint, exportJWK, generateKeyPair, SignJWT, type JWK } from "jose";
import { beforeAll, describe, expect, it } from "vitest";

import { sha256Base64url } from "../encoding.js";
import { PoppySessionError, verifyPoppySession, type VerifyPoppySessionInput } from "./session.js";

const CLIENT_ID = "https://agent.example/agent.json";
const JWKS_URI = "https://agent.example/jwks.json";
const AUDIENCE = "https://valet.example";
const URL_CALLED = "https://valet.example/api/projects";
const NOW = 1_800_000_000;

let rootKey: CryptoKey;
let rootJwk: JWK;
let delegatedKey: CryptoKey;
let delegatedJwk: JWK;
let delegatedKid: string;

beforeAll(async () => {
  const root = await generateKeyPair("ES256");
  rootKey = root.privateKey;
  rootJwk = { ...(await exportJWK(root.publicKey)), kid: "root-1" };
  const delegated = await generateKeyPair("ES256");
  delegatedKey = delegated.privateKey;
  delegatedJwk = await exportJWK(delegated.publicKey);
  delegatedKid = await calculateJwkThumbprint(delegatedJwk);
});

function documents(overrides: Record<string, unknown> = {}) {
  const docs: Record<string, unknown> = {
    [CLIENT_ID]: { client_id: CLIENT_ID, client_name: "Example Agent", jwks_uri: JWKS_URI },
    [JWKS_URI]: { keys: [rootJwk] },
    ...overrides,
  };
  return async (url: string) => {
    if (!(url in docs)) throw new Error("status 404");
    return docs[url];
  };
}

async function delegation(opts: { iat?: number; exp?: number; cnf?: unknown } = {}) {
  const iat = opts.iat ?? NOW - 60;
  return new SignJWT({ cnf: opts.cnf ?? { jwk: delegatedJwk }, jti: "dlg-1" })
    .setProtectedHeader({ alg: "ES256", typ: "poppy-delegation+jwt", kid: "root-1" })
    .setIssuer(CLIENT_ID)
    .setIssuedAt(iat)
    .setExpirationTime(opts.exp ?? iat + 3600)
    .sign(rootKey);
}

async function sessionJwt(opts: { claims?: Record<string, unknown>; dlg?: string | null; key?: CryptoKey; kid?: string } = {}) {
  const header: Record<string, unknown> = { alg: "ES256", typ: "poppy-session+jwt", kid: opts.kid ?? delegatedKid };
  if (opts.dlg !== null) header.poppy_dlg = opts.dlg ?? (await delegation());
  return new SignJWT({
    iss: CLIENT_ID,
    aud: AUDIENCE,
    sid: "Yx2b7Qd_Kp8mR3vT1nWc4A",
    sub: "usr_Q7c1vK",
    htm: "POST",
    htu: URL_CALLED,
    iat: NOW,
    jti: "e1j3V_bKic8",
    ...opts.claims,
  })
    .setProtectedHeader(header as never)
    .sign(opts.key ?? delegatedKey);
}

function input(jwt: string, overrides: Partial<VerifyPoppySessionInput> = {}): VerifyPoppySessionInput {
  return {
    sessionJwt: jwt,
    version: "1.0",
    method: "POST",
    url: URL_CALLED,
    audiences: [AUDIENCE],
    fetchJson: documents(),
    now: NOW,
    ...overrides,
  };
}

async function refusal(i: VerifyPoppySessionInput): Promise<string> {
  try {
    await verifyPoppySession(i);
  } catch (err) {
    if (err instanceof PoppySessionError) return err.code;
    throw err;
  }
  return "accepted";
}

describe("verifyPoppySession", () => {
  it("accepts a fresh Session JWT signed by a delegated key, and says who sent it", async () => {
    const session = await verifyPoppySession(input(await sessionJwt()));
    expect(session).toEqual({
      clientId: CLIENT_ID,
      clientName: "Example Agent",
      sessionId: "Yx2b7Qd_Kp8mR3vT1nWc4A",
      userId: "usr_Q7c1vK",
      agentId: undefined,
      jti: "e1j3V_bKic8",
      acceptedUntil: NOW + 90,
    });
  });

  it("ignores the query string when matching htu, as a DPoP proof does", async () => {
    const jwt = await sessionJwt();
    expect(await refusal(input(jwt, { url: `${URL_CALLED}?x=1` }))).toBe("accepted");
  });

  it("answers version_unsupported for a missing or non-1.x Poppy-Version", async () => {
    const jwt = await sessionJwt();
    expect(await refusal(input(jwt, { version: null }))).toBe("version_unsupported");
    expect(await refusal(input(jwt, { version: "2.0" }))).toBe("version_unsupported");
    expect(await refusal(input(jwt, { version: "1.3" }))).toBe("accepted");
  });

  it("refuses a Session JWT signed directly by a published key, with no delegation", async () => {
    const jwt = await sessionJwt({ dlg: null, key: rootKey, kid: "root-1" });
    expect(await refusal(input(jwt))).toBe("invalid_session");
  });

  it("refuses a JWT for another Company, URL, method or moment", async () => {
    expect(await refusal(input(await sessionJwt({ claims: { aud: "https://other.example" } })))).toBe("invalid_session");
    expect(await refusal(input(await sessionJwt({ claims: { aud: [AUDIENCE, "https://other.example"] } })))).toBe(
      "invalid_session",
    );
    expect(await refusal(input(await sessionJwt({ claims: { htu: "https://valet.example/api/other" } })))).toBe(
      "invalid_session",
    );
    expect(await refusal(input(await sessionJwt({ claims: { htm: "GET" } })))).toBe("invalid_session");
    expect(await refusal(input(await sessionJwt({ claims: { iat: NOW - 600 } })))).toBe("invalid_session");
  });

  it("refuses an expired delegation and one that lasts more than 24 hours", async () => {
    const expired = await delegation({ iat: NOW - 7200, exp: NOW - 3600 });
    expect(await refusal(input(await sessionJwt({ dlg: expired })))).toBe("invalid_session");
    const tooLong = await delegation({ iat: NOW - 60, exp: NOW + 25 * 3600 });
    expect(await refusal(input(await sessionJwt({ dlg: tooLong })))).toBe("invalid_session");
  });

  it("refuses a delegation dated in the future, which would outlast the 24-hour cap", async () => {
    // Its two dates are 24 hours apart, so the cap alone would pass it today and for a week.
    const week = 7 * 24 * 3600;
    const postdated = await delegation({ iat: NOW + week, exp: NOW + week + 24 * 3600 });
    expect(await refusal(input(await sessionJwt({ dlg: postdated })))).toBe("invalid_session");
    const slightlyAhead = await delegation({ iat: NOW + 20, exp: NOW + 3600 });
    expect(await refusal(input(await sessionJwt({ dlg: slightlyAhead })))).toBe("accepted");
  });

  it("accepts a Session JWT for a minute and a half, and one dated ahead only by clock drift", async () => {
    const at = async (offset: number) => refusal(input(await sessionJwt({ claims: { iat: NOW + offset } })));
    expect(await at(-90)).toBe("accepted");
    expect(await at(-91)).toBe("invalid_session");
    expect(await at(30)).toBe("accepted");
    // Dated further ahead, it would stay good for longer than the window.
    expect(await at(31)).toBe("invalid_session");
  });

  it("accepts a delegation that names no key, and needs a jti on the Session JWT", async () => {
    const unnamed = await new SignJWT({ cnf: { jwk: delegatedJwk }, jti: "dlg-2" })
      .setProtectedHeader({ alg: "ES256", typ: "poppy-delegation+jwt" })
      .setIssuer(CLIENT_ID)
      .setIssuedAt(NOW - 60)
      .setExpirationTime(NOW + 3600)
      .sign(rootKey);
    expect(await refusal(input(await sessionJwt({ dlg: unnamed })))).toBe("accepted");
    expect(await refusal(input(await sessionJwt({ claims: { jti: undefined } })))).toBe("invalid_session");
  });

  it("refuses a kid that is not the delegated key's thumbprint", async () => {
    expect(await refusal(input(await sessionJwt({ kid: "not-the-thumbprint" })))).toBe("invalid_session");
  });

  it("refuses a delegation signed by a key the agent does not publish", async () => {
    const other = await generateKeyPair("ES256");
    const jwks = { keys: [{ ...(await exportJWK(other.publicKey)), kid: "root-1" }] };
    const jwt = await sessionJwt();
    expect(await refusal(input(jwt, { fetchJson: documents({ [JWKS_URI]: jwks }) }))).toBe("invalid_session");
  });

  it("refuses metadata that names another client_id or keeps its keys on another domain", async () => {
    const jwt = await sessionJwt();
    const wrongId = documents({ [CLIENT_ID]: { client_id: "https://evil.example/agent.json", jwks_uri: JWKS_URI } });
    expect(await refusal(input(jwt, { fetchJson: wrongId }))).toBe("invalid_session");
    const farKeys = documents({ [CLIENT_ID]: { client_id: CLIENT_ID, jwks_uri: "https://evil.example/jwks.json" } });
    expect(await refusal(input(jwt, { fetchJson: farKeys }))).toBe("invalid_session");
  });

  it("checks the claims before fetching anything, so a junk header costs no outbound request", async () => {
    let fetched = 0;
    const fetchJson = async (url: string) => {
      fetched++;
      return documents()(url);
    };
    const jwt = await sessionJwt({ claims: { aud: "https://other.example" } });
    expect(await refusal(input(jwt, { fetchJson }))).toBe("invalid_session");
    expect(fetched).toBe(0);
  });

  it("looks past a cached key set once when the agent has rotated its key", async () => {
    const stale = await generateKeyPair("ES256");
    const staleKeys = { keys: [{ ...(await exportJWK(stale.publicKey)), kid: "root-0" }] };
    const fetchJson = async (url: string, opts?: { fresh?: boolean }) =>
      url === JWKS_URI && !opts?.fresh ? staleKeys : documents()(url);
    expect(await refusal(input(await sessionJwt(), { fetchJson }))).toBe("accepted");
  });

  it("keeps what the fetch saw out of the error the caller receives", async () => {
    const fetchJson = async () => {
      throw new Error("connect ECONNREFUSED 10.0.0.5:443");
    };
    try {
      await verifyPoppySession(input(await sessionJwt(), { fetchJson }));
      throw new Error("accepted");
    } catch (err) {
      expect(err).toBeInstanceOf(PoppySessionError);
      expect((err as PoppySessionError).message).toBe("could not load the agent's metadata");
      expect((err as PoppySessionError).detail).toContain("ECONNREFUSED");
    }
  });

  it("refuses the header when the metadata cannot be fetched", async () => {
    const jwt = await sessionJwt();
    const fetchJson = async () => {
      throw new Error("host resolves to a private address");
    };
    expect(await refusal(input(jwt, { fetchJson }))).toBe("invalid_session");
  });

  describe("with an access token", () => {
    const TOKEN = "body.signature";
    let ATH: string;
    beforeAll(async () => {
      ATH = await sha256Base64url(TOKEN);
    });
    const signedIn = { accessToken: TOKEN, tokenClientId: CLIENT_ID };

    it("accepts a JWT that hashes the token, when the token was issued to this agent", async () => {
      const session = await verifyPoppySession(input(await sessionJwt({ claims: { ath: ATH } }), signedIn));
      expect(session.clientId).toBe(CLIENT_ID);
    });

    it("refuses a missing or wrong ath", async () => {
      expect(await refusal(input(await sessionJwt(), signedIn))).toBe("invalid_session");
      expect(await refusal(input(await sessionJwt({ claims: { ath: "abc" } }), signedIn))).toBe("invalid_session");
    });

    it("refuses a token issued to another client, or to no client", async () => {
      const jwt = await sessionJwt({ claims: { ath: ATH } });
      const other = { accessToken: TOKEN, tokenClientId: "https://other.example/agent.json" };
      expect(await refusal(input(jwt, other))).toBe("invalid_session");
      expect(await refusal(input(jwt, { accessToken: TOKEN, tokenClientId: "" }))).toBe("invalid_session");
    });

    it("leaves a token that did not verify to the caller's 401, once ath matches", async () => {
      const jwt = await sessionJwt({ claims: { ath: ATH } });
      expect((await verifyPoppySession(input(jwt, { accessToken: TOKEN }))).clientId).toBe(CLIENT_ID);
    });

    it("refuses ath when the request carries no token", async () => {
      expect(await refusal(input(await sessionJwt({ claims: { ath: ATH } })))).toBe("invalid_session");
    });
  });

  it("refuses something that is not a JWT", async () => {
    expect(await refusal(input("not-a-jwt"))).toBe("invalid_session");
  });
});
