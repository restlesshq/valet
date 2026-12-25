import { SignJWT, decodeJwt, exportJWK, generateKeyPair } from "jose";
import { beforeAll, describe, expect, it } from "vitest";

import { sha256Base64url } from "../encoding.js";
import { ALICE, ISSUER, body, setup, testIdentity } from "../testing/harness.js";
import { makeDpopKey, makeTestAgent, serveAgents, type DpopKey, type TestAgent } from "../testing/testAgent.js";
import { DpopError, verifyDpopProof } from "./dpop.js";

const UPSTREAM = "https://api.internal.example/v1";
const VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const TOKEN_URL = `${ISSUER}/oauth/token`;
const NOW = 1_790_000_000;

describe("checking one DPoP proof", () => {
  let key: DpopKey;
  const url = `${ISSUER}/api/projects`;
  beforeAll(async () => {
    key = await makeDpopKey(() => NOW);
  });
  const check = (proof: string, over: Partial<Parameters<typeof verifyDpopProof>[0]> = {}) =>
    verifyDpopProof({ proof, method: "GET", url, now: NOW, ...over });

  it("accepts a proof made for the request, and names its key", async () => {
    const verified = await check(await key.proof({ method: "GET", url }));
    expect(verified.jkt).toBe(key.thumbprint);
    expect(verified.acceptedUntil).toBe(NOW + 90);
  });

  it("ignores the query string, and nothing else about the URL", async () => {
    await expect(check(await key.proof({ method: "GET", url: `${url}?page=2#top` }))).resolves.toBeTruthy();
    await expect(check(await key.proof({ method: "GET", url }), { url: `${url}?page=3` })).resolves.toBeTruthy();
    for (const other of [`${ISSUER}/api/projects/9`, "https://other.example/api/projects", "http://valet.example/api/projects", "not a url"]) {
      await expect(check(await key.proof({ method: "GET", url: other }))).rejects.toThrow(/htu/);
    }
  });

  it("refuses a proof for another method", async () => {
    await expect(check(await key.proof({ method: "POST", url }))).rejects.toThrow(/htm/);
  });

  it("refuses a proof that is old, or dated ahead", async () => {
    await expect(check(await key.proof({ method: "GET", url }, { iat: NOW - 90 }))).resolves.toBeTruthy();
    await expect(check(await key.proof({ method: "GET", url }, { iat: NOW - 91 }))).rejects.toThrow(/iat/);
    await expect(check(await key.proof({ method: "GET", url }, { iat: NOW + 31 }))).rejects.toThrow(/iat/);
    await expect(check(await key.proof({ method: "GET", url }, { iat: "now" }))).rejects.toThrow(DpopError);
  });

  it("holds the proof to the access token it came with", async () => {
    const good = await key.proof({ method: "GET", url, accessToken: "token-1" });
    await expect(check(good, { accessToken: "token-1" })).resolves.toBeTruthy();
    await expect(check(good, { accessToken: "token-2" })).rejects.toThrow(/ath/);
    await expect(check(await key.proof({ method: "GET", url }), { accessToken: "token-1" })).rejects.toThrow(/ath/);
  });

  it("refuses a proof with no jti, or one too long to remember", async () => {
    await expect(check(await key.proof({ method: "GET", url }, { jti: "" }))).rejects.toThrow(/jti/);
    await expect(check(await key.proof({ method: "GET", url }, { jti: "x".repeat(257) }))).rejects.toThrow(/jti/);
  });

  it("refuses anything that is not one proof signed by the key it carries", async () => {
    const good = await key.proof({ method: "GET", url });
    const other = await makeDpopKey(() => NOW);
    const [head, payload, signature] = good.split(".");
    const forged = `${head}.${payload}.${(await other.proof({ method: "GET", url })).split(".")[2]}`;
    for (const proof of ["", "junk", `${good}, ${good}`, `${head}.${payload}`, forged, `${head}.${payload}x.${signature}`]) {
      await expect(check(proof)).rejects.toThrow(DpopError);
    }
    // Signed by one key, carrying another.
    await expect(check(await key.proof({ method: "GET", url }, {}, { jwk: other.jwk }))).rejects.toThrow(/signature/);
  });

  it("refuses the wrong typ, a symmetric or unsigned proof, and a key that is not public", async () => {
    await expect(check(await key.proof({ method: "GET", url }, {}, { typ: "JWT" }))).rejects.toThrow(/typ/);
    await expect(check(await key.proof({ method: "GET", url }, {}, { jwk: undefined }))).rejects.toThrow(/public key/);

    const secret = new TextEncoder().encode("a-shared-secret-of-enough-length-000");
    const claims = { htm: "GET", htu: url, iat: NOW, jti: "j1" };
    const symmetric = await new SignJWT(claims)
      .setProtectedHeader({ alg: "HS256", typ: "dpop+jwt", jwk: { kty: "oct", k: "c2VjcmV0" } } as never)
      .sign(secret);
    await expect(check(symmetric)).rejects.toThrow(/algorithm/);
    const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
    const unsigned = `${encode({ alg: "none", typ: "dpop+jwt", jwk: key.jwk })}.${encode(claims)}.AA`;
    await expect(check(unsigned)).rejects.toThrow(/algorithm/);

    const pair = await generateKeyPair("ES256", { extractable: true });
    const privateJwk = await exportJWK(pair.privateKey);
    const leaked = await new SignJWT(claims).setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: privateJwk } as never).sign(pair.privateKey);
    await expect(check(leaked)).rejects.toThrow(/private key/);
  });
});

describe("a Personal Agent that holds a DPoP key", () => {
  let agent: TestAgent;
  let key: DpopKey;
  let other: DpopKey;
  let clock: ReturnType<typeof setup>["clock"];
  beforeAll(async () => {
    agent = await makeTestAgent({ audience: ISSUER, now: () => clock.seconds() });
    key = await makeDpopKey(() => clock.seconds());
    other = await makeDpopKey(() => clock.seconds());
  });

  function start(options: Parameters<typeof setup>[0] = {}) {
    const calls: { url: string; headers: Record<string, string> }[] = [];
    const upstreamFetch = (async (input: RequestInfo | URL, init: RequestInit = {}) => {
      calls.push({ url: String(input), headers: Object.fromEntries(new Headers(init.headers)) });
      return Response.json({ ok: true });
    }) as typeof fetch;
    const t = setup({ upstream: { url: UPSTREAM }, upstreamFetch, identity: testIdentity, agentFetch: serveAgents(agent), ...options });
    clock = t.clock;
    return { ...t, calls };
  }
  type Started = ReturnType<typeof start>;

  const tokenRequest = (t: Started, form: Record<string, string>, proof?: string | null) =>
    t.valet.handle(
      new Request(TOKEN_URL, { method: "POST", headers: proof ? { dpop: proof } : {}, body: new URLSearchParams(form) }),
    );

  /** Alice approves the agent. Resolves to the code it is handed. */
  async function approve(t: Started, withKey = true) {
    const form = new URLSearchParams({
      response_type: "code",
      client_id: agent.clientId,
      redirect_uri: agent.redirectUri,
      code_challenge: await sha256Base64url(VERIFIER),
      code_challenge_method: "S256",
      scope: "api.read",
      action: "allow",
      grant_scope: "api.read",
    });
    if (withKey) form.set("api_key", "sk_alice_key");
    const decision = await t.valet.handle(
      new Request(`${ISSUER}/oauth/authorize`, { method: "POST", headers: { origin: ISSUER, "x-test-person": JSON.stringify(ALICE) }, body: form }),
    );
    return new URL(decision.headers.get("location")!).searchParams.get("code")!;
  }

  const codeForm = async (code: string) => ({
    grant_type: "authorization_code",
    code,
    redirect_uri: agent.redirectUri,
    code_verifier: VERIFIER,
    ...(await agent.assertion()),
  });
  const refreshForm = async (refreshToken: string) => ({ grant_type: "refresh_token", refresh_token: refreshToken, ...(await agent.assertion()) });
  const tokenProof = (from = key) => from.proof({ method: "POST", url: TOKEN_URL });

  /** Sign in with a proof from `key`. */
  async function signIn(t: Started, withKey = true) {
    const response = await tokenRequest(t, await codeForm(await approve(t, withKey)), await tokenProof());
    expect(response.status).toBe(200);
    return (await body(response)) as { access_token: string; refresh_token: string; token_type: string };
  }

  /** Call the API. By default as a correct agent would: DPoP scheme, a proof and a Session header. */
  async function call(
    t: Started,
    token: string,
    { scheme = "DPoP", proof, method = "GET", path = "/projects" }: { scheme?: string; proof?: string | null; method?: string; path?: string } = {},
  ) {
    const url = `${ISSUER}/api${path}`;
    const sent = proof === undefined ? await key.proof({ method, url, accessToken: token }) : proof;
    return t.valet.handle(
      new Request(url, {
        method,
        headers: {
          authorization: `${scheme} ${token}`,
          "poppy-session": await agent.sessionJwt({ method, url, accessToken: token }),
          "poppy-version": "1.0",
          ...(sent ? { dpop: sent } : {}),
        },
      }),
    );
  }

  async function refusedCall(response: Response, error: string) {
    expect(response.status).toBe(401);
    expect((await body(response)).error).toBe(error);
    return response.headers.get("www-authenticate") ?? "";
  }

  it("is told that proofs are accepted, in both metadata documents", async () => {
    const t = start();
    const get = async (path: string) => body(await t.valet.handle(new Request(`${ISSUER}${path}`)));
    expect((await get("/.well-known/oauth-authorization-server")).dpop_signing_alg_values_supported).toContain("ES256");
    expect((await get("/.well-known/oauth-protected-resource")).dpop_signing_alg_values_supported).toContain("ES256");
  });

  it("is issued a token bound to its key, and calls the API with a proof on each call", async () => {
    const t = start();
    const tokens = await signIn(t);
    expect(tokens.token_type).toBe("DPoP");
    expect(decodeJwt(tokens.access_token).cnf).toEqual({ jkt: key.thumbprint });

    expect((await call(t, tokens.access_token)).status).toBe(200);
    expect((await call(t, tokens.access_token, { method: "GET", path: "/projects?page=2" })).status).toBe(200);
    // The API is sent its own credential, and neither the pass nor the proof.
    expect(t.calls[0]!.headers.authorization).toBe("Bearer sk_alice_key");
    expect(t.calls[0]!.headers.dpop).toBeUndefined();
  });

  it("gets nowhere with a bound token and no proof of the key", async () => {
    const t = start();
    const { access_token: token } = await signIn(t);
    const url = `${ISSUER}/api/projects`;

    // The token alone, as whoever copied it would send it.
    expect(await refusedCall(await call(t, token, { scheme: "Bearer", proof: null }), "invalid_token")).toMatch(/^DPoP error="invalid_token", algs="[^"]*ES256/);
    // Even with a good proof beside it, the scheme must say what the token is.
    await refusedCall(await call(t, token, { scheme: "Bearer" }), "invalid_token");
    const cases: [string, string | null][] = [
      ["no proof", null],
      ["another key's proof", await other.proof({ method: "GET", url, accessToken: token })],
      ["a proof for another method", await key.proof({ method: "POST", url, accessToken: token })],
      ["a proof for another path", await key.proof({ method: "GET", url: `${ISSUER}/api/users`, accessToken: token })],
      ["a proof for the token endpoint", await tokenProof()],
      ["a proof for another token", await key.proof({ method: "GET", url, accessToken: "another" })],
      ["a proof that names no token", await key.proof({ method: "GET", url })],
      ["an old proof", await key.proof({ method: "GET", url, accessToken: token }, { iat: clock.seconds() - 600 })],
    ];
    for (const [, proof] of cases) {
      expect(await refusedCall(await call(t, token, { proof }), "invalid_dpop_proof")).toContain('resource_metadata="');
    }
    expect(t.calls).toHaveLength(0);
  });

  it("accepts each proof once", async () => {
    const t = start();
    const { access_token: token } = await signIn(t);
    const proof = await key.proof({ method: "GET", url: `${ISSUER}/api/projects`, accessToken: token });
    expect((await call(t, token, { proof })).status).toBe(200);
    await refusedCall(await call(t, token, { proof }), "invalid_dpop_proof");
    expect(t.calls).toHaveLength(1);
  });

  it("refreshes only with a proof from the key it signed in with", async () => {
    const t = start();
    const first = await signIn(t);

    // A copied refresh token, with the agent's assertion but not its key (Poppy 4.4).
    for (const proof of [null, await tokenProof(other)]) {
      const response = await tokenRequest(t, await refreshForm(first.refresh_token), proof);
      expect(response.status).toBe(400);
      expect((await body(response)).error).toBe("invalid_grant");
    }

    // Those attempts cost the real agent nothing: its refresh token still works.
    const second = await body(await tokenRequest(t, await refreshForm(first.refresh_token), await tokenProof()));
    expect(second.token_type).toBe("DPoP");
    expect(decodeJwt(second.access_token).cnf).toEqual({ jkt: key.thumbprint });
    expect((await call(t, second.access_token)).status).toBe(200);

    // The token that replaced it is bound to the same key.
    const unproven = await tokenRequest(t, await refreshForm(second.refresh_token), null);
    expect((await body(unproven)).error).toBe("invalid_grant");
    const third = await tokenRequest(t, await refreshForm(second.refresh_token), await tokenProof());
    expect(third.status).toBe(200);
  });

  it("is issued nothing for a proof that fails, and loses nothing by it", async () => {
    const t = start();
    const code = await approve(t);
    const bad = [
      "eyJhbGciOiJFUzI1NiJ9.e30.c2ln",
      await key.proof({ method: "GET", url: TOKEN_URL }),
      await key.proof({ method: "POST", url: `${ISSUER}/api/projects` }),
      await key.proof({ method: "POST", url: TOKEN_URL }, { iat: clock.seconds() - 600 }),
    ];
    for (const proof of bad) {
      const response = await tokenRequest(t, await codeForm(code), proof);
      expect(response.status).toBe(400);
      expect((await body(response)).error).toBe("invalid_dpop_proof");
    }
    // The code was not spent.
    const proof = await tokenProof();
    expect((await tokenRequest(t, await codeForm(code), proof)).status).toBe(200);
    // And the proof that bought the tokens buys nothing a second time.
    const replayed = await tokenRequest(t, await codeForm(await approve(t)), proof);
    expect((await body(replayed)).error).toBe("invalid_dpop_proof");
  });

  it("still gets plain tokens when it sends no proof, and they are not DPoP tokens", async () => {
    const t = start();
    const tokens = await body(await tokenRequest(t, await codeForm(await approve(t))));
    expect(tokens.token_type).toBe("Bearer");
    expect(decodeJwt(tokens.access_token).cnf).toBeUndefined();
    expect((await call(t, tokens.access_token, { scheme: "Bearer", proof: null })).status).toBe(200);
    // RFC 9449 7.1: the DPoP scheme is for a token bound to a key.
    await refusedCall(await call(t, tokens.access_token), "invalid_token");

    // A sign-in that began with no key keeps a refresh token anyone with the assertion can use.
    // A proof at refresh binds that one pass and nothing else.
    const refreshed = await body(await tokenRequest(t, await refreshForm(tokens.refresh_token), await tokenProof()));
    expect(refreshed.token_type).toBe("DPoP");
    expect((await tokenRequest(t, await refreshForm(refreshed.refresh_token))).status).toBe(200);
  });

  it("is challenged for either scheme when it sends no token", async () => {
    const t = start();
    const response = await t.valet.handle(new Request(`${ISSUER}/api/projects`));
    expect(response.status).toBe(401);
    const challenges = response.headers.get("www-authenticate") ?? "";
    expect(challenges).toMatch(/^Bearer /);
    expect(challenges).toContain('DPoP algs="');
  });

  it("is given plain tokens, and no word of DPoP, when the owner turns it off", async () => {
    const t = start({ dpop: false });
    const metadata = await body(await t.valet.handle(new Request(`${ISSUER}/.well-known/oauth-authorization-server`)));
    expect(metadata.dpop_signing_alg_values_supported).toBeUndefined();
    // A proof sent anyway is not read, good or bad.
    const tokens = await body(await tokenRequest(t, await codeForm(await approve(t)), "eyJhbGciOiJFUzI1NiJ9.e30.c2ln"));
    expect(tokens.token_type).toBe("Bearer");
    expect((await call(t, tokens.access_token, { scheme: "Bearer", proof: null })).status).toBe(200);
    const unauthorized = await t.valet.handle(new Request(`${ISSUER}/api/projects`));
    expect(unauthorized.headers.get("www-authenticate")).not.toContain("DPoP");
  });

  it("is off where the owner's own code checks the passes, unless the owner asks for it", async () => {
    const apiKeys = { scopes: ["api.read"], connect: async () => {} };
    const off = start({ upstream: undefined, upstreamFetch: undefined, apiKeys });
    const get = async (t: Started) => body(await t.valet.handle(new Request(`${ISSUER}/.well-known/oauth-authorization-server`)));
    expect((await get(off)).dpop_signing_alg_values_supported).toBeUndefined();

    const on = start({ upstream: undefined, upstreamFetch: undefined, apiKeys, dpop: true });
    expect((await get(on)).dpop_signing_alg_values_supported).toContain("ES256");
    const tokens = await signIn(on, false);
    const url = "https://api.owner.example/projects";
    const request = async (headers: Record<string, string>) => new Request(url, { headers });
    const proof = () => key.proof({ method: "GET", url, accessToken: tokens.access_token });

    // A bound pass is nothing without the request that carried it.
    expect(await on.valet.verifyAccessToken(tokens.access_token)).toBeNull();
    expect(await on.valet.verifyAccessToken(tokens.access_token, await request({ authorization: `DPoP ${tokens.access_token}` }))).toBeNull();
    expect(
      await on.valet.verifyAccessToken(tokens.access_token, await request({ authorization: `Bearer ${tokens.access_token}`, dpop: await proof() })),
    ).toBeNull();
    const wrongKey = await other.proof({ method: "GET", url, accessToken: tokens.access_token });
    expect(await on.valet.verifyAccessToken(tokens.access_token, await request({ authorization: `DPoP ${tokens.access_token}`, dpop: wrongKey }))).toBeNull();

    const sent = await proof();
    const good = await on.valet.verifyAccessToken(tokens.access_token, await request({ authorization: `DPoP ${tokens.access_token}`, dpop: sent }));
    expect(good?.cnf).toEqual({ jkt: key.thumbprint });
    // Spent.
    expect(await on.valet.verifyAccessToken(tokens.access_token, await request({ authorization: `DPoP ${tokens.access_token}`, dpop: sent }))).toBeNull();
  });
});
