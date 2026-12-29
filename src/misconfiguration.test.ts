import { afterEach, describe, expect, it, vi } from "vitest";

import { generateSigningKey, localKeys } from "./adapters/localKeys.js";
import { memoryStorage } from "./adapters/memoryStorage.js";
import type { ValetConfig } from "./config.js";
import { lambdaHandler } from "./lambda.js";
import { nodeListener } from "./node.js";
import type { Platform } from "./storage.js";
import { ALICE, ISSUER, SCOPES, body, keys, setup, testIdentity } from "./testing/harness.js";
import { keyHeaderProblem } from "./index.js";
import { createValet } from "./valet.js";

const signingKey = await generateSigningKey();
const UPSTREAM = { url: "https://api.acme.test" };

const good = (): ValetConfig => ({ issuer: ISSUER, name: "Example API", scopes: SCOPES, storage: memoryStorage(), keys });
/** A config with one thing wrong. Nothing here is typed, as in a JavaScript or JSON setup. */
const broken = (wrong: Record<string, unknown>) => () => createValet({ ...good(), ...wrong } as never);

describe("a config that is wrong is refused when Valet is created", () => {
  it.each<[string, Record<string, unknown>, RegExp]>([
    ["no issuer", { issuer: undefined }, /issuer must be text/],
    ["a name that is not text", { name: 42 }, /name must be text.*It was a number/],
    ["no scopes", { scopes: undefined }, /scopes must be a list. It was missing/],
    ["scopes as an object", { scopes: { read: "View" } }, /scopes must be a list. It was an object/],
    ["a scope with no name", { scopes: [{ description: "View" }] }, /scopes\[0\]\.name must be text/],
    ["a scope with no description", { scopes: [{ name: "a" }] }, /scopes\[0\]\.description must be text/],
    ["write given as the text false", { scopes: [{ name: "a", description: "x", write: "false" }] }, /scopes\[0\]\.write must be true or false/],
    ["path instead of paths", { scopes: [{ name: "a", description: "x", path: ["/orders"] }] }, /scopes\[0\]\.path is not a setting. Did you mean paths\?/],
    ["paths as text", { scopes: [{ name: "a", description: "x", paths: "/orders" }] }, /scopes\[0\]\.paths must be a list/],
    ["paths left empty", { scopes: [{ name: "a", description: "x", paths: [] }] }, /would cover nothing/],
    [
      "two scopes of one kind over the same paths",
      { scopes: [{ name: "a", description: "x", paths: ["/orders", "/items"] }, { name: "b", description: "y", paths: ["/items", "/orders"] }] },
      /cover the same paths/,
    ],
    ["a made-up value for changes", { scopes: [{ name: "a", description: "x", changes: "maybe" }] }, /changes must be/],
    ["no storage", { storage: undefined }, /storage must be a storage adapter/],
    ["keys missing a function", { keys: { signJwt: async () => "", jwks: async () => ({ keys: [] }) } }, /keys\.seal must be a function/],
    ["an identity that cannot send anyone to sign in", { identity: { current: async () => null } }, /identity\.signInUrl must be a function/],
    ["anonymous scopes as text", { anonymous: { scopes: "api.read" } }, /anonymous\.scopes must be a list/],
    ["upstream as text", { upstream: "https://api.acme.test" }, /upstream must be an object. It was a string/],
    ["upstream with no address", { upstream: {} }, /upstream\.url must be text/],
    ["upstream that is not a URL", { upstream: { url: "api.acme.test" } }, /upstream\.url must be a full URL/],
    ["a timeout that is not a number", { upstream: { ...UPSTREAM, timeoutSeconds: NaN } }, /timeoutSeconds must be a positive number. It was NaN/],
    ["header at the wrong level", { upstream: { ...UPSTREAM, header: "x-api-key" } }, /upstream\.header is not a setting/],
    ["a prefix that is not text", { upstream: { ...UPSTREAM, auth: { header: "x", prefix: 5 } } }, /prefix must be text/],
    ["callerHeaders given as the text false", { upstream: { ...UPSTREAM, callerHeaders: "false" } }, /upstream\.callerHeaders must be true or false. It was a string/],
    ["callerHeaders given as a list of headers", { upstream: { ...UPSTREAM, callerHeaders: ["Valet-Agent"] } }, /upstream\.callerHeaders must be true or false/],
    ["a misspelled callerHeaders", { upstream: { ...UPSTREAM, callerHeader: true } }, /upstream\.callerHeader is not a setting. Did you mean callerHeaders\?/],
    ["the credential in a header that names the caller", { upstream: { ...UPSTREAM, callerHeaders: true, auth: { header: "VALET-Person" } } }, /upstream\.auth\.header is VALET-Person, and upstream\.callerHeaders keeps/],
    ["an http upstream on a name under localhost", { upstream: { url: "http://api.localhost:3000" } }, /Not every system keeps a name under localhost on this machine/],
    ["upstream pointed at Valet's own forwarder", { upstream: { url: `${ISSUER}/api` } }, /Valet's own address/],
    ["upstream pointed below Valet's own forwarder", { upstream: { url: `${ISSUER}/api/v1` } }, /Valet's own address/],
    ["a credential that is not a function", { upstream: UPSTREAM, credential: "sk_live_123" }, /credential must be a function. It was a string/],
    ["credentials instead of credential", { upstream: UPSTREAM, credentials: async () => "k" }, /config\.credentials is not a setting. Did you mean credential\?/],
    ["a misspelled identity", { idenity: testIdentity }, /config\.idenity is not a setting. Did you mean identity\?/],
    ["the OpenAPI document as unparsed text", { upstream: UPSTREAM, openapi: "openapi: 3.1.0" }, /openapi must be the document as an object/],
    ["something that is not an OpenAPI document", { upstream: UPSTREAM, openapi: { paths: {} } }, /does not look like an OpenAPI document/],
    ["an OpenAPI document with nowhere to forward", { openapi: { openapi: "3.1.0" } }, /openapi is set, but there is no upstream/],
    ["a credential with nowhere to forward", { credential: async () => "k" }, /credential is set, but there is no upstream/],
    ["owner-kept keys beside an upstream", { upstream: UPSTREAM, identity: testIdentity, apiKeys: { scopes: ["api.write"], connect: async () => {} } }, /apiKeys is set with upstream/],
    ["owner-kept keys with nobody signed in", { apiKeys: { scopes: ["api.write"], connect: async () => {} } }, /apiKeys is set, but there is no identity/],
    ["owner-kept keys for a permission that does not exist", { identity: testIdentity, apiKeys: { scopes: ["api.wirte"], connect: async () => {} } }, /apiKeys scope "api\.wirte" is not in scopes/],
    ["owner-kept keys for no permission", { identity: testIdentity, apiKeys: { scopes: [], connect: async () => {} } }, /apiKeys needs at least one scope/],
    ["owner-kept keys with nowhere to go", { identity: testIdentity, apiKeys: { scopes: ["api.write"] } }, /apiKeys\.connect must be a function/],
    ["a key check that is not a function", { upstream: UPSTREAM, verifyKey: "https://api.acme.test/me" }, /verifyKey must be a function. It was a string/],
    ["a misspelled key check", { upstream: UPSTREAM, verifyKeys: async () => true }, /config\.verifyKeys is not a setting. Did you mean verifyKey\?/],
    ["a key check where nobody pastes a key", { identity: testIdentity, verifyKey: async () => true }, /verifyKey is set, but there is neither upstream nor apiKeys/],
    ["a key check beside a credential the owner supplies", { upstream: UPSTREAM, credential: async () => "k", verifyKey: async () => true }, /verifyKey is set with credential/],
    [
      "a key check beside keys the owner finds without the person",
      { identity: testIdentity, apiKeys: { scopes: ["api.write"], automatic: "A key is made for you.", connect: async () => {} }, verifyKey: async () => true },
      /verifyKey is set with apiKeys\.automatic/,
    ],
    ["anonymous agents with no way to get a key", { upstream: UPSTREAM, anonymous: { scopes: ["api.read"] } }, /neither credential nor identity/],
    ["a clock that returns a number", { now: () => Date.now() }, /now must return a Date/],
    ["onError that is not a function", { onError: "log" }, /onError must be a function/],
    ["clientIp given as a header name", { clientIp: "x-forwarded-for" }, /clientIp must be a function/],
    ["a code that lives for a day", { lifetimes: { authCodeSeconds: 86400 } }, /authCodeSeconds must be between 1 and 600/],
    ["a day of clock skew", { lifetimes: { clockSkewSeconds: 86400 } }, /clockSkewSeconds must be between 1 and 300/],
    ["a code that outlasts its claim", { lifetimes: { userCodeSeconds: 7200, claimWindowSeconds: 3600 } }, /cannot outlast the claim/],
    ["a poll interval longer than the code", { lifetimes: { pollIntervalSeconds: 60, userCodeSeconds: 30 } }, /could never poll in time/],
    ["half an attempt", { limits: { userCodeAttempts: 0.5 } }, /userCodeAttempts must be a whole number/],
    ["limits as a number", { limits: 5 }, /limits must be an object/],
    ["a misspelled limit", { limits: { userCodeAttempt: 5 } }, /limits\.userCodeAttempt is not a setting. Did you mean userCodeAttempts\?/],
    ["a call limit of none", { limits: { callsPerMinutePerCaller: 0 } }, /limits\.callsPerMinutePerCaller must be a positive number. It was 0/],
    ["a call limit given as text", { limits: { callsPerMinutePerCaller: "60" } }, /limits\.callsPerMinutePerCaller must be a positive number. It was a string/],
    ["half a change a day", { limits: { writesPerDayPerCaller: 1.5 } }, /limits\.writesPerDayPerCaller must be a whole number of at least 1. It was 1\.5/],
    ["a write limit with no end", { limits: { writesPerDayPerCaller: Infinity } }, /limits\.writesPerDayPerCaller must be a positive number. It was Infinity/],
    ["a misspelled call limit", { limits: { callsPerMinutePerCallers: 5 } }, /limits\.callsPerMinutePerCallers is not a setting. Did you mean callsPerMinutePerCaller\?/],
  ])("%s", (_name, wrong, message) => {
    expect(broken(wrong)).toThrow(message);
    expect(broken(wrong)).toThrow(/^Valet: /);
  });

  it("takes a key check wherever a person pastes a key", () => {
    const verifyKey = async () => true;
    expect(broken({ upstream: UPSTREAM, verifyKey })).not.toThrow();
    expect(broken({ upstream: UPSTREAM, identity: testIdentity, verifyKey })).not.toThrow();
    expect(broken({ identity: testIdentity, apiKeys: { scopes: ["api.write"], connect: async () => {} }, verifyKey })).not.toThrow();
  });

  it("with no config at all", () => {
    expect(() => createValet(undefined as never)).toThrow(/config must be an object. It was missing/);
  });

  it("names the function a storage adapter from an earlier version lacks", () => {
    const old = memoryStorage() as unknown as Record<string, Record<string, unknown>>;
    delete old.counters!.read;
    expect(broken({ storage: old })).toThrow(/storage\.counters\.read must be a function.*earlier version/);
    const older = memoryStorage() as unknown as Record<string, Record<string, unknown>>;
    delete older.agents!.admit;
    expect(broken({ storage: older })).toThrow(/storage\.agents\.admit/);
    // Written before a person's sign-ins could be listed.
    const oldest = memoryStorage() as unknown as Record<string, Record<string, unknown>>;
    delete oldest.grants!.listRefreshTokens;
    expect(broken({ storage: oldest })).toThrow(/storage\.grants\.listRefreshTokens must be a function.*earlier version/);
  });

  it("takes an API on the same host as Valet, which is a loop only under Valet's own forwarder", () => {
    // An app that serves its API at /v1 and mounts Valet beside it.
    expect(broken({ upstream: { url: `${ISSUER}/v1` }, credential: async () => "k" })).not.toThrow();
    expect(broken({ upstream: { url: ISSUER }, credential: async () => "k" })).not.toThrow();
    const mounted = { issuer: "https://example.com/valet" };
    expect(broken({ ...mounted, upstream: { url: "https://example.com/v1" }, credential: async () => "k" })).not.toThrow();
    expect(broken({ ...mounted, upstream: { url: "https://example.com/valet/api" }, credential: async () => "k" })).toThrow(/Valet's own address/);
  });

  it("prints an error when no onError was given, instead of dropping it", async () => {
    const printed: unknown[] = [];
    const original = console.error;
    console.error = (...args: unknown[]) => void printed.push(...args);
    try {
      const valet = createValet({ ...good(), upstream: UPSTREAM, keys: localKeys({ signingKey }) });
      expect((await valet.handle(new Request(`${ISSUER}/.well-known/jwks.json`))).status).toBe(503);
    } finally {
      console.error = original;
    }
    expect(String(printed[0])).toMatch(/the self-check failed/);
  });

  it("never repeats a value that may be a secret", () => {
    expect(broken({ upstream: UPSTREAM, credential: "sk_live_123" })).not.toThrow(/sk_live/);
  });

  it("still takes every setting spelled right", () => {
    expect(() =>
      createValet({
        ...good(),
        resource: "https://api.acme.test/",
        identity: testIdentity,
        anonymous: { scopes: ["api.read"] },
        upstream: { ...UPSTREAM, auth: { header: "X_Api-Key", prefix: "" }, timeoutSeconds: 10 },
        openapi: { openapi: "3.1.0", paths: {} },
        lifetimes: { accessTokenSeconds: 600 },
        limits: { userCodeAttempts: 3 },
        clientIp: () => undefined,
        onEvent: () => {},
        onError: () => {},
        now: () => new Date(),
        selfCheck: false,
      }),
    ).not.toThrow();
  });
});

describe("a mount, a pass-through or a call hook that is wrong is refused when Valet is created", () => {
  const PASS = { ...UPSTREAM, passThrough: true };
  // A limit is given by default, so that each case is refused for the one thing wrong with it.
  const passing = (wrong: Record<string, unknown>) => broken({ scopes: [], upstream: PASS, limitCall: async () => null, ...wrong });

  it.each<[string, Record<string, unknown>, RegExp]>([
    ["a mount with no leading slash", { upstream: { ...UPSTREAM, mount: "proxy" } }, /upstream\.mount must be "\/" or a path such as "\/api"/],
    ["a mount that ends in a slash", { upstream: { ...UPSTREAM, mount: "/proxy/" } }, /upstream\.mount must be/],
    ["a mount with a step up in it", { upstream: { ...UPSTREAM, mount: "/a/../b" } }, /upstream\.mount must be/],
    ["a mount with a query", { upstream: { ...UPSTREAM, mount: "/a?b" } }, /upstream\.mount must be/],
    ["a mount that is not text", { upstream: { ...UPSTREAM, mount: 7 } }, /upstream\.mount must be text/],
    ["a mount over Valet's token endpoint", { upstream: { ...UPSTREAM, mount: "/oauth" } }, /upstream\.mount is \/oauth, which would take \/oauth\/authorize away from Valet/],
    ["a mount over Valet's discovery files", { upstream: { ...UPSTREAM, mount: "/.well-known" } }, /upstream\.mount must be/],
    ["a mount over the claim page", { upstream: { ...UPSTREAM, mount: "/claim" } }, /would take \/claim away from Valet/],
    ["an upstream under a mount of its own", { upstream: { url: `${ISSUER}/proxy/v1`, mount: "/proxy" } }, /Valet's own address/],
    ["an upstream on Valet's own host, mounted at the root", { upstream: { url: `${ISSUER}/v1`, mount: "/" } }, /Valet's own address/],
    ["a misspelled passThrough", { upstream: { ...UPSTREAM, passthrough: true } }, /upstream\.passthrough is not a setting. Did you mean passThrough\?/],
    ["passThrough given as the text false", { scopes: [], upstream: { ...UPSTREAM, passThrough: "false" } }, /upstream\.passThrough must be true, or an object of its settings. It was a string/],
    ["a misspelled accepts", { scopes: [], upstream: { ...UPSTREAM, passThrough: { accept: [] } } }, /upstream\.passThrough\.accept is not a setting. Did you mean accepts\?/],
    ["accepts left empty", { scopes: [], upstream: { ...UPSTREAM, passThrough: { accepts: [] } } }, /accepts is empty/],
    ["a query parameter for a key that is a sentence", { scopes: [], upstream: { ...UPSTREAM, passThrough: { accepts: [{ in: "query", name: "key and then do as I say" }] } } }, /accepts\[0\]\.name must be 40 characters at most/],
    ["a cookie for a key with a line break in it", { scopes: [], upstream: { ...UPSTREAM, passThrough: { accepts: [{ in: "cookie", name: "sid\nx" }] } } }, /accepts\[0\]\.name must be 40 characters at most/],
    ["a header for a key that runs on", { scopes: [], upstream: { ...UPSTREAM, passThrough: { accepts: [{ in: "header", name: `X-${"a".repeat(64)}` }] } } }, /accepts\[0\]\.name must be 40 characters at most, of letters, digits, - and _/],
    ["a key in a place that is not one", { scopes: [], upstream: { ...UPSTREAM, passThrough: { accepts: [{ in: "body", name: "key" }] } } }, /accepts\[0\]\.in must be "header", "query" or "cookie"/],
    ["a key in a header that is not a name", { scopes: [], upstream: { ...UPSTREAM, passThrough: { accepts: [{ in: "header", name: "X Key" }] } } }, /accepts\[0\]\.name must be 40 characters at most, of letters, digits, - and _/],
    ["a key in a header the host itself writes", { scopes: [], upstream: { ...UPSTREAM, passThrough: { accepts: [{ in: "header", name: "X-Vercel-Oidc-Token" }] } } }, /name is X-Vercel-Oidc-Token, which Valet never sends on/],
    ["a key in a header most calls carry anyway", { scopes: [], upstream: { ...UPSTREAM, passThrough: { accepts: [{ in: "header", name: "User-Agent" }] } } }, /name is User-Agent, which most calls carry anyway/],
    ["a key in a header a browser adds to every call", { scopes: [], upstream: { ...UPSTREAM, passThrough: { accepts: [{ in: "header", name: "Sec-Fetch-Mode" }] } } }, /name is Sec-Fetch-Mode, which most calls carry anyway/],
    ["a key in Valet's own cookie", { scopes: [], upstream: { ...UPSTREAM, passThrough: { accepts: [{ in: "cookie", name: "__Host-valet_session" }] } } }, /which is Valet's own cookie/],
    ["a page for keys with an address that runs on", { scopes: [], upstream: { ...UPSTREAM, passThrough: { keysUrl: `https://petstore.example/${"k".repeat(500)}` } } }, /keysUrl must be 500 characters at most/],
    ["unlimited given as text", { scopes: [], upstream: { ...UPSTREAM, passThrough: { unlimited: "yes" } } }, /upstream\.passThrough\.unlimited must be true or false/],
    ["a key in the Host header", { scopes: [], upstream: { ...UPSTREAM, passThrough: { accepts: [{ in: "header", name: "Host" }] } } }, /name is Host, which Valet never sends on/],
    ["a key in a header that names the caller's address", { scopes: [], upstream: { ...UPSTREAM, passThrough: { accepts: [{ in: "header", name: "X_Forwarded_For" }] } } }, /which Valet never sends on/],
    ["a key in the Cookie header as a whole", { scopes: [], upstream: { ...UPSTREAM, passThrough: { accepts: [{ in: "header", name: "Cookie" }] } } }, /which Valet never sends on/],
    ["a prefix on a key in the query", { scopes: [], upstream: { ...UPSTREAM, passThrough: { accepts: [{ in: "query", name: "key", prefix: "Bearer " }] } } }, /prefix is only for a key in a header/],
    ["a prefix that could start a header of its own", { scopes: [], upstream: { ...UPSTREAM, passThrough: { accepts: [{ in: "header", name: "Authorization", prefix: "Bearer\r\nX: " }] } } }, /prefix must be one word and a space/],
    ["a page for keys that is not https", { scopes: [], upstream: { ...UPSTREAM, passThrough: { keysUrl: "http://petstore.example/keys" } } }, /keysUrl must be an https URL/],
    ["a page for keys that is not a URL", { scopes: [], upstream: { ...UPSTREAM, passThrough: { keysUrl: "javascript:alert(1)" } } }, /keysUrl must be an http or https URL/],
    ["dropHeaders as one name", { upstream: { ...UPSTREAM, dropHeaders: "x-vercel-*" } }, /upstream\.dropHeaders must be a list/],
    ["dropHeaders that would drop everything", { upstream: { ...UPSTREAM, dropHeaders: ["*"] } }, /dropHeaders has "\*"/],
    ["dropHeaders with a star in the middle", { upstream: { ...UPSTREAM, dropHeaders: ["x-*-id"] } }, /Each entry is a header name, or the start of one/],
    ["a size limit that is not a whole number", { upstream: { ...UPSTREAM, maxRequestBytes: 1.5 } }, /upstream\.maxRequestBytes must be a whole number/],
    ["a size limit of nothing", { upstream: { ...UPSTREAM, maxResponseBytes: 0 } }, /upstream\.maxResponseBytes must be a whole number of at least 1/],
    ["allowPrivateNetwork given as text", { upstream: { ...UPSTREAM, allowPrivateNetwork: "yes" } }, /upstream\.allowPrivateNetwork must be true or false/],
    ["allowPrivateNetwork beside a fetch of the owner's own", { upstream: { ...UPSTREAM, allowPrivateNetwork: false }, credential: async () => "k", upstreamFetch: fetch }, /allowPrivateNetwork is set with upstreamFetch/],
    ["a call hook that is not a function", { upstream: UPSTREAM, onCall: "log" }, /onCall must be a function. It was a string/],
    ["a call hook with nothing to forward", { onCall: () => {} }, /onCall is set, but there is no upstream/],
    ["bodies asked for with nobody to hand them to", { upstream: UPSTREAM, captureBodies: { maxBytes: 1024 } }, /captureBodies is set, but there is no onCall/],
    ["bodies asked for with no size", { upstream: UPSTREAM, onCall: () => {}, captureBodies: {} }, /captureBodies\.maxBytes must be a whole number/],
    ["bodies asked for whole", { upstream: UPSTREAM, onCall: () => {}, captureBodies: { maxBytes: 50_000_000 } }, /captureBodies\.maxBytes may be 1048576 at most/],
    ["bodies asked for with true", { upstream: UPSTREAM, onCall: () => {}, captureBodies: true }, /captureBodies must be an object/],
    ["a fingerprint with no key passed through", { upstream: UPSTREAM, keyFingerprint: () => "x" }, /keyFingerprint is set, but upstream\.passThrough is not/],
    ["a call limit with no key passed through", { upstream: UPSTREAM, limitCall: async () => null }, /limitCall is set, but upstream\.passThrough is not/],
    ["a fingerprint with no API to forward to", { keyFingerprint: () => "x" }, /keyFingerprint is set, but there is no upstream/],
    ["a call limit with no API to forward to", { limitCall: async () => null }, /limitCall is set, but there is no upstream/],
  ])("%s", (_name, wrong, message) => {
    expect(broken(wrong)).toThrow(message);
  });

  // With pass-through there is no pass and nobody signs in. Each of these would be set and never used.
  it.each<[string, Record<string, unknown>, RegExp]>([
    ["scopes, which nothing would check", { scopes: SCOPES }, /scopes must be an empty list with upstream\.passThrough/],
    ["a sign-in", { identity: testIdentity }, /identity is set with upstream\.passThrough/],
    ["a key of the owner's own", { credential: async () => "k" }, /credential is set with upstream\.passThrough/],
    ["a key check", { verifyKey: async () => true }, /verifyKey is set with upstream\.passThrough/],
    ["a header for the owner's key", { upstream: { ...PASS, auth: { header: "x-api-key" } } }, /upstream\.auth is set with upstream\.passThrough.*accepts/],
    ["headers that name the caller", { upstream: { ...PASS, callerHeaders: true } }, /upstream\.callerHeaders is set with upstream\.passThrough/],
    ["passes bound to a key", { dpop: true }, /dpop is set with upstream\.passThrough/],
    ["a limit counted by pass", { limits: { callsPerMinutePerCaller: 60 } }, /limits\.callsPerMinutePerCaller is set with upstream\.passThrough.*limitCall/],
    ["no limit on calls, and nothing said about going without", { limitCall: undefined }, /upstream\.passThrough is set with no limitCall.*unlimited/],
    ["a limit on calls and a word that there is none", { upstream: { ...UPSTREAM, passThrough: { unlimited: true } } }, /unlimited is set, and so is limitCall/],
    ["a wait for the API that anyone could hold a connection for", { upstream: { ...PASS, timeoutSeconds: 1e9 } }, /upstream\.timeoutSeconds may be 300 at most with upstream\.passThrough/],
    ["an API on this machine", { upstream: { url: "http://localhost:3000", passThrough: true } }, /on this machine or a private network \(localhost\).*allowPrivateNetwork/],
    ["an API on a private address", { upstream: { url: "https://10.0.0.5/v1", passThrough: true } }, /on this machine or a private network \(10\.0\.0\.5\)/],
    ["an API at the cloud's own metadata address", { upstream: { url: "http://169.254.169.254", passThrough: true, allowInsecure: true } }, /on this machine or a private network/],
    ["an API on an IPv6 address of this machine", { upstream: { url: "https://[::1]:8443", passThrough: true } }, /on this machine or a private network/],
    ["an API under a name kept for private networks", { upstream: { url: "https://api.internal/v1", passThrough: true } }, /on this machine or a private network/],
  ])("pass-through with %s", (_name, wrong, message) => {
    expect(passing(wrong)).toThrow(message);
  });

  it("takes pass-through with every setting spelled right", () => {
    expect(
      passing({
        upstream: {
          ...UPSTREAM,
          mount: "/",
          passThrough: { accepts: [{ in: "header", name: "Authorization", prefix: "Bearer " }, { in: "header", name: "X_Api_Key" }, { in: "query", name: "api_key" }, { in: "cookie", name: "session" }], keysUrl: "https://acme.test/keys" },
          dropHeaders: ["x-vercel-*", "X-Internal"],
          maxRequestBytes: 1_000_000,
          maxResponseBytes: 5_000_000,
          timeoutSeconds: 10,
        },
        openapi: { openapi: "3.1.0", paths: {} },
        onCall: () => {},
        captureBodies: { maxBytes: 4096 },
        keyFingerprint: () => "fp",
        limitCall: async () => null,
      }),
    ).not.toThrow();
    // On this machine only once the owner says so, or sends the calls with a fetch of their own.
    expect(passing({ upstream: { url: "http://localhost:3000", passThrough: true, allowPrivateNetwork: true } })).not.toThrow();
    expect(passing({ upstream: { url: "http://localhost:3000", passThrough: true }, upstreamFetch: fetch })).not.toThrow();
    // Going without a limit is allowed once it is said.
    expect(passing({ limitCall: undefined, upstream: { ...UPSTREAM, passThrough: { unlimited: true } } })).not.toThrow();
    // Switched off is the same as left out.
    expect(broken({ upstream: { ...UPSTREAM, passThrough: false } })).not.toThrow();
  });

  it("takes a header spelled with an underscore that only reads like one most calls carry", () => {
    for (const name of ["USER_AGENT", "Sec_Key", "Sec-Token", "Sec-Api-Key"]) {
      expect(passing({ upstream: { ...UPSTREAM, passThrough: { accepts: [{ in: "header", name }] } } })).not.toThrow();
    }
  });

  it("says the same of one header name when asked, without a Valet being created", () => {
    expect(keyHeaderProblem("X-Api-Key")).toBeNull();
    expect(keyHeaderProblem("Authorization")).toBeNull();
    expect(keyHeaderProblem("USER_AGENT")).toBeNull();
    expect(keyHeaderProblem("User-Agent")).toBe("The header is User-Agent, which most calls carry anyway. An API's key cannot arrive in it.");
    expect(keyHeaderProblem("sec-ch-ua")).toMatch(/which most calls carry anyway/);
    expect(keyHeaderProblem("Host")).toBe("The header is Host, which Valet never sends on. An API's key cannot arrive in it.");
    expect(keyHeaderProblem("X_Forwarded_For")).toMatch(/which Valet never sends on/);
    expect(keyHeaderProblem("X Key")).toBe("The header must be 40 characters at most, of letters, digits, - and _.");
    expect(keyHeaderProblem(undefined as never)).toMatch(/must be 40 characters at most/);
    // Named for where it was found, as the refusal at creation names it.
    expect(keyHeaderProblem("Accept", "accepts[0].name")).toMatch(/^accepts\[0\]\.name is Accept, which most calls carry anyway/);
  });

  it("leaves a Valet with no upstream exactly as it was", async () => {
    const valet = createValet({ ...good(), selfCheck: false });
    for (const path of ["/api", "/api/projects", "/projects"]) {
      const response = await valet.handle(new Request(`${ISSUER}${path}`, { headers: { authorization: "Bearer sk_someones_key" } }));
      expect(response.status).toBe(404);
      expect(await response.json()).toEqual({ error: "not_found" });
    }
    expect((await valet.handle(new Request(`${ISSUER}/.well-known/oauth-authorization-server`))).status).toBe(200);
  });
});

describe("keys that are wrong are refused when they are made", () => {
  const wrong = (options: unknown) => () => localKeys(options as never);

  it.each<[string, unknown, RegExp]>([
    ["no options", undefined, /localKeys must be an object/],
    ["no signing key", {}, /signingKey must be a private key in JWK form/],
    ["a misspelled option", { signingKey, encryptionKey: "x" }, /localKeys\.encryptionKey is not a setting/],
    ["an algorithm Valet's own checks refuse", { signingKey: { ...signingKey, alg: "ES256K" } }, /ES256K, which Valet does not accept/],
    ["an algorithm that does not go with the key", { signingKey: { ...signingKey, alg: "ES256" } }, /does not go with its key type/],
    ["a 1024-bit RSA key", { signingKey: { ...signingKey, n: signingKey.n!.slice(0, 171) } }, /less than 2048 bits/],
    ["an encryption secret that was never set", { signingKey, encryptionSecret: "" }, /encryptionSecret must be 32 or more random bytes.*It was empty/],
    ["an encryption secret that is not base64", { signingKey, encryptionSecret: `not base64! ${"x".repeat(40)}` }, /must be base64 or base64url text/],
    ["an encryption secret cut one character short", { signingKey, encryptionSecret: "A".repeat(45) }, /cut short or has a character too many/],
    ["an encryption secret that is too short", { signingKey, encryptionSecret: "c2hvcnQ" }, /at least 32 bytes. It was 5/],
    ["retired keys that are not a list", { signingKey, retiredKeys: signingKey }, /retiredKeys must be a list/],
    ["the signing key listed as retired too", { signingKey, retiredKeys: [signingKey] }, /is the signing key itself/],
  ])("%s", (_name, options, message) => {
    expect(wrong(options)).toThrow(message);
  });

  it("takes an encryption secret in either base64 alphabet", () => {
    // 32 bytes, as `openssl rand -base64 32` prints them and as base64url.
    const standard = "q+7/q+7/q+7/q+7/q+7/q+7/q+7/q+7/q+7/q+7/q+4=";
    expect(() => localKeys({ signingKey, encryptionSecret: standard })).not.toThrow();
    expect(() => localKeys({ signingKey, encryptionSecret: standard.replace(/\+/g, "-").replace(/\//g, "_").replace("=", "") })).not.toThrow();
  });

  it("reports a key that will not load when it is first used, and not as a crash", async () => {
    // The shape is right and the numbers are nonsense. Some versions of Node refuse to import it,
    // and others import it and fail to sign with it. Either way the report names the key.
    const nonsense = { ...signingKey, d: "AAAA", p: "AAAA", q: "AAAA", dp: "AAAA", dq: "AAAA", qi: "AAAA" };
    const unusable = localKeys({ signingKey: nonsense });
    await expect(unusable.signJwt({ a: 1 }, { typ: "x" })).rejects.toThrow(/signingKey could not be loaded or does not sign/);
  });
});

describe("platforms and providers that are wrong are refused", () => {
  const platform = (over: Record<string, unknown> = {}) => ({
    id: "acme",
    issuer: "https://agents.acme.test",
    keys: { jwksUri: "https://agents.acme.test/keys.json" },
    scopes: ["api.read"],
    ...over,
  });
  const withPlatform = (over: Record<string, unknown>) => () => memoryStorage({ platforms: [platform(over) as unknown as Platform] });

  it.each<[string, Record<string, unknown>, RegExp]>([
    ["no scopes", { scopes: undefined }, /platform "acme": scopes must be a list/],
    ["scopes left empty", { scopes: [] }, /could be granted nothing/],
    ["scope instead of scopes", { scope: ["api.read"] }, /platforms\[0\]\.scope is not a setting. Did you mean scopes\?/],
    ["a negative cap", { maxAgents: -1 }, /maxAgents must be a whole number of at least 1/],
    ["a key with no type", { keys: { jwks: { keys: [{ kid: "a" }] } } }, /kty undefined/],
    ["a weak RSA key", { keys: { jwks: { keys: [{ kty: "RSA", n: "abc", e: "AQAB" }] } } }, /less than 2048 bits/],
    ["two ways to get keys", { keys: { jwksUri: "https://agents.acme.test/k", discovery: "oauth" } }, /exactly one of/],
    ["a tenant with no value", { tenant: { claim: "org" } }, /tenant needs both/],
  ])("a platform with %s", (_name, over, message) => {
    expect(withPlatform(over)).toThrow(message);
  });

  it("when the lists are not lists, or an option is misspelled", () => {
    expect(() => memoryStorage({ platforms: { acme: platform() } } as never)).toThrow(/platforms must be a list/);
    expect(() => memoryStorage({ plaforms: [] } as never)).toThrow(/memoryStorage\.plaforms is not a setting/);
    expect(() => memoryStorage({ providers: [{ issuer: "https://p.acme.test", keys: { discovery: "oidc" } }] } as never)).toThrow(/name must be text/);
  });
});

describe("adapters given the wrong address are refused", () => {
  it("takes the address from Valet itself, so none has to be given", () => {
    const valet = createValet({ ...good(), issuer: "https://example.com/valet" });
    expect(() => nodeListener(valet)).not.toThrow();
    expect(() => lambdaHandler(valet)).not.toThrow();
    expect(() => nodeListener(valet, { origin: "https://example.com" })).not.toThrow();
  });

  it("refuses one that disagrees with the issuer, or carries a path", () => {
    const valet = createValet(good());
    expect(() => nodeListener(valet, { origin: "https://other.example" })).toThrow(/this Valet's issuer is at https:\/\/valet\.example/);
    expect(() => lambdaHandler(valet, { origin: "https://other.example" })).toThrow(/Leave origin out/);
    expect(() => nodeListener(valet, { origin: `${ISSUER}/valet` })).toThrow(/only scheme, host and port/);
    expect(() => nodeListener(valet, { clientIpHeader: 5 } as never)).toThrow(/clientIpHeader must be text/);
    expect(() => nodeListener(valet, { orgin: ISSUER } as never)).toThrow(/Did you mean origin\?/);
    expect(() => nodeListener({} as never)).toThrow(/needs the Valet that createValet returned/);
  });

  it("says once when the proxy header it was told to read never arrives", async () => {
    const { createServer } = await import("node:http");
    const errors: unknown[] = [];
    // No onError on the adapter, as in the readme: the warning goes to the one the Valet was given.
    const valet = createValet({ ...good(), selfCheck: false, onError: (error) => errors.push(error) });
    const server = createServer(nodeListener(valet, { clientIpHeader: "x-real-ip" }));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const url = `http://127.0.0.1:${(server.address() as { port: number }).port}/.well-known/jwks.json`;
    try {
      await fetch(url);
      await fetch(url);
      await fetch(url, { headers: { "x-real-ip": "203.0.113.9" } });
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
    expect(errors).toHaveLength(1);
    expect(String(errors[0])).toMatch(/a request arrived without it. Is the proxy setting that header\?/);
  });

  it("names an event that is not the kind the Lambda adapter reads", async () => {
    const handler = lambdaHandler(createValet({ ...good(), selfCheck: false }));
    // What an API Gateway REST API sends: payload format 1.0.
    const restApiEvent = { httpMethod: "GET", path: "/x", headers: {}, requestContext: { stage: "prod" } };
    await expect(handler(restApiEvent as never)).rejects.toThrow(/payload format 2\.0/);
    await expect(handler(undefined as never)).rejects.toThrow(/payload format 2\.0/);
  });

  it("is told plainly when handed something that is not a Request", async () => {
    await expect(createValet(good()).handle({ url: "/x" } as never)).rejects.toThrow(/handle takes a Request/);
  });
});

describe("what the owner's own functions return is checked", () => {
  const consent = (t: ReturnType<typeof setup>) =>
    t.valet.handle(new Request(`${ISSUER}/oauth/authorize?response_type=code&client_id=https://agent.example/agent.json`));

  it.each<[string, unknown, RegExp]>([
    ["a person with no id", { email: "alice@example.com" }, /identity\.current must return null or a person/],
    ["a person whose id is a number", { id: 7 }, /an `id` that is text/],
    ["a person whose id is empty", { id: "" }, /an `id` that is text and not empty/],
    ["a name instead of a person", "alice", /identity\.current must return null or a person/],
    ["an email that is not text", { id: "u1", email: { address: "a@b.c" } }, /email is not text/],
  ])("identity.current returning %s is an error, and nothing is stored under it", async (_name, returned, message) => {
    // With no id, everything this person owned would be stored under "undefined", and shared.
    const t = setup({
      identity: { current: async () => returned as never, signInUrl: (to) => to },
      upstream: UPSTREAM,
      agentFetch: async () => ({
        client_id: "https://agent.example/agent.json",
        jwks_uri: "https://agent.example/jwks.json",
        redirect_uris: ["https://agent.example/cb"],
        token_endpoint_auth_method: "private_key_jwt",
      }),
    });
    const query = "response_type=code&client_id=https://agent.example/agent.json&redirect_uri=https://agent.example/cb&code_challenge=" + "a".repeat(43) + "&code_challenge_method=S256&scope=api.read";
    const response = await t.valet.handle(new Request(`${ISSUER}/oauth/authorize?${query}`));
    expect(response.status).toBe(500);
    expect(String(t.errors[0])).toMatch(message);
    expect(await t.storage.credentials.find("undefined")).toBeNull();
  });

  it("takes undefined from identity.current to mean nobody is signed in", async () => {
    const t = setup({ identity: { current: async () => undefined as never, signInUrl: (to) => `https://login.acme.test/?to=${encodeURIComponent(to)}` } });
    const registered = await body(await t.postJson("/agent/identity", { type: "service_auth", login_hint: ALICE.email }));
    expect((await t.claimPage(registered.claim)).status).toBe(303);
  });

  it("takes a path from signInUrl as being on Valet's own host, and refuses what is not a URL", async () => {
    const withUrl = (signInUrl: () => unknown) => setup({ identity: { current: async () => null, signInUrl: signInUrl as never } });
    const claim = async (t: ReturnType<typeof setup>) =>
      t.claimPage((await body(await t.postJson("/agent/identity", { type: "service_auth", login_hint: ALICE.email }))).claim);

    const relative = await claim(withUrl(() => "/login?next=x"));
    expect(relative.headers.get("location")).toBe(`${ISSUER}/login?next=x`);

    for (const returned of [undefined, 5, "javascript:alert(1)", { url: "https://login.acme.test" }]) {
      const t = withUrl(() => returned);
      expect((await claim(t)).status).toBe(500);
      expect(String(t.errors[0])).toMatch(/identity\.signInUrl must return/);
    }
  });

  it("refuses a credential that is not text, and sends nothing to the API", async () => {
    for (const returned of [{ key: "sk_live_secret" }, 12345, "", ["sk_live_secret"]]) {
      const sent: unknown[] = [];
      const acme = await (await import("./testing/harness.js")).makeSigner("https://agents.acme.test");
      const t = setup({
        upstream: UPSTREAM,
        upstreamFetch: (async (...args: unknown[]) => (sent.push(args), Response.json({}))) as never,
        credential: (async () => returned) as never,
        platforms: [{ id: "acme", issuer: acme.issuer, keys: { jwks: acme.jwks }, scopes: ["api.read"] }],
      });
      const now = t.clock.seconds();
      const assertion = await acme.sign({ iss: acme.issuer, sub: "a1", aud: ISSUER, iat: now, exp: now + 300, jti: crypto.randomUUID() });
      const { access_token } = await body(await t.token({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion }));
      const call = await t.valet.handle(new Request(`${ISSUER}/api/projects`, { headers: { authorization: `Bearer ${access_token}` } }));
      expect(call.status).toBe(500);
      expect(sent).toEqual([]);
      expect(String(t.errors[0])).toMatch(/credential must return the credential as text/);
      expect(String(t.errors[0])).not.toContain("sk_live_secret");
    }
  });

  it("refuses a key check that answers with anything but true or false, and stores nothing", async () => {
    // Text such as "invalid" is truthy, and would have passed every key.
    for (const returned of ["invalid", 1, undefined, null, { ok: true }, "sk_live_secret"]) {
      const t = setup({
        identity: testIdentity,
        upstream: UPSTREAM,
        verifyKey: (async () => returned) as never,
        agentFetch: async () => ({
          client_id: "https://agent.example/agent.json",
          jwks_uri: "https://agent.example/jwks.json",
          redirect_uris: ["https://agent.example/cb"],
          token_endpoint_auth_method: "private_key_jwt",
        }),
      });
      const form = new URLSearchParams({
        response_type: "code",
        client_id: "https://agent.example/agent.json",
        redirect_uri: "https://agent.example/cb",
        code_challenge: "a".repeat(43),
        code_challenge_method: "S256",
        scope: "api.read",
        action: "allow",
        grant_scope: "api.read",
        api_key: "sk_live_secret",
      });
      const response = await t.valet.handle(
        new Request(`${ISSUER}/oauth/authorize`, { method: "POST", headers: { origin: ISSUER, "x-test-person": JSON.stringify(ALICE) }, body: form }),
      );
      expect(response.status).toBe(500);
      expect(response.headers.get("location")).toBeNull();
      expect(await response.text()).not.toMatch(/verifyKey|sk_live/);
      expect(String(t.errors[0])).toMatch(/verifyKey must return true or false/);
      expect(String(t.errors[0])).not.toContain("sk_live_secret");
      expect(await t.storage.credentials.find(ALICE.id)).toBeNull();
    }
  });

  it("refuses an OpenAPI function that returns something else", async () => {
    const t = setup({ identity: testIdentity, upstream: UPSTREAM, openapi: (async () => "openapi: 3.1.0") as never });
    expect((await t.valet.handle(new Request(`${ISSUER}/openapi.json`))).status).toBe(500);
    expect(String(t.errors[0])).toMatch(/openapi\(\) must be the document as an object/);
  });

  it("answers the consent page's caller, whoever that is, without the message", async () => {
    const t = setup({ identity: { current: async () => ({}) as never, signInUrl: (to) => to } });
    const response = await consent(t);
    expect(await response.text()).not.toMatch(/identity|person/);
  });
});

describe("the self-check", () => {
  afterEach(() => vi.useRealTimers());
  const jwksRequest = () => new Request(`${ISSUER}/.well-known/jwks.json`);
  const make = (over: Partial<ValetConfig>, errors: unknown[] = []) =>
    createValet({ ...good(), onError: (error) => errors.push(error), ...over });

  it("passes for a setup that works, and then requests are served", async () => {
    const valet = make({ upstream: UPSTREAM });
    await expect(valet.check()).resolves.toBeUndefined();
    expect((await valet.handle(jwksRequest())).status).toBe(200);
  });

  it("runs on the first request, and refuses to serve when keys cannot lock a pasted key", async () => {
    // The readme's own mistake waiting to happen: an encryption secret read from an unset variable.
    const errors: unknown[] = [];
    const valet = make({ upstream: UPSTREAM, keys: localKeys({ signingKey }) }, errors);
    const response = await valet.handle(jwksRequest());
    expect(response.status).toBe(503);
    expect(await response.text()).not.toContain("encryptionSecret");
    expect(String(errors[0])).toMatch(/self-check failed. keys cannot lock and open an API key.*encryptionSecret is not set/);
    await expect(valet.check()).rejects.toThrow(/encryptionSecret is not set/);
  });

  it("does not ask for encryption from a setup that never locks anything", async () => {
    const valet = make({ upstream: UPSTREAM, credential: async () => "k", keys: localKeys({ signingKey }) });
    await expect(valet.check()).resolves.toBeUndefined();
    await expect(make({ keys: localKeys({ signingKey }) }).check()).resolves.toBeUndefined();
  });

  it("catches keys that publish a different key from the one they sign with", async () => {
    const other = localKeys({ signingKey: await generateSigningKey() });
    const mismatched = { ...keys, jwks: () => other.jwks() };
    await expect(make({ keys: mismatched }).check()).rejects.toThrow(/keys cannot sign a pass that keys\.jwks can verify/);
  });

  it("catches keys that would publish their private half", async () => {
    const leaky = { ...keys, jwks: async () => ({ keys: [signingKey] }) };
    await expect(make({ keys: leaky }).check()).rejects.toThrow(/returned a private key/);
  });

  it("catches keys that open a locked value for anyone", async () => {
    const loose = { ...keys, seal: async (value: string) => `x${btoa(value)}`, open: async (sealed: string) => atob(sealed.slice(1)) };
    await expect(make({ upstream: UPSTREAM, keys: loose }).check()).rejects.toThrow(/one person's key could be opened for another/);
  });

  it("catches storage that does not count, or answers undefined for what is not there", async () => {
    const stuck = memoryStorage();
    stuck.counters.increment = async () => 1;
    await expect(make({ storage: stuck }).check()).rejects.toThrow(/counters\.increment returned 1 and then 1/);

    const vague = memoryStorage();
    vague.agents.find = (async () => undefined) as never;
    await expect(make({ storage: vague }).check()).rejects.toThrow(/agents\.find must return null/);

    const listless = memoryStorage();
    listless.platforms.findByIssuer = (async () => null) as never;
    await expect(make({ storage: listless }).check()).rejects.toThrow(/platforms\.findByIssuer must return a list/);

    const down = memoryStorage();
    down.counters.increment = async () => {
      throw new Error("ResourceNotFoundException: table valet-prod not found");
    };
    await expect(make({ storage: down }).check()).rejects.toThrow(/storage does not behave as Valet needs: ResourceNotFoundException/);
  });

  it("catches a platform given a scope the API does not define, or Valet's own address", async () => {
    const platform = { id: "acme", issuer: "https://agents.acme.test", keys: { discovery: "oauth" as const }, scopes: ["api.read", "api.admin"] };
    await expect(make({ storage: memoryStorage({ platforms: [platform] }) }).check()).rejects.toThrow(/scopes names "api\.admin", which the API does not define/);
    const self = { ...platform, issuer: ISSUER, scopes: ["api.read"] };
    await expect(make({ storage: memoryStorage({ platforms: [self] }) }).check()).rejects.toThrow(/issuer is Valet's own address/);
  });

  it("catches providers listed when nobody can sign in to confirm one", async () => {
    const providers = [{ issuer: "https://provider.acme.test", name: "Acme", keys: { discovery: "oidc" as const } }];
    await expect(make({ storage: memoryStorage({ providers }) }).check()).rejects.toThrow(/there is no identity/);
    await expect(make({ storage: memoryStorage({ providers }), identity: testIdentity }).check()).resolves.toBeUndefined();
  });

  it("catches an OpenAPI function that fails", async () => {
    const openapi = async () => {
      throw new Error("ENOENT: openapi.yaml");
    };
    await expect(make({ upstream: UPSTREAM, credential: async () => "k", openapi }).check()).rejects.toThrow(/OpenAPI document cannot be read: ENOENT/);
  });

  it("tries again a few seconds after a failure, so fixing the cause is enough", async () => {
    vi.useFakeTimers();
    const storage = memoryStorage();
    const increment = storage.counters.increment;
    storage.counters.increment = async () => {
      throw new Error("table not ready");
    };
    const valet = make({ storage });
    expect((await valet.handle(jwksRequest())).status).toBe(503);
    storage.counters.increment = increment;
    // Still within the pause: the failure is remembered, and storage is not hammered.
    expect((await valet.handle(jwksRequest())).status).toBe(503);
    await vi.advanceTimersByTimeAsync(5000);
    expect((await valet.handle(jwksRequest())).status).toBe(200);
  });

  it("can be turned off, for a Valet built for each request", async () => {
    const errors: unknown[] = [];
    const valet = make({ upstream: UPSTREAM, keys: localKeys({ signingKey }), selfCheck: false }, errors);
    expect((await valet.handle(jwksRequest())).status).toBe(200);
    expect(errors).toEqual([]);
  });
});
