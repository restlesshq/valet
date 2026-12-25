import { createLocalJWKSet, decodeProtectedHeader, jwtVerify } from "jose";

import type { Context } from "./config.js";
import { base64url, randomBytes } from "./encoding.js";
import { ALGORITHMS } from "./jwt/assertion.js";
import { checkPlatforms, checkProviders } from "./trust.js";
import { usesPastedKeys } from "./vault.js";

/** One step of the check. A failure names what was being tried, since the cause alone rarely does. */
async function step(what: string, run: () => Promise<void>): Promise<void> {
  try {
    await run();
  } catch (error) {
    const cause = error instanceof Error ? error.message.replace(/^Valet: /, "") : String(error);
    throw new Error(`Valet: the self-check failed. ${what}: ${cause}`, { cause: error });
  }
}

const must = (condition: boolean, message: string): void => {
  if (!condition) throw new Error(message);
};

/** Try, with harmless values, everything a request will need: signing, locking, storage and the
 *  documents. Throws on the first thing that does not work, saying what and why. */
export async function selfCheck(ctx: Context): Promise<void> {
  await step("keys cannot sign a pass that keys.jwks can verify", async () => {
    const now = ctx.nowSeconds();
    const jwt = await ctx.keys.signJwt({ iss: ctx.issuer, sub: "valet-self-check", iat: now, exp: now + 60 }, { typ: "valet-check+jwt" });
    must(typeof jwt === "string" && jwt.split(".").length === 3, "keys.signJwt did not return a signed JWT");
    const header = decodeProtectedHeader(jwt);
    must(typeof header.kid === "string" && header.kid !== "", "the JWT that keys.signJwt returned has no `kid` header");
    must(ALGORITHMS.includes(header.alg ?? ""), `keys.signJwt signs with ${header.alg}, which Valet does not accept`);
    const published = await ctx.keys.jwks();
    must(Array.isArray(published?.keys) && published.keys.length > 0, "keys.jwks returned no keys");
    must(!published.keys.some((key) => "d" in key || "k" in key), "keys.jwks returned a private key, which would be published to everyone");
    await jwtVerify(jwt, createLocalJWKSet(published), { algorithms: ALGORITHMS, typ: "valet-check+jwt", issuer: ctx.issuer, currentDate: ctx.now() });
  });

  // Only where a person's key will really be locked. A setup that never does this needs no encryption.
  if (usesPastedKeys(ctx)) {
    await step("keys cannot lock and open an API key, which is needed because people paste their own", async () => {
      const value = `check-${base64url(randomBytes(9))}`;
      const sealed = await ctx.keys.seal(value, "valet-self-check");
      must(typeof sealed === "string" && sealed !== "" && !sealed.includes(value), "keys.seal returned the value unprotected");
      must((await ctx.keys.open(sealed, "valet-self-check")) === value, "keys.open did not give back what keys.seal was given");
      const elsewhere = await ctx.keys.open(sealed, "someone-else").then(
        () => true,
        () => false,
      );
      must(!elsewhere, "keys.open gave a locked value to a different context, so one person's key could be opened for another");
    });
  }

  await step("storage does not behave as Valet needs", async () => {
    const key = `self-check:${base64url(randomBytes(9))}`;
    const until = new Date(ctx.now().getTime() + 60_000);
    const first = await ctx.storage.counters.increment(key, until);
    const second = await ctx.storage.counters.increment(key, until);
    must(first === 1 && second === 2, `counters.increment returned ${first} and then ${second}. It must return 1 and then 2`);
    must((await ctx.storage.counters.read(key)) === 2, "counters.read did not return what counters.increment had counted");
    must((await ctx.storage.registrations.find("reg_self_check_missing")) === null, "registrations.find must return null for one that does not exist");
    must((await ctx.storage.grants.findCode("self-check-missing")) === null, "grants.findCode must return null for one that does not exist");
    must(Array.isArray(await ctx.storage.grants.listRefreshTokens("self-check-missing")), "grants.listRefreshTokens must return a list, empty when there are none");
    must((await ctx.storage.agents.find("self-check", "missing")) === null, "agents.find must return null for one that does not exist");
    const unknown = "https://self-check.invalid";
    must(Array.isArray(await ctx.storage.platforms.findByIssuer(unknown)), "platforms.findByIssuer must return a list, empty when there are none");
    must((await ctx.storage.providers.findByIssuer(unknown)) === null, "providers.findByIssuer must return null for an issuer that is not listed");
  });

  if (ctx.openapi) {
    await step("the OpenAPI document cannot be read", async () => {
      await ctx.openapi!();
    });
  }

  // Only a storage adapter that can list them can have them checked against the rest.
  const platforms = await ctx.storage.platforms.list?.();
  if (platforms) {
    await step("a trusted platform does not fit the rest of the configuration", async () => {
      checkPlatforms(platforms, { issuer: ctx.issuer, scopes: [...ctx.scopeNames] });
    });
  }
  const providers = await ctx.storage.providers.list?.();
  if (providers) {
    await step("a trusted provider does not fit the rest of the configuration", async () => {
      checkProviders(providers);
      // A provider's word is only taken once the person has signed in here and confirmed it.
      must(providers.length === 0 || ctx.identity !== null, "providers are listed, but there is no identity, so nobody could ever confirm one");
    });
  }
}
