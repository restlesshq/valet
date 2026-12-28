import { createLocalJWKSet, jwtVerify } from "jose";

import type { Context } from "./config.js";
import { randomToken } from "./encoding.js";
import type { Person } from "./identity.js";
import { ALGORITHMS } from "./jwt/assertion.js";
import type { CarriedKey } from "./vault.js";

const SESSION_TYPE = "valet-session+jwt";

// With no sign-in configured, the pasted key is the identity, and this cookie remembers a browser.
// `__Host-` means a browser only takes it from this exact host, so a sibling site cannot plant one.
function cookieName(ctx: Pick<Context, "local">): string {
  return ctx.local ? "valet_session" : "__Host-valet_session";
}

/** True for the name of Valet's own cookie, under either spelling. It is never sent on to an API. */
export function isSessionCookie(name: string): boolean {
  return name === "valet_session" || name === "__Host-valet_session";
}

/** Addressed to the consent page alone, so the cookie is never taken for a pass anywhere else. */
const sessionAudience = (ctx: Pick<Context, "issuer">) => `${ctx.issuer}/oauth/authorize`;

/** Who is approving under key sign-in. `isNew` means this browser has not been seen before. */
export interface KeyApprover {
  person: Person;
  isNew: boolean;
  /** The locked key this browser remembers. Only the cookie holds it: nothing is stored here. */
  key?: CarriedKey;
}

/** The cookie's value. Two cookies of the same name mean one was planted, so neither is used. */
function readCookie(request: Request, name: string): string | null {
  const values = (request.headers.get("cookie") ?? "")
    .split(";")
    .map((part) => part.trim())
    .filter((part) => part.startsWith(`${name}=`))
    .map((part) => part.slice(name.length + 1));
  return values.length === 1 ? values[0]! : null;
}

/** The person this browser is remembered as, or a new one. A cookie that fails any check is ignored. */
export async function keyApprover(ctx: Context, request: Request): Promise<KeyApprover> {
  const cookie = readCookie(request, cookieName(ctx));
  if (cookie) {
    try {
      const { payload } = await jwtVerify(cookie, createLocalJWKSet(await ctx.keys.jwks()), {
        algorithms: ALGORITHMS,
        typ: SESSION_TYPE,
        issuer: ctx.issuer,
        audience: sessionAudience(ctx),
        requiredClaims: ["sub", "exp"],
        currentDate: ctx.now(),
      });
      if (payload.sub) {
        const { key, hint } = payload;
        const carried = typeof key === "string" && typeof hint === "string" ? { key: { sealed: key, hint } } : {};
        return { person: { id: payload.sub }, isNew: false, ...carried };
      }
    } catch {
      // Falls through: an expired or forged cookie is the same as none.
    }
  }
  return { person: { id: randomToken("key", 16) }, isNew: true };
}

/** The `Set-Cookie` value that remembers this person in their browser. */
export async function keySessionCookie(ctx: Context, personId: string, key: CarriedKey): Promise<string> {
  const now = ctx.nowSeconds();
  const seconds = ctx.lifetimes.keySessionSeconds;
  const jwt = await ctx.keys.signJwt(
    { iss: ctx.issuer, aud: sessionAudience(ctx), sub: personId, iat: now, exp: now + seconds, key: key.sealed, hint: key.hint },
    { typ: SESSION_TYPE },
  );
  // `__Host-` requires the whole host as the path, and no Domain.
  const attributes = ["Path=/", `Max-Age=${seconds}`, "HttpOnly", "SameSite=Lax"];
  if (!ctx.local) attributes.push("Secure");
  return `${cookieName(ctx)}=${jwt}; ${attributes.join("; ")}`;
}
