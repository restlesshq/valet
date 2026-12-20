import { createLocalJWKSet, jwtVerify } from "jose";

import type { Context } from "./config.js";
import { randomToken } from "./encoding.js";
import type { Person } from "./identity.js";
import { ALGORITHMS } from "./jwt/assertion.js";

const SESSION_TYPE = "valet-session+jwt";

// With no sign-in configured, the pasted key is the identity. This cookie is how a browser
// is remembered, so a person coming back sees their key as already connected.
function cookieName(ctx: Pick<Context, "local">): string {
  return ctx.local ? "valet_session" : "__Secure-valet_session";
}

/** Who is approving under key sign-in. `isNew` means this browser has not been seen before. */
export interface KeyApprover {
  person: Person;
  isNew: boolean;
}

function readCookie(request: Request, name: string): string | null {
  for (const part of (request.headers.get("cookie") ?? "").split(";")) {
    const [key, ...value] = part.trim().split("=");
    if (key === name) return value.join("=");
  }
  return null;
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
        audience: ctx.issuer,
        requiredClaims: ["sub", "exp"],
        currentDate: ctx.now(),
      });
      if (payload.sub) return { person: { id: payload.sub }, isNew: false };
    } catch {
      // Falls through: an expired or forged cookie is the same as none.
    }
  }
  return { person: { id: randomToken("key", 16) }, isNew: true };
}

/** The `Set-Cookie` value that remembers this person in their browser. */
export async function keySessionCookie(ctx: Context, personId: string): Promise<string> {
  const now = ctx.nowSeconds();
  const seconds = ctx.lifetimes.keySessionSeconds;
  const jwt = await ctx.keys.signJwt(
    { iss: ctx.issuer, aud: ctx.issuer, sub: personId, iat: now, exp: now + seconds },
    { typ: SESSION_TYPE },
  );
  const attributes = [`Path=${ctx.basePath || "/"}`, `Max-Age=${seconds}`, "HttpOnly", "SameSite=Lax"];
  if (!ctx.local) attributes.push("Secure");
  return `${cookieName(ctx)}=${jwt}; ${attributes.join("; ")}`;
}
