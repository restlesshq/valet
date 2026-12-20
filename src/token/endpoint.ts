import { CLAIM_GRANT, JWT_BEARER_GRANT } from "../authmd/registrations.js";
import type { Context } from "../config.js";
import { BadRequest, oauthError, readForm } from "../http.js";
import { AssertionError, peek } from "../jwt/assertion.js";
import { claimGrant, identityAssertionGrant } from "./authmd.js";
import { poppyGrant } from "./poppy.js";
import { wagGrant } from "./wag.js";

/** POST /oauth/token: one endpoint for every standard, told apart by grant and issuer. */
export async function tokenEndpoint(ctx: Context, request: Request): Promise<Response> {
  let form: URLSearchParams;
  try {
    form = await readForm(request);
  } catch (error) {
    if (!(error instanceof BadRequest)) throw error;
    return oauthError("invalid_request", error.description);
  }

  const grantType = form.get("grant_type");
  if (grantType === CLAIM_GRANT) return claimGrant(ctx, form);
  if (grantType === "authorization_code" || grantType === "refresh_token") return poppyGrant(ctx, request, form);
  if (grantType !== JWT_BEARER_GRANT) {
    return oauthError("unsupported_grant_type", grantType ? "This grant_type is not supported." : "grant_type is required.");
  }

  const assertion = form.get("assertion");
  if (!assertion) return oauthError("invalid_request", "assertion is required.");
  let peeked;
  try {
    peeked = peek(assertion);
  } catch (error) {
    if (!(error instanceof AssertionError)) throw error;
    return oauthError("invalid_grant", `The assertion was refused: ${error.message}.`);
  }

  // An assertion in our own name is auth.md's. Any other issuer must be a registered platform.
  if (peeked.claims.iss === ctx.issuer) return identityAssertionGrant(ctx, form);
  return wagGrant(ctx, form, peeked);
}
