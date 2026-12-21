import type { Context } from "../config.js";
import { BadRequest, oauthError, readForm } from "../http.js";
import { familyOf } from "../oauth/signins.js";
import { revokePass, verifyAccessToken } from "./accessToken.js";
import { identifyClient, signOutWith } from "./poppy.js";

/** POST /oauth/revoke (RFC 7009). Answers 200 whether or not the token existed. */
export async function revokeEndpoint(ctx: Context, request: Request): Promise<Response> {
  let form: URLSearchParams;
  try {
    form = await readForm(request);
  } catch (error) {
    if (!(error instanceof BadRequest)) throw error;
    return oauthError("invalid_request", error.description);
  }
  const token = form.get("token");
  if (!token) return oauthError("invalid_request", "token is required.");
  const done = () => new Response(null, { status: 200, headers: { "cache-control": "no-store" } });

  const pass = await verifyAccessToken(ctx, token);
  // Holding a pass is leave to end it. A WAG or auth.md agent has no client to prove itself as.
  if (pass && pass.valet.standard !== "poppy") {
    await revokePass(ctx, pass);
    return done();
  }
  // The rest is a Personal Agent's, which signs every request. Anything else is unknown here.
  if (!pass && !form.has("client_assertion") && familyOf(token) === null) return done();
  const client = await identifyClient(ctx, request, form);
  if (!client.ok) return client.response;
  if (!pass) await signOutWith(ctx, client.clientId, token);
  else if (pass.valet.standard === "poppy" && pass.valet.client === client.clientId) await revokePass(ctx, pass);
  return done();
}
