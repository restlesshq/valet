import { claimPage, completeClaim, startClaim } from "./authmd/claim.js";
import { registerAgent } from "./authmd/register.js";
import { createContext, type Context, type ValetConfig } from "./config.js";
import { json } from "./http.js";
import { metadata } from "./metadata.js";
import { authorizeDecision, authorizePage } from "./oauth/authorize.js";
import { verifyAccessToken, type AccessTokenClaims } from "./token/accessToken.js";
import { tokenEndpoint } from "./token/endpoint.js";
import { revokeEndpoint } from "./token/poppy.js";

export interface Valet {
  /** Answer one request. Paths are matched under the issuer's path. */
  handle(request: Request): Promise<Response>;
  /** The authorization server metadata, for a host that serves it elsewhere. */
  metadata(): Record<string, unknown>;
  /** Check an access token this Valet issued. Null when it does not verify. */
  verifyAccessToken(token: string): Promise<AccessTokenClaims | null>;
}

type Handler = (ctx: Context, request: Request) => Promise<Response>;

/** Discovery documents hold nothing secret, so any origin may read and cache them. */
const publicJson = (body: unknown) =>
  new Response(JSON.stringify(body), {
    headers: {
      "content-type": "application/json",
      "cache-control": "public, max-age=300",
      "access-control-allow-origin": "*",
    },
  });

const ROUTES: Record<string, Partial<Record<"GET" | "POST", Handler>>> = {
  "/.well-known/oauth-authorization-server": { GET: async (ctx) => publicJson(metadata(ctx)) },
  "/.well-known/jwks.json": { GET: async (ctx) => publicJson(await ctx.keys.jwks()) },
  "/oauth/authorize": { GET: authorizePage, POST: authorizeDecision },
  "/oauth/token": { POST: tokenEndpoint },
  "/oauth/revoke": { POST: revokeEndpoint },
  "/agent/identity": { POST: registerAgent },
  "/agent/identity/claim": { POST: startClaim },
  "/agent/identity/claim/complete": { POST: completeClaim },
  "/claim": { GET: claimPage },
};

/** Build the request handler for one API. */
export function createValet(config: ValetConfig): Valet {
  const ctx = createContext(config);

  return {
    async handle(request) {
      const { pathname } = new URL(request.url);
      const route = pathname.startsWith(`${ctx.basePath}/`) ? ROUTES[pathname.slice(ctx.basePath.length)] : undefined;
      if (!route) return json(404, { error: "not_found" });

      // Own keys only, or a method named "constructor" would find a handler.
      const handler = Object.hasOwn(route, request.method) ? route[request.method as "GET" | "POST"] : undefined;
      if (!handler) return json(405, { error: "method_not_allowed" }, { allow: Object.keys(route).join(", ") });

      try {
        return await handler(ctx, request);
      } catch (error) {
        // What went wrong goes to the owner's log, never to the caller.
        ctx.onError(error);
        return json(500, { error: "server_error" });
      }
    },
    metadata: () => metadata(ctx),
    verifyAccessToken: (token) => verifyAccessToken(ctx, token),
  };
}
