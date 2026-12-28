import { claimPage, completeClaim, startClaim } from "./authmd/claim.js";
import { receiveEvent } from "./authmd/events.js";
import { registerAgent } from "./authmd/register.js";
import { selfCheck } from "./check.js";
import { createContext, type Context, type ValetConfig } from "./config.js";
import { json } from "./http.js";
import { forwardCall } from "./forward/call.js";
import { metadata, resourceMetadata } from "./metadata.js";
import { StaleWrite } from "./storage.js";
import type { OWN_PATHS } from "./validateConfig.js";
import { forwardedOpenApi, poppyDocument, poppyUnavailable } from "./poppy/document.js";
import { authorizeDecision, authorizePage } from "./oauth/authorize.js";
import { connectedPage, disconnectAgent } from "./oauth/connected.js";
import { endSignInOf, listSignIns, signOutEverywhere, type SignIn } from "./oauth/signins.js";
import { DpopError, acceptDpopProof } from "./oauth/dpop.js";
import { verifyAccessToken, type AccessTokenClaims } from "./token/accessToken.js";
import { callerOf } from "./token/caller.js";
import { tokenEndpoint } from "./token/endpoint.js";
import { revokeEndpoint } from "./token/revoke.js";

export interface Valet {
  /** Where this Valet is served: the issuer it was configured with. */
  readonly issuer: string;
  /** Answer one request. Paths are matched under the issuer's path. */
  handle(request: Request): Promise<Response>;
  /** The authorization server metadata, for a host that serves it elsewhere. */
  metadata(): Record<string, unknown>;
  /** Check a pass this Valet issued. Null when it does not verify, or what it stood for has ended.
   *  A pass bound to a key (`dpop`) is null without `request`: pass the request it arrived on, and
   *  its DPoP proof is checked against that request's method and URL, and spent. */
  verifyAccessToken(token: string, request?: Request): Promise<AccessTokenClaims | null>;
  /** Hand an error to the owner's `onError`. For an adapter with something to report. */
  report(error: unknown): void;
  /** Try everything a request will need: keys, storage and documents. Rejects with what is wrong.
   *  Call it at startup. Unless `selfCheck` is off, the first request runs it too. */
  check(): Promise<void>;
  /** End every sign-in of a person (Poppy and auth.md), or of an agent (Poppy), by ID. For a
   *  disconnect button, a password reset, or an agent whose key leaked. Their passes stop working at once. */
  signOut(who: { person?: string; client?: string }): Promise<void>;
  /** The agents a person has connected (Poppy) that are still signed in, one entry for each approval.
   *  For a screen of your own that lists them. auth.md registrations are not among them. */
  signIns(who: { person: string }): Promise<SignIn[]>;
  /** End one sign-in from `signIns`, and leave the person's others alone. Resolves to false, and
   *  ends nothing, when the person has no live sign-in with that ID. */
  endSignIn(which: { person: string; signIn: string }): Promise<boolean>;
}

const RECHECK_MS = 5000;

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

const notFound = () => json(404, { error: "not_found" });

type Route = Partial<Record<"GET" | "POST", Handler>>;

// Keyed by the list a mount is checked against, so a path added here cannot be left off it.
const ROUTES: Record<(typeof OWN_PATHS)[number], Route> = {
  "/.well-known/oauth-authorization-server": { GET: async (ctx) => publicJson(metadata(ctx)) },
  "/.well-known/oauth-protected-resource": { GET: async (ctx) => publicJson(resourceMetadata(ctx)) },
  // Host-root discovery: the document speaks for a whole host, so a path mount does not serve it.
  "/.well-known/poppy.json": {
    GET: async (ctx) => {
      // The owner who opens this address to see why no agent finds them is told why.
      const why = await poppyUnavailable(ctx);
      return why ? json(404, { error: "not_found", error_description: why }) : publicJson(poppyDocument(ctx));
    },
  },
  "/openapi.json": {
    GET: async (ctx) => {
      const document = await forwardedOpenApi(ctx);
      return document ? publicJson(document) : notFound();
    },
  },
  "/.well-known/jwks.json": { GET: async (ctx) => publicJson(await ctx.keys.jwks()) },
  "/oauth/authorize": { GET: authorizePage, POST: authorizeDecision },
  "/oauth/token": { POST: tokenEndpoint },
  "/oauth/revoke": { POST: revokeEndpoint },
  "/agent/identity": { POST: registerAgent },
  "/agent/identity/claim": { POST: startClaim },
  "/agent/identity/claim/complete": { POST: completeClaim },
  "/agent/event/notify": { POST: receiveEvent },
  "/claim": { GET: claimPage },
  "/connected": { GET: connectedPage, POST: disconnectAgent },
};

// What a pass-through Valet still answers itself: the document, and why there is no Poppy one.
const PASS_THROUGH_PATHS = new Set<string>(["/openapi.json", "/.well-known/poppy.json"]);

/** Build the request handler for one API. */
export function createValet(config: ValetConfig): Valet {
  const ctx = createContext(config);

  // One check, shared by every request that arrives while it runs. A failure is forgotten after
  // a few seconds, so that fixing the cause is enough and no restart is needed.
  let checking: Promise<void> | null = null;
  const check = (): Promise<void> => {
    checking ??= selfCheck(ctx).catch((error) => {
      setTimeout(() => (checking = null), RECHECK_MS).unref?.();
      throw error;
    });
    return checking;
  };

  return {
    issuer: ctx.issuer,
    report: (error) => ctx.onError(error),
    check,
    async handle(request) {
      if (!(request instanceof Request)) throw new TypeError("Valet: handle takes a Request. Wrap a Node or Lambda request with nodeListener or lambdaHandler.");
      if (ctx.selfCheck) {
        try {
          await check();
        } catch (error) {
          // Serving anything in this state would fail in ways that are harder to read than this.
          ctx.onError(error);
          return json(503, { error: "server_error", error_description: "This server is not set up correctly. Its owner has been told why." });
        }
      }
      const { pathname } = new URL(request.url);
      if (!pathname.startsWith(`${ctx.basePath}/`)) return notFound();
      const local = pathname.slice(ctx.basePath.length);

      const found = Object.hasOwn(ROUTES, local) ? (ROUTES as Record<string, Route>)[local] : undefined;
      // With pass-through nobody signs in, so the pages and endpoints of signing in are not here.
      const route = found && (!ctx.passThrough || PASS_THROUGH_PATHS.has(local)) ? found : undefined;

      // Everything under the mount is the owner's API, in any method. Mounted at the root, that
      // is every path but Valet's own.
      const { mount } = ctx;
      const under = !ctx.upstream ? null : mount === "" ? (route ? null : local) : local === mount || local.startsWith(`${mount}/`) ? local.slice(mount.length) : null;
      if (under !== null) {
        try {
          return await forwardCall(ctx, request, under);
        } catch (error) {
          ctx.onError(error);
          return json(500, { error: "server_error" });
        }
      }

      if (!route) return notFound();

      // Own keys only, or a method named "constructor" would find a handler.
      const handler = Object.hasOwn(route, request.method) ? route[request.method as "GET" | "POST"] : undefined;
      if (!handler) return json(405, { error: "method_not_allowed" }, { allow: Object.keys(route).join(", ") });

      try {
        return await handler(ctx, request);
      } catch (error) {
        // Two requests changed one record at once and this one lost. It is safe to send again.
        if (error instanceof StaleWrite) {
          return json(503, { error: "temporarily_unavailable", error_description: "Try again." }, { "retry-after": "1" });
        }
        // What went wrong goes to the owner's log, never to the caller.
        ctx.onError(error);
        return json(500, { error: "server_error" });
      }
    },
    metadata: () => metadata(ctx),
    async verifyAccessToken(token, request) {
      // The same answer the forwarder gives: a pass whose sign-in has ended is not valid here either.
      const claims = await verifyAccessToken(ctx, token);
      if (!claims || !(await callerOf(ctx, claims))) return null;
      // A bound pass with no proof of its key is a copy until shown otherwise.
      if (claims.cnf?.jkt) {
        if (!request || !/^DPoP\s/i.test(request.headers.get("authorization") ?? "")) return null;
        try {
          if ((await acceptDpopProof(ctx, request, request.url, token)) !== claims.cnf.jkt) return null;
        } catch (error) {
          if (!(error instanceof DpopError)) throw error;
          return null;
        }
      }
      return claims;
    },
    signOut: (who) => signOutEverywhere(ctx, who),
    signIns: async (who) => listSignIns(ctx, who?.person),
    endSignIn: async (which) => endSignInOf(ctx, which?.person, which?.signIn),
  };
}
