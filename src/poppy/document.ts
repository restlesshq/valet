import type { Context } from "../config.js";
import { endpoints } from "../authmd/registrations.js";
import { scopesFor } from "../forward/scopes.js";
import { within } from "../forward/within.js";

export const POPPY_PROTOCOL_VERSION = "1.0";

/** The Company identifier a Session JWT names as `aud` (Poppy 3.2): always `https://<host>`. */
export function poppyCompanyIdentifier(issuer: string): string {
  return `https://${new URL(issuer).host.toLowerCase()}`;
}

/** What a Session JWT's `aud` may be. On a local http issuer the identifier differs from the
 *  issuer, and an agent may compute either. */
export function poppyAudiences(ctx: Pick<Context, "issuer" | "local">): string[] {
  const identifier = poppyCompanyIdentifier(ctx.issuer);
  return ctx.local && identifier !== ctx.issuer ? [identifier, ctx.issuer] : [ctx.issuer];
}

/** True when there is an API to list: a forwarder, and an OpenAPI 3 document for it. Poppy
 *  wants at least one thing listed, and takes OpenAPI 3.0 or 3.1 only. */
export async function hasListedApi(ctx: Context): Promise<boolean> {
  if (!ctx.openapi || !ctx.upstream) return false;
  const version = (await ctx.openapi()).openapi;
  return typeof version === "string" && version.startsWith("3.");
}

/** Why a Personal Agent cannot find this server, in words for its owner, or null when it can.
 *  Nothing here is secret: it is what anyone would work out from the 404. */
export async function poppyUnavailable(ctx: Context): Promise<string | null> {
  if (ctx.passThrough) return "This server passes each caller's own API key on to the API. Nobody signs in here, so there is nothing for a personal agent to find.";
  if (!ctx.canSignIn) return "Nobody can approve a personal agent here: there is no sign-in, and no way for a person to paste their own API key.";
  if (ctx.basePath !== "") {
    return "This server is mounted under a path. poppy.json speaks for a whole hostname, so a personal agent only looks for it at the root.";
  }
  if (!ctx.upstream) return "There is no upstream API here for a personal agent to call.";
  if (!ctx.openapi) return "No OpenAPI document was given. A personal agent is told what it can call through one: pass `openapi`.";
  if (!(await hasListedApi(ctx))) return "The OpenAPI document is not version 3.0 or 3.1, which is all a personal agent is asked to read.";
  return null;
}

/** The discovery document served at `/.well-known/poppy.json`. It speaks for the host that serves it. */
export function poppyDocument(ctx: Context): Record<string, unknown> {
  const describe = <T>(value: (scope: Context["scopes"][number]) => T) =>
    Object.fromEntries(ctx.scopes.map((scope) => [scope.name, value(scope)]));
  return {
    protocol_version: POPPY_PROTOCOL_VERSION,
    // The domain is the serving host, with its port when that is not 443.
    organization: { name: ctx.name, domain: new URL(ctx.issuer).host.toLowerCase() },
    // No `issuer` here: the host's protected resource metadata names the one authorization server.
    auth: {
      scopes: describe((scope) => scope.description),
      scope_hints: describe((scope) => ({
        changes: scope.changes ?? (scope.write ? "irreversible" : "none"),
        personal_data: scope.personalData ?? true,
      })),
    },
    apis: [
      {
        type: "openapi",
        url: `${ctx.issuer}/openapi.json`,
        description: `Every ${ctx.name} endpoint, with its parameters and responses`,
      },
    ],
  };
}

type Json = Record<string, unknown>;

/** How a pass is come by. With sign-in, the scheme says where, and what each scope is for, so an
 *  agent can ask the person for the right ones before its first call (Poppy 4.7). */
function signInScheme(ctx: Context): Json {
  if (!ctx.canSignIn) return { type: "http", scheme: "bearer" };
  const urls = endpoints(ctx);
  const scopes = Object.fromEntries(ctx.scopes.map((scope) => [scope.name, scope.description]));
  return {
    type: "oauth2",
    flows: { authorizationCode: { authorizationUrl: urls.authorize, tokenUrl: urls.token, refreshUrl: urls.token, scopes } },
  };
}

const OPERATIONS = ["get", "put", "post", "delete", "options", "head", "patch", "trace", "query"];

/** Say, on each operation, which scopes allow it: the same answer the forwarder gives when the
 *  call arrives. Any one of them is enough, so each is an alternative of its own. */
function nameScopes(ctx: Context, paths: unknown): void {
  if (!isObject(paths)) return;
  for (const [path, item] of Object.entries(paths)) {
    if (!isObject(item)) continue;
    for (const method of OPERATIONS) {
      const operation = item[method];
      if (!isObject(operation)) continue;
      const needed = scopesFor(ctx, method.toUpperCase(), path);
      // With none, no pass allows the call. It is left to the document's own requirement.
      if (needed.length > 0) operation.security = needed.map((scope) => ({ valet: [scope] }));
    }
  }
}

const isObject = (value: unknown): value is Json => !!value && typeof value === "object" && !Array.isArray(value);
const each = (value: unknown): Json[] => (isObject(value) ? Object.values(value).filter(isObject) : []);

/** A link may name its own server, or an operation at another address. Both would lead around Valet. */
function cleanLinks(links: unknown): void {
  for (const link of each(links)) {
    delete link.server;
    if (typeof link.operationRef === "string" && /^[a-z][a-z0-9+.-]*:/i.test(link.operationRef)) delete link.operationRef;
  }
}

/** Remove `servers` from a path item, its operations, and whatever they nest. */
function cleanPathItem(item: Json, ownSecurity: boolean): void {
  delete item.servers;
  for (const operation of each(item)) {
    delete operation.servers;
    // Through Valet every call needs a pass, whatever the API itself asks of that one operation.
    // With pass-through there is no pass, and what the API asks is what the caller must send.
    if (!ownSecurity) delete operation.security;
    // Swagger 2.0 lets one operation name its own scheme, which could be plain http.
    delete operation.schemes;
    for (const response of each(operation.responses)) cleanLinks(response.links);
    for (const callback of each(operation.callbacks)) each(callback).forEach((nested) => cleanPathItem(nested, ownSecurity));
  }
}

// Gateway and cloud settings that live in a document for the owner's own tooling: the address
// behind the API, the role it is called with. None of it is for an agent.
const PRIVATE_EXTENSION = /^x-(amazon|aws|google|kong|apigee|tyk|internal|private)/i;
// Under these, a key is a name the API itself uses, such as a header or a property. It stays.
const NAMES_NOT_EXTENSIONS = new Set(["properties", "headers", "example", "examples", "default", "enum", "patternProperties"]);
const MAX_DEPTH = 64;

/** Walk the whole document: drop private extensions, and point every mention of the API's own address at Valet. */
function scrub(value: unknown, upstream: string | null, forwarder: string, depth = 0, under = ""): unknown {
  if (typeof value === "string") return upstream === null ? value : value.split(upstream).join(forwarder);
  if (depth > MAX_DEPTH || !value || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((entry) => scrub(entry, upstream, forwarder, depth + 1, under));
  const keepAll = NAMES_NOT_EXTENSIONS.has(under);
  const out: Json = {};
  for (const [key, entry] of Object.entries(value)) {
    if (keepAll || !PRIVATE_EXTENSION.test(key)) out[key] = scrub(entry, upstream, forwarder, depth + 1, key);
  }
  return out;
}

// Rewritten once for as long as `openapi` hands back the same object: anyone can ask for the
// document, and going through a large one again for each asking is work a stranger could order.
const rewritten = new WeakMap<Context, { source: object; document: Json }>();

/** The owner's OpenAPI document as an agent should see it: every address is Valet's, and the way in is a pass.
 *  With pass-through the way in stays the API's own, since its own key is what a caller sends. */
export async function forwardedOpenApi(ctx: Context): Promise<Json | null> {
  if (!ctx.openapi || !ctx.upstream || !ctx.forwarder) return null;
  const forwarder = new URL(ctx.forwarder);
  const upstream = ctx.upstream.url.replace(/\/$/, "");
  // With pass-through anyone at all can ask for this, so it never waits on the owner for long.
  const source = await (ctx.passThrough ? within(ctx.openapi(), "openapi") : ctx.openapi());
  const last = rewritten.get(ctx);
  if (last?.source === source) return last.document;
  const document = scrub(structuredClone(source), upstream, ctx.forwarder) as Json;
  const swagger = typeof document.openapi !== "string" && typeof document.swagger === "string";
  const ownSecurity = ctx.passThrough !== null;

  if (swagger) {
    // Swagger 2.0 names its server in three fields instead of `servers`.
    document.host = forwarder.host;
    document.basePath = forwarder.pathname;
    document.schemes = [forwarder.protocol.replace(":", "")];
  } else {
    document.servers = [{ url: ctx.forwarder }];
  }

  if (ownSecurity) {
    // Where a caller gets a token is the API's own business, at the API's own address: a sign-in
    // page sent through Valet would not work. So the schemes are the owner's, addresses and all.
    const schemes = (given: unknown) => scrub(structuredClone(given), null, ctx.forwarder!);
    if (swagger && isObject(source.securityDefinitions)) document.securityDefinitions = schemes(source.securityDefinitions);
    const own = isObject(source.components) ? source.components.securitySchemes : undefined;
    if (!swagger && isObject(own) && isObject(document.components)) document.components.securitySchemes = schemes(own);
  } else if (swagger) {
    // The API's own ways of signing in do not work here, and may name its own token addresses.
    document.securityDefinitions = { valet: { type: "apiKey", in: "header", name: "Authorization" } };
    document.security = [{ valet: [] }];
  } else {
    const components = isObject(document.components) ? document.components : (document.components = {} as Json);
    (components as Json).securitySchemes = { valet: signInScheme(ctx) };
    document.security = [{ valet: [] }];
  }

  const clean = (item: Json) => cleanPathItem(item, ownSecurity);
  each(document.paths).forEach(clean);
  if (ctx.canSignIn && typeof document.openapi === "string") nameScopes(ctx, document.paths);
  each(document.webhooks).forEach(clean);
  const components = isObject(document.components) ? document.components : {};
  each(components.pathItems).forEach(clean);
  for (const callback of each(components.callbacks)) each(callback).forEach(clean);
  for (const response of each(components.responses)) cleanLinks(response.links);
  cleanLinks(components.links);
  rewritten.set(ctx, { source, document });
  return document;
}
