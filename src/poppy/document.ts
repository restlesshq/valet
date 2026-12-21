import type { Context } from "../config.js";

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
function cleanPathItem(item: Json): void {
  delete item.servers;
  for (const operation of each(item)) {
    delete operation.servers;
    // Through Valet every call needs a pass, whatever the API itself asks of that one operation.
    delete operation.security;
    // Swagger 2.0 lets one operation name its own scheme, which could be plain http.
    delete operation.schemes;
    for (const response of each(operation.responses)) cleanLinks(response.links);
    for (const callback of each(operation.callbacks)) each(callback).forEach(cleanPathItem);
  }
}

// Gateway and cloud settings that live in a document for the owner's own tooling: the address
// behind the API, the role it is called with. None of it is for an agent.
const PRIVATE_EXTENSION = /^x-(amazon|aws|google|kong|apigee|tyk|internal|private)/i;
// Under these, a key is a name the API itself uses, such as a header or a property. It stays.
const NAMES_NOT_EXTENSIONS = new Set(["properties", "headers", "example", "examples", "default", "enum", "patternProperties"]);
const MAX_DEPTH = 64;

/** Walk the whole document: drop private extensions, and point every mention of the API's own address at Valet. */
function scrub(value: unknown, upstream: string, forwarder: string, depth = 0, under = ""): unknown {
  if (typeof value === "string") return value.split(upstream).join(forwarder);
  if (depth > MAX_DEPTH || !value || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((entry) => scrub(entry, upstream, forwarder, depth + 1, under));
  const keepAll = NAMES_NOT_EXTENSIONS.has(under);
  const out: Json = {};
  for (const [key, entry] of Object.entries(value)) {
    if (keepAll || !PRIVATE_EXTENSION.test(key)) out[key] = scrub(entry, upstream, forwarder, depth + 1, key);
  }
  return out;
}

/** The owner's OpenAPI document as an agent should see it: every address is Valet's, and the way in is a pass. */
export async function forwardedOpenApi(ctx: Context): Promise<Json | null> {
  if (!ctx.openapi || !ctx.upstream) return null;
  const forwarder = new URL(`${ctx.issuer}/api`);
  const upstream = ctx.upstream.url.replace(/\/$/, "");
  const document = scrub(structuredClone(await ctx.openapi()), upstream, forwarder.toString()) as Json;

  // The API's own ways of signing in do not work here, and may name its own token addresses.
  if (typeof document.openapi !== "string" && typeof document.swagger === "string") {
    // Swagger 2.0 names its server in three fields instead of `servers`.
    document.host = forwarder.host;
    document.basePath = forwarder.pathname;
    document.schemes = [forwarder.protocol.replace(":", "")];
    document.securityDefinitions = { valet: { type: "apiKey", in: "header", name: "Authorization" } };
  } else {
    document.servers = [{ url: forwarder.toString() }];
    const components = isObject(document.components) ? document.components : (document.components = {} as Json);
    (components as Json).securitySchemes = { valet: { type: "http", scheme: "bearer" } };
  }
  document.security = [{ valet: [] }];

  each(document.paths).forEach(cleanPathItem);
  each(document.webhooks).forEach(cleanPathItem);
  const components = isObject(document.components) ? document.components : {};
  each(components.pathItems).forEach(cleanPathItem);
  for (const callback of each(components.callbacks)) each(callback).forEach(cleanPathItem);
  for (const response of each(components.responses)) cleanLinks(response.links);
  cleanLinks(components.links);
  return document;
}
