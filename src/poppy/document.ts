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
    // Only what exists is listed, so nothing here answers 404.
    apis:
      ctx.openapi && ctx.upstream
        ? [
            {
              type: "openapi",
              url: `${ctx.issuer}/openapi.json`,
              description: `Every ${ctx.name} endpoint, with its parameters and responses`,
            },
          ]
        : [],
  };
}

/** The owner's OpenAPI document with `servers` pointed at Valet, at every level it can appear. */
export async function forwardedOpenApi(ctx: Context): Promise<Record<string, unknown> | null> {
  if (!ctx.openapi || !ctx.upstream) return null;
  const document = structuredClone(await ctx.openapi());
  document.servers = [{ url: `${ctx.issuer}/api` }];
  const paths = document.paths;
  if (paths && typeof paths === "object") {
    for (const item of Object.values(paths as Record<string, unknown>)) {
      if (!item || typeof item !== "object") continue;
      // A path or operation with its own `servers` would send the agent around Valet.
      delete (item as Record<string, unknown>).servers;
      for (const operation of Object.values(item as Record<string, unknown>)) {
        if (operation && typeof operation === "object") delete (operation as Record<string, unknown>).servers;
      }
    }
  }
  return document;
}
