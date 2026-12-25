import type { Context } from "../config.js";

export const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

/** True when a scope covers this path: it names no paths, or the path is one of them or under one. */
function covers(scope: Context["scopes"][number], path: string): boolean {
  return !scope.paths || scope.paths.some((prefix) => prefix === "/" || path === prefix || path.startsWith(`${prefix}/`));
}

/** The scopes that would allow this call. Reading needs a viewing scope, anything else a write scope. */
export function scopesFor(ctx: Context, method: string, path: string): string[] {
  const here = ctx.scopes.filter((scope) => covers(scope, path || "/"));
  const writes = here.filter((scope) => scope.write).map((scope) => scope.name);
  if (!SAFE_METHODS.has(method)) return writes;
  // An owner who defines no viewing scope at all means for a write scope to cover reading too.
  return ctx.scopes.some((scope) => !scope.write) ? here.filter((scope) => !scope.write).map((scope) => scope.name) : writes;
}
