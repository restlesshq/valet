import type { Context } from "./config.js";
import { sha256Hex } from "./encoding.js";

export interface Limit {
  windowSeconds: number;
  perIp: number;
  /** Across every address. Leave out for a limit that only guards against one source. */
  total?: number;
}

/** True when this request is over a limit. Checked per address first, then in total. */
export async function overLimit(ctx: Context, request: Request, name: string, limit: Limit): Promise<boolean> {
  const window = Math.floor(ctx.nowSeconds() / limit.windowSeconds);
  const expiresAt = new Date((window + 1) * limit.windowSeconds * 1000);
  try {
    const ip = ctx.clientIp(request);
    if (ip) {
      const key = `limit:${name}:${window}:ip:${await sha256Hex(ip)}`;
      if ((await ctx.storage.counters.increment(key, expiresAt)) > limit.perIp) return true;
    }
    if (limit.total === undefined) return false;
    return (await ctx.storage.counters.increment(`limit:${name}:${window}:all`, expiresAt)) > limit.total;
  } catch (error) {
    // A limiter that cannot count lets the request through, as auth.md advises.
    ctx.onError(error);
    return false;
  }
}

/** The limit on requests that make Valet fetch a URL the caller chose. */
export function overAgentFetchLimit(ctx: Context, request: Request): Promise<boolean> {
  return overLimit(ctx, request, "agent-fetch", { windowSeconds: 60, perIp: ctx.limits.agentFetchesPerMinutePerIp });
}
