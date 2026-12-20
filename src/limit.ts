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

// After too many failed checks, an address may cause no new fetch of an agent's documents for a
// while. An agent whose documents are already held is still served, so nobody else is locked out.
async function strikeKey(ctx: Context, request: Request): Promise<{ key: string; expiresAt: Date } | null> {
  const ip = ctx.clientIp(request);
  if (!ip) return null;
  const minute = Math.floor(ctx.nowSeconds() / 60);
  return { key: `agent-strikes:${minute}:${await sha256Hex(ip)}`, expiresAt: new Date((minute + 1) * 60_000) };
}

/** True when this address has had too many agent checks fail in the last minute. */
export async function agentChecksBlocked(ctx: Context, request: Request): Promise<boolean> {
  try {
    const strike = await strikeKey(ctx, request);
    return !!strike && (await ctx.storage.counters.read(strike.key)) >= ctx.limits.agentFetchesPerMinutePerIp;
  } catch (error) {
    ctx.onError(error);
    return false;
  }
}

/** Record that a check of an agent's documents or signature failed for this address. */
export async function agentCheckFailed(ctx: Context, request: Request): Promise<void> {
  try {
    const strike = await strikeKey(ctx, request);
    if (strike) await ctx.storage.counters.increment(strike.key, strike.expiresAt);
  } catch (error) {
    ctx.onError(error);
  }
}
