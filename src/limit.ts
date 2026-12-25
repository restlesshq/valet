import type { Context } from "./config.js";
import { sha256Hex } from "./encoding.js";
import type { Principal } from "./token/accessToken.js";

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

/** A limit on forwarded calls that one caller has gone over. */
export interface CallLimited {
  limit: "callsPerMinutePerCaller" | "writesPerDayPerCaller";
  /** Seconds until the window ends and the caller may try again. */
  retryAfter: number;
}

// One caller, named by what stays the same for as long as it is the same agent. Nothing from
// one pass or one sign-in is in here, or signing in again would start the count from nothing.
// The token's subject would not do: for a Personal Agent it is the person, whichever agent it is.
function callerId(principal: Principal): string {
  if (principal.standard === "wag") return JSON.stringify(["wag", principal.platform, principal.agent]);
  if (principal.standard === "poppy") return JSON.stringify(["poppy", principal.client, principal.person]);
  return JSON.stringify(["auth.md", principal.registration]);
}

/** Count a call that is about to be forwarded. Returns the limit it is over, or null to send it. */
export async function overCallLimit(ctx: Context, principal: Principal, reading: boolean): Promise<CallLimited | null> {
  const { callsPerMinutePerCaller, writesPerDayPerCaller } = ctx.limits;
  const rules = [
    { limit: "callsPerMinutePerCaller", name: "calls", windowSeconds: 60, most: callsPerMinutePerCaller },
    // Checked second, so a call refused for the minute does not use up any of the day.
    { limit: "writesPerDayPerCaller", name: "writes", windowSeconds: 86_400, most: reading ? undefined : writesPerDayPerCaller },
  ] as const;
  // With neither set there is nothing to hash and nothing to store.
  if (rules.every((rule) => rule.most === undefined)) return null;
  try {
    const now = ctx.nowSeconds();
    const caller = await sha256Hex(callerId(principal));
    for (const { limit, name, windowSeconds, most } of rules) {
      if (most === undefined) continue;
      const window = Math.floor(now / windowSeconds);
      const end = (window + 1) * windowSeconds;
      const key = `limit:${name}:${window}:caller:${caller}`;
      if ((await ctx.storage.counters.increment(key, new Date(end * 1000))) > most) {
        return { limit, retryAfter: Math.max(1, end - now) };
      }
    }
    return null;
  } catch (error) {
    // Let through, like the limits above. These protect the API from a busy agent, and the API
    // still has its own defences. Refusing here would turn a counter outage into an outage for
    // every agent, and the passes, scopes and sign-outs that guard access do not depend on this.
    ctx.onError(error);
    return null;
  }
}
