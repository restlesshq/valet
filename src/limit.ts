import type { Context } from "./config.js";
import { sha256Hex } from "./encoding.js";

/** True when this request is over an hourly limit. Checked per address first, then in total. */
export async function overLimit(
  ctx: Context,
  request: Request,
  name: string,
  perIp: number,
  total: number,
): Promise<boolean> {
  const hour = Math.floor(ctx.nowSeconds() / 3600);
  const expiresAt = new Date((hour + 1) * 3600 * 1000);
  try {
    const ip = ctx.clientIp(request);
    if (ip) {
      const key = `limit:${name}:${hour}:ip:${await sha256Hex(ip)}`;
      if ((await ctx.storage.counters.increment(key, expiresAt)) > perIp) return true;
    }
    return (await ctx.storage.counters.increment(`limit:${name}:${hour}:all`, expiresAt)) > total;
  } catch (error) {
    // A limiter that cannot count lets the request through, as auth.md advises.
    ctx.onError(error);
    return false;
  }
}
