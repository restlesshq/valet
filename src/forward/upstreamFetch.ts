import { createGuardedFetch } from "guarded-fetch";

import type { Upstream } from "../config.js";

// One guarded transport for the whole process, made when first used: it owns a connection pool,
// and an app that builds a Valet for each request must not build a pool for each one too.
let guarded: typeof fetch | undefined;
// Only filled by `allowPrivateNetwork`, so it holds as many entries as there are local setups.
const trusted = new Map<string, typeof fetch>();

/** A fetch that refuses this machine, private networks and link-local addresses. The address is
 *  checked where the connection is made, so a name that resolves somewhere else later is caught too. */
export function guardedUpstreamFetch(): typeof fetch {
  return (input, init) => (guarded ??= createGuardedFetch())(input, init);
}

/** The same transport, with one origin let through to wherever it leads. For local development. */
function trustedUpstreamFetch(origin: string): typeof fetch {
  return (input, init) => {
    let made = trusted.get(origin);
    if (!made) trusted.set(origin, (made = createGuardedFetch({ trustedOrigins: [origin] })));
    return made(input, init);
  };
}

/** What sends a forwarded call when the owner gave no `upstreamFetch` of their own. Guarded when
 *  asked for, and always with pass-through unless the owner said the API is on a private network. */
export function defaultUpstreamFetch(upstream: Upstream | null, passThrough: boolean): typeof fetch {
  const allowed = upstream?.allowPrivateNetwork ?? !passThrough;
  if (upstream && !allowed) return guardedUpstreamFetch();
  if (upstream && passThrough) return trustedUpstreamFetch(new URL(upstream.url).origin);
  // As it was before there was a guard: the owner chose the address, wherever it is.
  return (input, init) => fetch(input, init);
}
