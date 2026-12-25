import { request } from "node:http";
import { Readable } from "node:stream";

/** Statuses a `Response` may not be given a body for. */
const NO_BODY = new Set([204, 205, 304]);

type Lookup = (
  hostname: string,
  options: { all?: boolean },
  done: (error: Error | null, address: string | { address: string; family: number }[], family?: number) => void,
) => void;

// A `*.localhost` name is this machine by definition (RFC 6761 section 6.3), but not every resolver
// agrees: many send it to DNS, where a search domain or a hostile network can answer with any address.
// So it is never looked up. The connection is made to the loopback address, under the name's own Host.
const toLoopback: Lookup = (_hostname, options, done) =>
  options.all
    ? done(null, [
        { address: "127.0.0.1", family: 4 },
        { address: "::1", family: 6 },
      ])
    : done(null, "127.0.0.1", 4);

/** A GET of an http URL on a `*.localhost` name, connected to this machine whatever DNS would say.
 *  Redirects are handed back, never followed. */
export function loopbackFetch(url: URL, init: Pick<RequestInit, "headers" | "signal"> = {}): Promise<Response> {
  return new Promise((resolve, reject) => {
    const headers = Object.fromEntries(new Headers(init.headers ?? {}));
    const outgoing = request(url, { method: "GET", headers, lookup: toLoopback as never, signal: init.signal ?? undefined }, (incoming) => {
      const status = incoming.statusCode ?? 502;
      const received = new Headers();
      for (let i = 0; i + 1 < incoming.rawHeaders.length; i += 2) received.append(incoming.rawHeaders[i]!, incoming.rawHeaders[i + 1]!);
      if (NO_BODY.has(status) || status < 200) {
        incoming.resume();
        resolve(new Response(null, { status: status < 200 ? 502 : status, headers: received }));
        return;
      }
      resolve(new Response(Readable.toWeb(incoming) as ReadableStream<Uint8Array>, { status, headers: received }));
    });
    // A deadline that ran out is reported as the signal's own reason, as `fetch` reports it.
    outgoing.on("error", (error) => reject(init.signal?.aborted ? (init.signal.reason ?? error) : error));
    outgoing.end();
  });
}
