import type { IncomingMessage, ServerResponse } from "node:http";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";

import { setClientIp } from "./clientIp.js";
import { adapterOrigin, isPrivateAddress } from "./trust.js";
import { optionalFunc, settingsOf, text } from "./validate.js";
import type { Valet } from "./valet.js";

export { adapterClientIp } from "./clientIp.js";

export interface NodeListenerOptions {
  /** Optional, and only as a check: Valet's address always comes from its own configuration. */
  origin?: string;
  /** Told of a failure in the adapter itself. Defaults to the `onError` the Valet was given. */
  onError?: (error: unknown) => void;
  /** Behind a proxy, the header that proxy sets with the caller's address, such as
   *  "x-forwarded-for". Its last entry is used: the one the proxy nearest to Valet wrote. */
  clientIpHeader?: string;
}

/** The caller's address, or nothing when all that can be seen is a proxy. */
function clientAddress(req: IncomingMessage, header: string | undefined): string | undefined {
  if (header) {
    const value = req.headers[header.toLowerCase()];
    return (Array.isArray(value) ? value.join(",") : value)?.split(",").pop()?.trim() || undefined;
  }
  // A connection from this machine or a private network is a proxy, not a caller. Treating it
  // as one would put every caller under one address, and one of them could use up its limits.
  const peer = req.socket.remoteAddress;
  return peer && !isPrivateAddress(peer) ? peer : undefined;
}

/** Turns a Valet into a listener for `http.createServer`, or a route in an existing Node app. */
export function nodeListener(valet: Valet, options: NodeListenerOptions = {}) {
  settingsOf("nodeListener options", options, ["origin", "onError", "clientIpHeader"]);
  optionalFunc("nodeListener options.onError", options.onError);
  if (options.clientIpHeader !== undefined) text("nodeListener options.clientIpHeader", options.clientIpHeader);
  const origin = adapterOrigin("nodeListener", valet, options.origin);
  const report = options.onError ?? ((error: unknown) => valet.report(error));
  let warned = false;

  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    let request: Request;
    try {
      const headers = new Headers();
      for (const [name, value] of Object.entries(req.headers)) {
        if (value === undefined) continue;
        headers.set(name, Array.isArray(value) ? value.join(", ") : value);
      }
      const hasBody = req.method !== "GET" && req.method !== "HEAD";
      // Express cuts the mount path off `url` and keeps the whole path in `originalUrl`.
      const path = (req as IncomingMessage & { originalUrl?: string }).originalUrl ?? req.url ?? "/";
      request = new Request(`${origin}${path}`, {
        method: req.method,
        headers,
        ...(hasBody ? { body: Readable.toWeb(req) as ReadableStream, duplex: "half" } : {}),
      } as RequestInit);
    } catch {
      // A method or request target that cannot be a request at all, such as TRACE or "*".
      res.writeHead(400, { "content-type": "application/json", connection: "close" });
      res.end('{"error":"invalid_request"}');
      return;
    }

    try {
      const address = clientAddress(req, options.clientIpHeader);
      if (address) setClientIp(request, address);
      else if (options.clientIpHeader && !warned) {
        // Said once. Without the header every caller is nameless, and no per-address limit applies.
        warned = true;
        report(
          new Error(`Valet: nodeListener was told to read the caller's address from "${options.clientIpHeader}", and a request arrived without it. Is the proxy setting that header?`),
        );
      }

      const response = await valet.handle(request);
      res.statusCode = response.status;
      response.headers.forEach((value, name) => {
        if (name !== "set-cookie") res.setHeader(name, value);
      });
      // Cookies are the one header that cannot be joined into a single line.
      const cookies = response.headers.getSetCookie();
      if (cookies.length > 0) res.setHeader("set-cookie", cookies);
      // Answered without reading the whole request, as a refusal is. The rest of that body is
      // still on its way, and would be taken for the next request on the same connection.
      if (!req.complete) res.setHeader("connection", "close");

      if (!response.body) {
        res.end();
        return;
      }
      // Streamed, so a long answer reaches the agent as it arrives. If the agent goes away,
      // `pipeline` lets go of the source too, which closes the connection to the API.
      await pipeline(Readable.fromWeb(response.body as never), res);
    } catch (error) {
      // A caller that hangs up early is not a failure worth reporting.
      if ((error as { code?: string } | null)?.code !== "ERR_STREAM_PREMATURE_CLOSE") report(error);
      if (!res.headersSent) res.statusCode = 500;
      res.end();
    }
  };
}
