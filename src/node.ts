import type { IncomingMessage, ServerResponse } from "node:http";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";

import { setClientIp } from "./clientIp.js";
import type { Valet } from "./valet.js";

export { adapterClientIp } from "./clientIp.js";

export interface NodeListenerOptions {
  /** The public origin, such as `https://valet.example.com`. The Host header is never trusted for it. */
  origin: string;
  /** Told of a failure in the adapter itself. Failures inside Valet go to the config's `onError`. */
  onError?: (error: unknown) => void;
}

/** Turns a Valet into a listener for `http.createServer`, or a route in an existing Node app. */
export function nodeListener(valet: Valet, options: NodeListenerOptions) {
  const origin = new URL(options.origin).origin;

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
      // The address comes from the socket. Behind a proxy, set `clientIp` to read the proxy's header.
      if (req.socket.remoteAddress) setClientIp(request, req.socket.remoteAddress);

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
      if ((error as { code?: string } | null)?.code !== "ERR_STREAM_PREMATURE_CLOSE") options.onError?.(error);
      if (!res.headersSent) res.statusCode = 500;
      res.end();
    }
  };
}
