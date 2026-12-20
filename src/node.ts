import type { IncomingMessage, ServerResponse } from "node:http";
import { Readable } from "node:stream";

import { CLIENT_IP_HEADER } from "./clientIp.js";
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
    try {
      const headers = new Headers();
      for (const [name, value] of Object.entries(req.headers)) {
        if (value === undefined || name === CLIENT_IP_HEADER) continue;
        headers.set(name, Array.isArray(value) ? value.join(", ") : value);
      }
      // The address comes from the socket. Behind a proxy, set `clientIp` to read the proxy's header.
      if (req.socket.remoteAddress) headers.set(CLIENT_IP_HEADER, req.socket.remoteAddress);

      const hasBody = req.method !== "GET" && req.method !== "HEAD";
      // Express cuts the mount path off `url` and keeps the whole path in `originalUrl`.
      const path = (req as IncomingMessage & { originalUrl?: string }).originalUrl ?? req.url ?? "/";
      const request = new Request(`${origin}${path}`, {
        method: req.method,
        headers,
        ...(hasBody ? { body: Readable.toWeb(req) as ReadableStream, duplex: "half" } : {}),
      } as RequestInit);

      const response = await valet.handle(request);
      res.statusCode = response.status;
      response.headers.forEach((value, name) => {
        if (name !== "set-cookie") res.setHeader(name, value);
      });
      // Cookies are the one header that cannot be joined into a single line.
      const cookies = response.headers.getSetCookie();
      if (cookies.length > 0) res.setHeader("set-cookie", cookies);

      if (!response.body) {
        res.end();
        return;
      }
      // Streamed, so a long answer from the API reaches the agent as it arrives.
      Readable.fromWeb(response.body as never)
        .on("error", (error) => {
          options.onError?.(error);
          res.destroy();
        })
        .pipe(res);
    } catch (error) {
      options.onError?.(error);
      if (!res.headersSent) res.statusCode = 500;
      res.end();
    }
  };
}
