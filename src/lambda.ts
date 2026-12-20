import { setClientIp } from "./clientIp.js";
import type { Valet } from "./valet.js";

export { adapterClientIp } from "./clientIp.js";

/** The parts of an API Gateway HTTP API (payload 2.0) or Lambda function URL event that are read. */
export interface LambdaHttpEvent {
  rawPath: string;
  rawQueryString?: string;
  headers?: Record<string, string | undefined>;
  cookies?: string[];
  body?: string | null;
  isBase64Encoded?: boolean;
  requestContext: { domainName?: string; http: { method: string; sourceIp?: string } };
}

export interface LambdaHttpResult {
  statusCode: number;
  headers: Record<string, string>;
  cookies: string[];
  body: string;
  isBase64Encoded: true;
}

export interface LambdaHandlerOptions {
  /** The public origin, such as `https://valet.example.com`. The Host header is never trusted for it. */
  origin: string;
}

// Lambda returns at most 6 MB, and base64 makes an answer a third larger. Anything bigger is
// refused while it is being read, so a huge answer from the API cannot fill the function's memory.
const MAX_RESPONSE_BYTES = 4_400_000;

/** The whole body, or null once it passes the limit. */
async function readCapped(response: Response): Promise<Buffer | null> {
  const reader = response.body?.getReader();
  if (!reader) return Buffer.alloc(0);
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return Buffer.concat(chunks);
    size += value.byteLength;
    if (size > MAX_RESPONSE_BYTES) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
}

/** Turns a Valet into a Lambda handler behind an API Gateway HTTP API or a function URL. */
export function lambdaHandler(valet: Valet, options: LambdaHandlerOptions) {
  const origin = new URL(options.origin).origin;

  return async (event: LambdaHttpEvent): Promise<LambdaHttpResult> => {
    const headers = new Headers();
    for (const [name, value] of Object.entries(event.headers ?? {})) {
      if (value !== undefined) headers.set(name, value);
    }
    // Payload 2.0 moves cookies out of the headers.
    if (event.cookies?.length) headers.set("cookie", event.cookies.join("; "));
    const { method, sourceIp } = event.requestContext.http;

    const hasBody = method !== "GET" && method !== "HEAD" && event.body != null;
    const body = !hasBody ? undefined : event.isBase64Encoded ? Buffer.from(event.body!, "base64") : event.body!;
    const query = event.rawQueryString ? `?${event.rawQueryString}` : "";
    const request = new Request(`${origin}${event.rawPath}${query}`, { method, headers, body });
    // The gateway reports the address. It is not read from any header.
    if (sourceIp) setClientIp(request, sourceIp);
    const response = await valet.handle(request);

    const result: LambdaHttpResult = { statusCode: response.status, headers: {}, cookies: [], body: "", isBase64Encoded: true };
    response.headers.forEach((value, name) => {
      if (name !== "set-cookie") result.headers[name] = value;
    });
    result.cookies = response.headers.getSetCookie();
    const bytes = await readCapped(response);
    if (!bytes) {
      const refusal = JSON.stringify({ error: "response_too_large", error_description: "The answer is too large to pass on." });
      return {
        statusCode: 502,
        headers: { "content-type": "application/json", "cache-control": "no-store" },
        cookies: [],
        body: Buffer.from(refusal).toString("base64"),
        isBase64Encoded: true,
      };
    }
    // Always base64, so a binary answer from the API survives.
    result.body = bytes.toString("base64");
    return result;
  };
}
