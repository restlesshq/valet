import { setClientIp } from "./clientIp.js";
import { adapterOrigin } from "./trust.js";
import { settingsOf } from "./validate.js";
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
  /** Optional, and only as a check: Valet's address always comes from its own configuration. */
  origin?: string;
}

// Lambda returns at most 6 MB, and base64 makes an answer a third larger. Anything bigger is
// refused while it is being read, so a huge answer from the API cannot fill the function's memory.
const MAX_RESPONSE_BYTES = 4_400_000;

function refusal(statusCode: number, body: Record<string, string>): LambdaHttpResult {
  return {
    statusCode,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
    cookies: [],
    body: Buffer.from(JSON.stringify(body)).toString("base64"),
    isBase64Encoded: true,
  };
}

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
export function lambdaHandler(valet: Valet, options: LambdaHandlerOptions = {}) {
  settingsOf("lambdaHandler options", options, ["origin"]);
  const origin = adapterOrigin("lambdaHandler", valet, options.origin);

  return async (event: LambdaHttpEvent): Promise<LambdaHttpResult> => {
    if (typeof event?.requestContext?.http?.method !== "string" || typeof event.rawPath !== "string") {
      // What a REST API, a load balancer or payload format 1.0 sends. Reading it would fail further down.
      throw new Error(
        "Valet: this event is not from an API Gateway HTTP API with payload format 2.0, or a function URL. " +
          "Set PayloadFormatVersion to 2.0 on the integration.",
      );
    }
    const headers = new Headers();
    for (const [name, value] of Object.entries(event.headers ?? {})) {
      if (value === undefined) continue;
      try {
        headers.set(name, value);
      } catch {
        // API Gateway passes bytes on that are not a legal header. One is dropped, not the request.
      }
    }
    // Payload 2.0 moves cookies out of the headers.
    if (event.cookies?.length) headers.set("cookie", event.cookies.join("; "));
    const { sourceIp } = event.requestContext.http;
    const method = event.requestContext.http.method.toUpperCase();

    const hasBody = method !== "GET" && method !== "HEAD" && event.body != null;
    const body = !hasBody ? undefined : event.isBase64Encoded ? Buffer.from(event.body!, "base64") : event.body!;
    const query = event.rawQueryString ? `?${event.rawQueryString}` : "";
    let request: Request;
    try {
      request = new Request(`${origin}${event.rawPath}${query}`, { method, headers, body });
    } catch {
      // A method or path that cannot be a request at all, such as TRACE.
      return refusal(400, { error: "invalid_request" });
    }
    // The gateway reports the address. It is not read from any header.
    if (sourceIp) setClientIp(request, sourceIp);
    const response = await valet.handle(request);

    const result: LambdaHttpResult = { statusCode: response.status, headers: {}, cookies: [], body: "", isBase64Encoded: true };
    response.headers.forEach((value, name) => {
      if (name !== "set-cookie") result.headers[name] = value;
    });
    result.cookies = response.headers.getSetCookie();
    const bytes = await readCapped(response);
    if (!bytes) return refusal(502, { error: "response_too_large", error_description: "The answer is too large to pass on." });
    // Always base64, so a binary answer from the API survives.
    result.body = bytes.toString("base64");
    return result;
  };
}
