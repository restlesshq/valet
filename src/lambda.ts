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
    // Always base64, so a binary answer from the API survives. Lambda buffers the whole answer.
    result.body = Buffer.from(await response.arrayBuffer()).toString("base64");
    return result;
  };
}
