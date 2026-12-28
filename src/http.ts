const MAX_BODY_BYTES = 64 * 1024;
const MAX_FORM_PARAMETERS = 100;

const NO_STORE = { "cache-control": "no-store", pragma: "no-cache" };

// The error code of an answer Valet wrote itself, kept beside it for the record of a forwarded call.
const errors = new WeakMap<Response, string>();

export function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  const response = new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "x-content-type-options": "nosniff", ...NO_STORE, ...headers },
  });
  const error = (body as { error?: unknown } | null)?.error;
  if (typeof error === "string") errors.set(response, error);
  return response;
}

/** Valet's own error code for an answer made by `json`. Undefined for an answer from the API. */
export function errorOf(response: Response): string | undefined {
  return errors.get(response);
}

/** An error in the shape RFC 6749 section 5.2 gives the token endpoint. */
export function oauthError(error: string, description: string, status = 400): Response {
  return json(status, { error, error_description: description });
}

/** A trusted issuer's keys did not load. The same request may work on a retry. */
export function keysUnavailable(): Response {
  return json(
    503,
    { error: "temporarily_unavailable", error_description: "The issuer's keys could not be fetched. Try again shortly." },
    { "retry-after": "30" },
  );
}

/** Thrown by the body readers. Carries the response to send. */
export class BadRequest extends Error {
  constructor(readonly description: string) {
    super(description);
  }
}

async function readText(request: Request): Promise<string> {
  const reader = request.body?.getReader();
  if (!reader) return "";
  const decoder = new TextDecoder();
  let text = "";
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_BODY_BYTES) {
      await reader.cancel();
      throw new BadRequest("The request body is too large.");
    }
    text += decoder.decode(value, { stream: true });
  }
  return text + decoder.decode();
}

function mediaType(request: Request): string {
  return (request.headers.get("content-type") ?? "").split(";")[0]!.trim().toLowerCase();
}

/** Read a form body. A parameter sent twice is refused (RFC 6749 section 3.2). */
export async function readForm(request: Request, repeatable: string[] = []): Promise<URLSearchParams> {
  if (mediaType(request) !== "application/x-www-form-urlencoded") {
    throw new BadRequest("The body must be application/x-www-form-urlencoded.");
  }
  const form = new URLSearchParams(await readText(request));
  // One pass. Asking the form about each name in turn is slow enough, with thousands of
  // names in one small body, to stall every other request.
  const seen = new Set<string>();
  let count = 0;
  for (const name of form.keys()) {
    if (++count > MAX_FORM_PARAMETERS) throw new BadRequest("The request has too many parameters.");
    if (seen.has(name) && !repeatable.includes(name)) {
      throw new BadRequest("A parameter was sent more than once.");
    }
    seen.add(name);
  }
  return form;
}

/** Read a body that is one JWT, sent under a media type of its own. */
export async function readJwt(request: Request, type: string): Promise<string> {
  if (mediaType(request) !== type) throw new BadRequest(`The body must be ${type}.`);
  return (await readText(request)).trim();
}

export async function readJson(request: Request): Promise<Record<string, unknown>> {
  if (mediaType(request) !== "application/json") throw new BadRequest("The body must be application/json.");
  let body: unknown;
  try {
    body = JSON.parse(await readText(request));
  } catch (error) {
    if (error instanceof BadRequest) throw error;
    throw new BadRequest("The body is not valid JSON.");
  }
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    throw new BadRequest("The body must be a JSON object.");
  }
  return body as Record<string, unknown>;
}

/** Split a space-delimited scope string into its names. */
export function splitScope(scope: string): string[] {
  return scope.split(" ").filter(Boolean);
}
