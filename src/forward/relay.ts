import type { CallerKey, CapturedBody, Context } from "../config.js";
import { json } from "../http.js";
import { isRedactable } from "./redact.js";
import { SAFE_METHODS } from "./scopes.js";

const DEFAULT_TIMEOUT_SECONDS = 25;

// An ID an agent sent is kept when it is one line of plain text and short enough to log.
const REQUEST_ID = /^[\x21-\x7e]{1,128}$/;

/** The ID this call is sent on with: the agent's own when it sent a usable one, or a new random one.
 *  Every forwarded call has one, so the API's logs and the owner's events can name the same call. */
function requestIdFor(request: Request): string {
  const sent = request.headers.get("x-request-id");
  return sent && REQUEST_ID.test(sent) ? sent : crypto.randomUUID();
}

/** The start of a body, kept for `onCall` when the owner asked for bodies. */
export class Capture {
  private readonly parts: Uint8Array[] = [];
  private kept = 0;
  private seen = 0;
  constructor(
    private readonly most: number,
    /** The key as it arrived, whole. Too short to look for, and nothing is handed over. */
    private readonly keys: () => string[],
    /** Everything to take out: the key, and each part of one that came as two header values. */
    private readonly secrets: () => string[],
  ) {}

  add(chunk: Uint8Array): void {
    this.seen += chunk.byteLength;
    // A little more than will be handed over is kept, so that a key lying across the cut is
    // still whole when it is looked for, and is taken out instead of being cut in half.
    const room = this.most + Math.max(0, ...this.secrets().filter(isRedactable).flatMap(formsOf).map((form) => form.length)) - this.kept;
    if (room <= 0) return;
    // Copied: the chunk goes on to whoever is reading the body, who may reuse its memory.
    const part = chunk.slice(0, room);
    this.parts.push(part);
    this.kept += part.byteLength;
  }

  /** What was kept, with the caller's key taken out of it in every form a body writes one. Null
   *  when the key is too short to look for: nothing of that call's bodies is handed over at all. */
  result(): CapturedBody | null {
    if (this.keys().some((key) => !isRedactable(key))) return null;
    // Read as one byte to a character, so the bytes that are not text come back out unchanged.
    let text = Buffer.concat(this.parts).toString("latin1");
    // The longest form first, so a shorter one never leaves half of a longer one behind.
    const forms = this.secrets().filter(isRedactable).flatMap(formsOf).sort((a, b) => b.length - a.length);
    for (const form of forms) text = text.split(form).join("[redacted]");
    return { bytes: new Uint8Array(Buffer.from(text.slice(0, this.most), "latin1")), truncated: this.seen > this.most };
  }
}

/** A key as a body may write it: as it is, inside JSON, and in a form or an address, each as the
 *  bytes it is sent as. A key with a quote or a slash in it is spelled differently in each. */
function formsOf(secret: string): string[] {
  const inJson = JSON.stringify(secret).slice(1, -1);
  const lowerHex = (text: string) => text.replace(/%[0-9A-F]{2}/g, (hex) => hex.toLowerCase());
  const inAddress = encodeURIComponent(secret);
  const inForm = new URLSearchParams({ k: secret }).toString().slice(2);
  const forms = [secret, inJson, inJson.replaceAll("/", "\\/"), inAddress, lowerHex(inAddress), inForm, lowerHex(inForm)];
  return [...new Set(forms)].map((form) => Buffer.from(form, "utf8").toString("latin1"));
}

/** What is learned about one call as it goes through, for the record handed to `onCall`. */
export interface Call {
  requestId: string;
  startedAt: number;
  operation?: { id?: string; path: string };
  key: CallerKey | null;
  subject?: string;
  /** How long the API took to start answering. Null until it does. */
  upstreamMs: number | null;
  requestBytes: number;
  requestBody?: Capture;
  /** The caller's key, held only to take it out of what is recorded. It is never in a record. */
  secrets: string[];
  /** The key as it arrived, whole: one value for each place it was sent in. */
  keys: string[];
  /** Lower-cased names of the headers and query parameters the API takes a key in. */
  keyNames: Set<string>;
  /** The same for query parameters. */
  queryNames: Set<string>;
  /** The document's path that the address matched, whatever the method. */
  template?: string;
  /** True when the owner's document could not be read, so nothing says where a key would be. */
  blind: boolean;
}

export function newCall(ctx: Context, request: Request): Call {
  const call: Call = { requestId: requestIdFor(request), startedAt: Date.now(), key: null, upstreamMs: null, requestBytes: 0, secrets: [], keys: [], keyNames: new Set(), queryNames: new Set(), blind: false };
  if (ctx.onCall && ctx.captureBytes !== null) call.requestBody = new Capture(ctx.captureBytes, () => call.keys, () => call.secrets);
  return call;
}

/** True for a path that, once decoded, climbs out of where it started or hides a separator. */
function isUnsafePath(path: string): boolean {
  let decoded: string;
  try {
    decoded = decodeURIComponent(path);
  } catch {
    return true;
  }
  // A server that decodes before routing would read "..%2f" as a step up, and "%5c" as a slash.
  if (/[\\\x00-\x1f\x7f]/.test(decoded)) return true;
  // Encoded twice, for a stack that decodes twice.
  if (/%(2e|2f|5c|25)/i.test(decoded)) return true;
  // An empty segment makes "//host/x", which some servers read as naming another host.
  if (path.includes("//") || decoded.includes("//")) return true;
  // Some Java servers drop ";..." from a segment before routing, so "..;" is a step up to them.
  return decoded.split("/").some((segment) => [".", ".."].includes(segment.split(";")[0]!));
}

/** Where under the API's base a call goes. Null for a path that would leave the API. Only the
 *  path and query come from the caller: the scheme, host and port are the owner's, always. */
export function targetFor(ctx: Context, path: string, search: string): URL | null {
  // The parser resolves plain dot segments, so the result is checked. Encoded ones it leaves
  // for the API to decode, so those are refused before they are sent.
  const base = new URL(ctx.upstream!.url);
  const basePath = base.pathname.replace(/\/$/, "");
  const target = new URL(`${base.origin}${basePath}${path}${search}`);
  const inside = target.pathname === basePath || target.pathname.startsWith(`${basePath}/`);
  return target.origin !== base.origin || !inside || isUnsafePath(path) ? null : target;
}

export function leavesApi(): Response {
  return json(400, { error: "invalid_request", error_description: "The path leaves the API." });
}

const TOO_LARGE = "Valet: a body passed the size limit.";

/** A body passed on as it arrives, counted, and stopped once it passes `most`. Nothing is held back. */
function measured(body: ReadableStream<Uint8Array>, most: number | null, seen: (chunk: Uint8Array) => void, over: () => void): ReadableStream<Uint8Array> {
  let size = 0;
  return body.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        size += chunk.byteLength;
        if (most !== null && size > most) {
          over();
          controller.error(new Error(TOO_LARGE));
          return;
        }
        seen(chunk);
        controller.enqueue(chunk);
      },
    }),
  );
}

/** The API's answer, or the refusal to give the caller when there is none. */
export type Sent = { response: Response; refused?: undefined } | { refused: Response; response?: undefined };

/** Send one call to the API and wait for it to start answering. `report` is told of a failure
 *  that is not a timeout, and decides what of it the owner may be shown. */
export async function sendUpstream(
  ctx: Context,
  call: Call,
  request: Request,
  target: URL,
  headers: Headers,
  report: (error: unknown) => void,
): Promise<Sent> {
  const method = request.method.toUpperCase();
  const tooLarge = () => json(413, { error: "request_too_large", error_description: "The request body is too large to send on." });
  const sends = !SAFE_METHODS.has(method) && !!request.body;
  const most = ctx.maxRequestBytes;
  // Said before anything is read or sent, when the caller says how long the body is.
  if (sends && most !== null && Number(request.headers.get("content-length")) > most) return { refused: tooLarge() };

  let over = false;
  const count = (chunk: Uint8Array) => {
    call.requestBytes += chunk.byteLength;
    call.requestBody?.add(chunk);
  };
  // Left exactly as it came when nothing is limited and nobody is counting.
  const body = !sends ? undefined : most === null && !ctx.onCall ? request.body! : measured(request.body!, most, count, () => (over = true));

  // The deadline is for the API to start answering. A long download or a stream is not cut short.
  const startedAt = Date.now();
  const deadline = new AbortController();
  const timer = setTimeout(() => deadline.abort(), (ctx.upstream!.timeoutSeconds ?? DEFAULT_TIMEOUT_SECONDS) * 1000);
  try {
    const response = await ctx.upstreamFetch(target, {
      method,
      headers,
      ...(body ? { body, duplex: "half" } : {}),
      // A redirect could aim the credential somewhere else, so it is handed back, not followed.
      redirect: "manual",
      signal: deadline.signal,
    } as RequestInit);
    call.upstreamMs = Date.now() - startedAt;
    return { response };
  } catch (error) {
    if (over) return { refused: tooLarge() };
    const timedOut = deadline.signal.aborted || (error instanceof Error && error.name === "TimeoutError");
    if (!timedOut) report(error);
    return {
      refused: timedOut
        ? json(504, { error: "upstream_timeout", error_description: "The API did not respond in time." })
        : json(502, { error: "upstream_unreachable", error_description: "The API could not be reached." }),
    };
  } finally {
    clearTimeout(timer);
  }
}

/** The body of the API's answer, held to `upstream.maxResponseBytes`. An answer that says it is
 *  longer is refused whole. One that turns out longer is cut off, since its status has gone by then. */
export function answerBody(ctx: Context, response: Response): { body: ReadableStream<Uint8Array> | null; refused?: undefined } | { refused: Response } {
  const most = ctx.maxResponseBytes;
  if (most === null || !response.body) return { body: response.body };
  if (Number(response.headers.get("content-length")) > most) {
    void response.body.cancel().catch(() => {});
    return { refused: json(502, { error: "response_too_large", error_description: "The answer is too large to pass on." }) };
  }
  return { body: measured(response.body, most, () => {}, () => {}) };
}
