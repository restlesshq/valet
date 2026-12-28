import type { CallRecord, CapturedBody, Context } from "../config.js";
import { errorOf } from "../http.js";
import { forward } from "./forwarder.js";
import { passThrough } from "./passThrough.js";
import { recordedPath, recordedQuery, recordedRequestHeaders, recordedResponseHeaders, recordedUserAgent } from "./record.js";
import { Capture, newCall } from "./relay.js";

/** Hand the owner the record of one call. Once, and never in the way of the answer: not when
 *  their function fails, and not when their `onError` fails at being told so. */
function tell(ctx: Context, record: CallRecord): void {
  const report = (error: unknown) => {
    try {
      ctx.onError(error);
    } catch {
      // Nobody is left to tell.
    }
  };
  try {
    void Promise.resolve(ctx.onCall!(record)).catch(report);
  } catch (error) {
    report(error);
  }
}

/** The two bodies for a record, or neither: one that may not be handed over takes the other with it. */
function bodies(request: CapturedBody | null | undefined, response: CapturedBody | null | undefined): Pick<CallRecord, "requestBody" | "responseBody"> {
  if (request === null || response === null) return {};
  return { ...(request ? { requestBody: request } : {}), ...(response ? { responseBody: response } : {}) };
}

/** One call to the forwarder, in either mode. With `onCall` set, the answer is counted as it is
 *  passed back, and the owner is told when the last of it has gone or the caller has hung up. */
export async function forwardCall(ctx: Context, request: Request, path: string): Promise<Response> {
  const call = newCall(ctx, request);
  const run = ctx.passThrough ? passThrough : forward;
  if (!ctx.onCall) return run(ctx, request, path, call);

  const method = request.method.toUpperCase();
  const captured = ctx.captureBytes === null ? null : new Capture(ctx.captureBytes, () => call.keys, () => call.secrets);
  let told = false;
  let answered = new Headers();
  const finish = (status: number, error: string | undefined, responseBytes: number, complete: boolean) => {
    if (told) return;
    told = true;
    tell(ctx, {
      requestId: call.requestId,
      method,
      path: recordedPath(path, call),
      query: recordedQuery(request, call),
      ...(call.operation ? { operation: call.operation } : {}),
      status,
      // An answer Valet wrote after the API's own, such as one over the size limit, is Valet's.
      forwarded: call.upstreamMs !== null && error === undefined,
      ...(error === undefined ? {} : { error }),
      startedAt: new Date(call.startedAt),
      upstreamMs: call.upstreamMs,
      durationMs: Date.now() - call.startedAt,
      requestBytes: call.requestBytes,
      responseBytes,
      complete,
      userAgent: recordedUserAgent(request, call),
      requestHeaders: recordedRequestHeaders(ctx, request, call),
      responseHeaders: recordedResponseHeaders(answered, call),
      key: call.key,
      ...(call.subject === undefined ? {} : { subject: call.subject }),
      ...bodies(call.requestBody?.result(), captured?.result()),
    });
  };

  let response: Response;
  try {
    response = await run(ctx, request, path, call);
  } catch (error) {
    // The caller is about to be answered 500. The owner's log should hold the call all the same.
    finish(500, "server_error", 0, false);
    throw error;
  }
  const error = errorOf(response);
  answered = response.headers;
  if (!response.body) {
    finish(response.status, error, 0, true);
    return response;
  }

  // Read and handed on one piece at a time, so the answer is neither held back nor held whole.
  const reader = response.body.getReader();
  let size = 0;
  const body = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const { done, value } = await reader.read();
        if (done) {
          finish(response.status, error, size, true);
          controller.close();
          return;
        }
        size += value.byteLength;
        captured?.add(value);
        controller.enqueue(value);
      } catch (failure) {
        finish(response.status, error, size, false);
        controller.error(failure);
      }
    },
    async cancel(reason) {
      finish(response.status, error, size, false);
      await reader.cancel(reason).catch(() => {});
    },
  });
  return new Response(body, { status: response.status, statusText: response.statusText, headers: response.headers });
}
