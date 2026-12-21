const encoder = new TextEncoder();
const REPLACEMENT = encoder.encode("[redacted]");
/** Shorter than this and the value would turn up by chance in ordinary data. */
const MIN_SECRET_BYTES = 8;

function indexOf(haystack: Uint8Array, needle: Uint8Array, from: number): number {
  const last = haystack.length - needle.length;
  outer: for (let i = from; i <= last; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/** True when a secret is long enough to look for without false alarms. */
export function isRedactable(secret: string): boolean {
  return encoder.encode(secret).length >= MIN_SECRET_BYTES;
}

/** Take every occurrence of `secret` out of a text value. */
export function redactText(value: string, secret: string): string {
  return isRedactable(secret) ? value.split(secret).join("[redacted]") : value;
}

/** Take every occurrence of `secret` out of a byte stream, including one split across two chunks. */
export function redactStream(body: ReadableStream<Uint8Array>, secret: string): ReadableStream<Uint8Array> {
  if (!isRedactable(secret)) return body;
  const needle = encoder.encode(secret);
  // The tail of what has been seen, held back in case the secret started in it.
  let held: Uint8Array = new Uint8Array();

  const scan = (data: Uint8Array, final: boolean): { out: Uint8Array; rest: Uint8Array } => {
    const parts: Uint8Array[] = [];
    let from = 0;
    for (;;) {
      const at = indexOf(data, needle, from);
      if (at === -1) break;
      parts.push(data.subarray(from, at), REPLACEMENT);
      from = at + needle.length;
    }
    // Anything shorter than the secret at the very end could be the start of one.
    const keep = final ? 0 : Math.min(needle.length - 1, data.length - from);
    parts.push(data.subarray(from, data.length - keep));
    return { out: concat(parts), rest: data.slice(data.length - keep) };
  };

  return body.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        const { out, rest } = scan(held.length ? concat([held, chunk]) : chunk, false);
        held = rest;
        if (out.length) controller.enqueue(out);
      },
      flush(controller) {
        const { out } = scan(held, true);
        if (out.length) controller.enqueue(out);
      },
    }),
  );
}
