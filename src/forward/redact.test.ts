import { describe, expect, it } from "vitest";

import { redactStream, redactText } from "./redact.js";

const SECRET = "sk_live_abcdef123456";

async function through(chunks: string[], secret = SECRET): Promise<string> {
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(new TextEncoder().encode(chunk));
      controller.close();
    },
  });
  return new Response(redactStream(stream, secret)).text();
}

describe("redactStream", () => {
  it("removes the secret wherever a chunk boundary falls", async () => {
    const text = `start ${SECRET} middle ${SECRET}${SECRET} end ${SECRET}`;
    const expected = "start [redacted] middle [redacted][redacted] end [redacted]";
    // Every way of cutting the text in two, then one byte at a time.
    for (let cut = 0; cut <= text.length; cut++) {
      expect(await through([text.slice(0, cut), text.slice(cut)])).toBe(expected);
    }
    expect(await through([...text])).toBe(expected);
  });

  it("passes on text that only starts like the secret", async () => {
    const text = `${SECRET.slice(0, -1)}X and ${SECRET.slice(0, 5)}`;
    expect(await through([text])).toBe(text);
    expect(await through([...text])).toBe(text);
  });

  it("leaves bytes that are not text exactly as they were", async () => {
    const bytes = new Uint8Array(4096).map((_, i) => (i * 31) % 256);
    const stream = new Response(bytes).body!;
    const out = new Uint8Array(await new Response(redactStream(stream, SECRET)).arrayBuffer());
    expect(out).toEqual(bytes);
  });

  it("handles an empty body, and a secret too short to look for safely", async () => {
    expect(await through([])).toBe("");
    expect(await through(["the key is abc"], "abc")).toBe("the key is abc");
  });
});

describe("redactText", () => {
  it("removes every occurrence", () => {
    expect(redactText(`Bearer ${SECRET}, ${SECRET}`, SECRET)).toBe("Bearer [redacted], [redacted]");
    expect(redactText("nothing here", SECRET)).toBe("nothing here");
  });
});
