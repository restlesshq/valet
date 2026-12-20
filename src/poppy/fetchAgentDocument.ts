import { guardedFetch, isGuardedFetchError, readBodyAsText } from "guarded-fetch";

import { isLoopbackHost } from "../trust.js";
import type { FetchAgentJson } from "./agentIdentity.js";

const MAX_BYTES = 64 * 1024;
/** One deadline for DNS, connect and body: a socket idle timeout resets on every byte. */
const DEADLINE_MS = 5000;
const CACHE_TTL_MS = 5 * 60 * 1000;
/** Failures are cached briefly, so a junk URL cannot make us hit its host on every request. */
const FAILURE_TTL_MS = 30 * 1000;
const CACHE_MAX = 200;

export class AgentDocumentError extends Error {}

export interface AgentFetcherOptions {
  /** Let a local test agent serve its documents over http on this machine. Never in production. */
  allowLoopback?: boolean;
}

type Entry = { until: number; value?: unknown; error?: string };

/** What a refused or failed fetch is reported as. Any other code becomes "fetch failed". */
const REASONS: Record<string, string> = {
  protocol_not_allowed: "must be an https URL",
  hostname_unsafe: "host does not resolve to a public address",
  timeout: "timed out",
  response_too_large: "document too large",
};

async function fetchUncached(rawUrl: string, allowLoopback: boolean): Promise<unknown> {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new AgentDocumentError("not a URL");
  }
  const devLoopback = allowLoopback && isLoopbackHost(url.hostname);
  if (url.protocol !== "https:" && !(devLoopback && url.protocol === "http:")) {
    throw new AgentDocumentError("must be an https URL");
  }
  if (url.username || url.password) throw new AgentDocumentError("credentials in URL");

  const deadlineAt = Date.now() + DEADLINE_MS;
  const headers = { accept: "application/json" };
  let text: string;
  try {
    // guarded-fetch refuses loopback by design, so a local test agent goes through plain fetch.
    const response = devLoopback
      ? await fetch(url, { headers, redirect: "manual", signal: AbortSignal.timeout(DEADLINE_MS) })
      : await guardedFetch(url, { headers, httpsOnly: true, redirect: "manual", timeoutMs: DEADLINE_MS });
    // A redirect lands here as a non-200: following one is forbidden.
    if (response.status !== 200) {
      void response.body?.cancel().catch(() => {});
      throw new AgentDocumentError(`status ${response.status}`);
    }
    text = await readBodyAsText(response, { maxResponseBytes: MAX_BYTES, deadlineAt });
  } catch (error) {
    if (error instanceof AgentDocumentError) throw error;
    const timedOut = error instanceof Error && error.name === "TimeoutError";
    const code = isGuardedFetchError(error) ? error.code : timedOut ? "timeout" : "";
    throw new AgentDocumentError(REASONS[code] ?? "fetch failed");
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new AgentDocumentError("not JSON");
  }
}

/** Builds the fetcher for a Personal Agent's documents. The agent chose the URL, so: https only,
 *  no redirects, public addresses (checked again at connect), a size cap and one deadline. */
export function createAgentFetcher(options: AgentFetcherOptions = {}): FetchAgentJson {
  const cache = new Map<string, Entry>();

  return async (rawUrl, { fresh = false } = {}) => {
    const hit = cache.get(rawUrl);
    if (hit && Date.now() < hit.until && !(fresh && hit.error === undefined)) {
      if (hit.error !== undefined) throw new AgentDocumentError(hit.error);
      return hit.value;
    }

    let entry: Entry;
    try {
      entry = { until: Date.now() + CACHE_TTL_MS, value: await fetchUncached(rawUrl, !!options.allowLoopback) };
    } catch (error) {
      const message = error instanceof Error ? error.message : "fetch failed";
      // Anyone can force a fresh refetch with a made-up kid. Its failure must not evict keys that work.
      if (fresh && hit && hit.error === undefined && Date.now() < hit.until) throw new AgentDocumentError(message);
      entry = { until: Date.now() + FAILURE_TTL_MS, error: message };
    }
    // Drop the oldest entry, never the whole cache: junk URLs must not evict every real agent.
    cache.delete(rawUrl);
    if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value as string);
    cache.set(rawUrl, entry);

    if (entry.error !== undefined) throw new AgentDocumentError(entry.error);
    return entry.value;
  };
}
