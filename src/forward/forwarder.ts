import type { Context, CredentialRequest } from "../config.js";
import { replayExpiry, sha256Hex } from "../encoding.js";
import { json } from "../http.js";
import { agentCheckFailed, agentChecksBlocked, overCallLimit } from "../limit.js";
import { tooManyAgentFetches } from "../oauth/authorize.js";
import { DPOP_ALGS, DpopError, acceptDpopProof } from "../oauth/dpop.js";
import { poppyAudiences } from "../poppy/document.js";
import { callerHeaders } from "./callerHeaders.js";
import { RELAYED_RESPONSE_HEADERS, isDroppedRequestHeader, isDroppedResponseHeader } from "./headers.js";
import { redactStream, redactText } from "./redact.js";
import { answerBody, leavesApi, sendUpstream, targetFor, type Call } from "./relay.js";
import { SAFE_METHODS, scopesFor } from "./scopes.js";
import { cachedOnly } from "../poppy/agentIdentity.js";
import { PoppySessionError, verifyPoppySession } from "../poppy/session.js";
import { verifyAccessToken, type AccessTokenClaims } from "../token/accessToken.js";
import { callerOf } from "../token/caller.js";
import { loadKey, openCarriedKey } from "../vault.js";

const REJECTED = "The API did not accept the connected credential. The person must connect a new one.";

function challenge(ctx: Context, status: number, error: string | null, description: string, scope?: string): Response {
  const parts = [
    ...(error ? [`error="${error}"`] : []),
    ...(scope ? [`scope="${scope}"`] : []),
    `resource_metadata="${ctx.issuer}/.well-known/oauth-protected-resource"`,
  ];
  const response = json(
    status,
    { error: error ?? "unauthorized", error_description: description },
    { "www-authenticate": `Bearer ${parts.join(", ")}` },
  );
  // One challenge for each scheme accepted here (RFC 9449 section 7.1).
  if (ctx.dpop) response.headers.append("www-authenticate", `DPoP algs="${DPOP_ALGS.join(" ")}"`);
  return response;
}

/** A call with a bound pass and no good proof of its key. */
function proofRefused(ctx: Context, error: "invalid_token" | "invalid_dpop_proof", description: string): Response {
  const parts = [
    `error="${error}"`,
    `algs="${DPOP_ALGS.join(" ")}"`,
    `resource_metadata="${ctx.issuer}/.well-known/oauth-protected-resource"`,
  ];
  return json(401, { error, error_description: description }, { "www-authenticate": `DPoP ${parts.join(", ")}` });
}

/** A refused Session header. 400, never 401: OAuth libraries read a 401 as a bad access token. */
function sessionRefused(error: string, description: string): Response {
  return json(400, { error, error_description: description });
}

/** The API's own credential for this caller: from the owner, from the token itself, or from storage. */
async function credentialFor(ctx: Context, caller: CredentialRequest, claims: AccessTokenClaims): Promise<string | null> {
  if (ctx.credential) return ctx.credential(caller);
  if (!caller.person) return null;
  if (!ctx.keySignIn) return loadKey(ctx, caller.person.id);
  return claims.valet_key ? openCarriedKey(ctx, caller.person.id, claims.valet_key) : null;
}

/** `<issuer>/api/...`: check the pass, swap in the API's own credential, and send the call on. */
export async function forward(ctx: Context, request: Request, path: string, call: Call): Promise<Response> {
  const upstream = ctx.upstream;
  if (!upstream) return json(404, { error: "not_found" });
  const method = request.method.toUpperCase();
  const { search } = new URL(request.url);

  // A pass comes under one of two schemes. Which one it must be is decided by the pass, below.
  const sent = /^(Bearer|DPoP)\s+(.+)$/i.exec(request.headers.get("authorization") ?? "");
  const scheme = sent?.[1]!.toLowerCase();
  const bearer = sent?.[2];
  const claims = bearer ? await verifyAccessToken(ctx, bearer) : null;

  // The Session header is optional, and never ignored: one that fails any check is refused.
  const sessionJwt = request.headers.get("poppy-session");
  let hasSession = false;
  if (sessionJwt) {
    const blocked = await agentChecksBlocked(ctx, request);
    try {
      const session = await verifyPoppySession({
        sessionJwt,
        version: request.headers.get("poppy-version"),
        method,
        // The public URL the agent called, built from our issuer and never from the Host header.
        url: `${ctx.forwarder}${path}`,
        audiences: poppyAudiences(ctx),
        ...(bearer ? { accessToken: bearer } : {}),
        // Undefined for a token that did not verify: that gets the 401 below, which an agent can act on.
        ...(claims ? { tokenClientId: claims.valet.standard === "poppy" ? claims.valet.client : "" } : {}),
        fetchJson: blocked ? cachedOnly(ctx.agentFetch) : ctx.agentFetch,
        now: ctx.nowSeconds(),
      });
      // One JWT, one request. A second use, with a new body or query, is someone replaying it.
      const seen = `poppy-jti:${await sha256Hex(session.clientId)}:${await sha256Hex(session.jti)}`;
      if ((await ctx.storage.counters.increment(seen, replayExpiry(session.acceptedUntil))) > 1) {
        return sessionRefused("invalid_session", "This Poppy-Session header was already used. Sign a new one for each request.");
      }
      hasSession = true;
    } catch (error) {
      const known = error instanceof PoppySessionError;
      if (blocked) return tooManyAgentFetches();
      if (known && error.detail) ctx.emit({ type: "agent.refused", where: "session", detail: error.detail });
      if (!known) ctx.onError(error);
      // Only a failure that got as far as the agent's documents counts. Junk that was thrown
      // out on sight cost no request, and counting it would let anyone lock an address out.
      if (!known || error.detail) await agentCheckFailed(ctx, request);
      return sessionRefused(known ? error.code : "invalid_session", known ? error.message : "Session verification failed");
    }
  }

  const reading = SAFE_METHODS.has(method);
  const needed = scopesFor(ctx, method, path);
  if (!claims) {
    if (bearer) return challenge(ctx, 401, "invalid_token", "The access token is not valid here or has expired.");
    // The agent is told what to ask for when it signs the person in.
    return challenge(ctx, 401, null, "An access token is required.", needed.join(" ") || undefined);
  }
  call.subject = claims.sub;
  // A pass bound to a key is good only with a proof from that key, made for this request
  // (RFC 9449 section 7). Sent as a plain bearer token it is refused: that is how a copy arrives.
  if (claims.cnf?.jkt) {
    if (scheme !== "dpop") return proofRefused(ctx, "invalid_token", "This access token is bound to a key. Send it with the DPoP scheme and a DPoP proof.");
    try {
      const key = await acceptDpopProof(ctx, request, `${ctx.forwarder}${path}`, bearer);
      if (key !== claims.cnf.jkt) return proofRefused(ctx, "invalid_dpop_proof", "The DPoP proof is signed with a key other than the one this access token is bound to.");
    } catch (error) {
      if (!(error instanceof DpopError)) throw error;
      return proofRefused(ctx, "invalid_dpop_proof", error.message);
    }
  } else if (scheme === "dpop") {
    return challenge(ctx, 401, "invalid_token", "This access token is not bound to a key. Send it with the Bearer scheme.");
  }
  // A token issued to an agent is useless without that agent's key, so a copied one gets nowhere.
  if (claims.valet.standard === "poppy" && !hasSession) {
    return sessionRefused("invalid_session", "This access token needs a Poppy-Session header");
  }

  // Null when the agent signed out, the person signed everything out, or a claim replaced
  // the registration. The passes issued before end with it.
  const caller = await callerOf(ctx, claims);
  if (!caller) return challenge(ctx, 401, "invalid_token", "The access token is no longer valid.");
  if (!needed.some((scope) => caller.scopes.includes(scope))) {
    const what = reading ? "view this" : "make this change";
    return challenge(ctx, 403, "insufficient_scope", `This token may not ${what}.`, needed.join(" ") || undefined);
  }

  const credential = await credentialFor(ctx, caller, claims);
  if (!credential) {
    return json(403, {
      error: "credential_required",
      error_description: "No API credential is connected for this caller. The person must connect one by approving again.",
    });
  }

  const target = targetFor(ctx, path, search);
  if (!target) return leavesApi();

  const auth = upstream.auth ?? { header: "authorization", prefix: "Bearer " };
  const headers = new Headers();
  request.headers.forEach((value, name) => {
    if (!isDroppedRequestHeader(name) && !ctx.isOwnerDroppedHeader(name)) headers.set(name, value);
  });
  const { requestId } = call;
  headers.set("x-request-id", requestId);
  if (upstream.callerHeaders) {
    try {
      for (const [name, value] of callerHeaders(caller)) headers.set(name, value);
    } catch {
      // Refused, not sent without them: an API that was told it would learn who is calling
      // would record this call against nobody, or read it as its owner's own.
      ctx.onError(new Error("upstream.callerHeaders: the caller could not be written as headers, so the call was not sent."));
      return json(500, { error: "server_error", error_description: "The call could not be sent on." });
    }
  }
  try {
    headers.set(auth.header, `${auth.prefix ?? ""}${credential}`);
  } catch {
    // Not passed to onError: the message would quote the credential.
    return json(403, { error: "credential_rejected", error_description: REJECTED });
  }

  // Counted here, after every check of ours, so a call Valet refuses costs the caller nothing
  // and nobody without a good pass can use up someone else's allowance. A call the API then
  // turns down, or never answers, still counts: it was sent, and that is the load being limited.
  const limited = await overCallLimit(ctx, claims.valet, reading);
  if (limited) {
    ctx.emit({ type: "call.limited", subject: claims.sub, clientId: claims.client_id, limit: limited.limit, method, path });
    const what = limited.limit === "writesPerDayPerCaller" ? "changes today" : "calls this minute";
    return json(
      429,
      { error: "rate_limited", error_description: `This agent has made too many ${what}. Try again later.` },
      { "retry-after": String(limited.retryAfter) },
    );
  }

  const { response, refused } = await sendUpstream(ctx, call, request, target, headers, ctx.onError);
  if (!response) return refused;
  ctx.emit({
    type: "call.forwarded",
    subject: claims.sub,
    method,
    path,
    status: response.status,
    requestId,
    durationMs: call.upstreamMs!,
  });

  // The API turned down its own credential. A 401 here would make the agent throw away a good token.
  if (response.status === 401) {
    void response.body?.cancel().catch(() => {});
    return json(403, { error: "credential_rejected", error_description: REJECTED });
  }

  // An API that echoes its request, in a debug page or an error, would hand the agent the key.
  // So the key is taken out of everything passed back, headers and body.
  const relayed = new Headers();
  response.headers.forEach((value, name) => {
    if (!isDroppedResponseHeader(name)) relayed.set(name, redactText(value, credential));
  });
  for (const [name, value] of Object.entries(RELAYED_RESPONSE_HEADERS)) relayed.set(name, value);
  const answer = answerBody(ctx, response);
  if (answer.refused) return answer.refused;
  return new Response(answer.body ? redactStream(answer.body, credential) : null, { status: response.status, headers: relayed });
}
