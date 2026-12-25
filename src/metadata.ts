import { ASSERTION_REVOKED_EVENT, CLAIM_GRANT, ID_JAG_TOKEN_TYPE, JWT_BEARER_GRANT, endpoints } from "./authmd/registrations.js";
import type { Context } from "./config.js";
import { CLIENT_ASSERTION_ALGS } from "./oauth/clientAssertion.js";
import { DPOP_ALGS } from "./oauth/dpop.js";
import { resources } from "./token/accessToken.js";

/** The authorization server metadata (RFC 8414), with auth.md's `agent_auth` block. */
export function metadata(ctx: Context): Record<string, unknown> {
  const urls = endpoints(ctx);
  const canApprove = ctx.identity !== null;
  const identityTypes = [
    ...(ctx.anonymousScopes ? ["anonymous"] : []),
    ...(canApprove ? ["identity_assertion", "service_auth"] : []),
  ];

  const document: Record<string, unknown> = {
    issuer: ctx.issuer,
    token_endpoint: urls.token,
    // Any agent may end a pass it holds (RFC 7009).
    revocation_endpoint: urls.revoke,
    jwks_uri: urls.jwks,
    // The jwt-bearer grant needs no client. A Personal Agent signs in with its own key.
    token_endpoint_auth_methods_supported: ["none", ...(ctx.canSignIn ? ["private_key_jwt"] : [])],
    grant_types_supported: [
      JWT_BEARER_GRANT,
      ...(canApprove ? [CLAIM_GRANT] : []),
      ...(ctx.canSignIn ? ["authorization_code", "refresh_token"] : []),
    ],
    response_types_supported: ctx.canSignIn ? ["code"] : [],
    scopes_supported: ctx.scopes.map((scope) => scope.name),
    resource: ctx.resource,
    authorization_servers: [ctx.issuer],
    bearer_methods_supported: ["header"],
  };

  // What a Personal Agent needs to sign a person in (Poppy 4). The issuer must list each
  // resource back, or an agent that found us through one refuses us.
  if (ctx.canSignIn) {
    Object.assign(document, {
      authorization_endpoint: urls.authorize,
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_signing_alg_values_supported: CLIENT_ASSERTION_ALGS,
      authorization_response_iss_parameter_supported: true,
      protected_resources: resources(ctx),
      // Listing these is what makes an agent send a proof with its token requests (Poppy 4.5).
      ...(ctx.dpop ? { dpop_signing_alg_values_supported: DPOP_ALGS } : {}),
    });
  }

  if (identityTypes.length > 0) {
    document.agent_auth = {
      identity_endpoint: urls.identity,
      ...(canApprove ? { claim_endpoint: urls.claim } : {}),
      identity_types_supported: identityTypes,
      ...(canApprove ? { identity_assertion: { assertion_types_supported: [ID_JAG_TOKEN_TYPE] } } : {}),
      // Where a provider reports that a person's sign-in there has ended.
      ...(canApprove ? { events_endpoint: urls.events, events_supported: [ASSERTION_REVOKED_EVENT] } : {}),
    };
  }
  return document;
}

/** The protected resource metadata (RFC 9728): how an agent that met a 401 finds the issuer. */
export function resourceMetadata(ctx: Context): Record<string, unknown> {
  return {
    // This document describes the host it is served from, so the resource is the issuer (Poppy 3.2).
    resource: ctx.issuer,
    resource_name: ctx.name,
    authorization_servers: [ctx.issuer],
    scopes_supported: ctx.scopes.map((scope) => scope.name),
    bearer_methods_supported: ["header"],
    ...(ctx.dpop ? { dpop_signing_alg_values_supported: DPOP_ALGS } : {}),
  };
}
