import { CLAIM_GRANT, ID_JAG_TOKEN_TYPE, JWT_BEARER_GRANT, endpoints } from "./authmd/registrations.js";
import type { Context } from "./config.js";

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
    jwks_uri: urls.jwks,
    // The jwt-bearer grant needs no client, so there is no client authentication.
    token_endpoint_auth_methods_supported: ["none"],
    grant_types_supported: [JWT_BEARER_GRANT, ...(canApprove ? [CLAIM_GRANT] : [])],
    response_types_supported: [],
    scopes_supported: ctx.scopes.map((scope) => scope.name),
    resource: ctx.resource,
    authorization_servers: [ctx.issuer],
    bearer_methods_supported: ["header"],
  };

  if (identityTypes.length > 0) {
    document.agent_auth = {
      identity_endpoint: urls.identity,
      ...(canApprove ? { claim_endpoint: urls.claim } : {}),
      identity_types_supported: identityTypes,
      ...(canApprove ? { identity_assertion: { assertion_types_supported: [ID_JAG_TOKEN_TYPE] } } : {}),
    };
  }
  return document;
}
