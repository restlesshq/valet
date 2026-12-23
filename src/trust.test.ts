import { describe, expect, it } from "vitest";

import { isAgentClientId, redirectUriAllowed } from "./oauth/agentClient.js";
import { isIssuerIdentifier, isLoopbackHost, isSecureUrl } from "./trust.js";

describe("loopback hosts", () => {
  it("takes http on localhost and on any name under it", () => {
    for (const url of ["http://localhost:4099", "http://acme.localhost:4099", "http://a.b.localhost"]) {
      expect(isSecureUrl(url)).toBe(true);
      expect(isIssuerIdentifier(url)).toBe(true);
    }
  });

  it("refuses http on a name that only looks like one", () => {
    for (const host of ["localhost.example.com", "notlocalhost", "acme-localhost", "acme.localhost.evil.com"]) {
      expect(isLoopbackHost(host)).toBe(false);
      expect(isSecureUrl(`http://${host}`)).toBe(false);
    }
  });

  it("does not widen redirects: a localhost name is still refused, and only an address matches on any port", () => {
    const client = { redirectUris: ["http://acme.localhost:1/cb", "http://127.0.0.1:1/cb"] };
    expect(redirectUriAllowed(client, "http://acme.localhost:2/cb")).toBe(false);
    expect(redirectUriAllowed(client, "http://127.0.0.1:2/cb")).toBe(true);
  });

  it("takes an http client_id on a localhost name only when told to", () => {
    expect(isAgentClientId("http://agent.localhost:4555/agent.json")).toBe(false);
    expect(isAgentClientId("http://agent.localhost:4555/agent.json", true)).toBe(true);
  });
});
