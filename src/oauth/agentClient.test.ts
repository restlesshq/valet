import { describe, expect, it } from "vitest";

import { isAgentClientId, redirectUriAllowed, resolveAgentClient } from "./agentClient.js";

const CLIENT_ID = "https://agent.example/agent.json";
const good = {
  client_id: CLIENT_ID,
  client_name: "Example Agent",
  jwks_uri: "https://agent.example/jwks.json",
  redirect_uris: ["https://agent.example/oauth/callback", "http://127.0.0.1/callback"],
  token_endpoint_auth_method: "private_key_jwt",
};
const serving = (doc: unknown) => async () => doc;

describe("isAgentClientId", () => {
  it("is true for an https URL and false for anything that is not a URL", () => {
    expect(isAgentClientId(CLIENT_ID)).toBe(true);
    expect(isAgentClientId("client_0123abcd")).toBe(false);
    expect(isAgentClientId("")).toBe(false);
  });

  it("takes an http loopback URL only when told to", () => {
    expect(isAgentClientId("http://localhost:4555/agent.json", true)).toBe(true);
    expect(isAgentClientId("http://agent.example/agent.json", true)).toBe(false);
    expect(isAgentClientId("http://localhost:4555/agent.json")).toBe(false);
  });
});

describe("resolveAgentClient", () => {
  it("returns the agent's name and redirect URIs from a good document", async () => {
    const client = await resolveAgentClient(CLIENT_ID, serving(good));
    expect(client).toMatchObject({ clientId: CLIENT_ID, clientName: "Example Agent", redirectUris: good.redirect_uris });
  });

  it.each([
    ["a client_id that is not its own URL", { client_id: "https://other.example/agent.json" }],
    ["a jwks_uri on another host", { jwks_uri: "https://keys.other.example/jwks.json" }],
    ["a public client", { token_endpoint_auth_method: "none" }],
    ["no auth method", { token_endpoint_auth_method: undefined }],
    ["no redirect URIs", { redirect_uris: [] }],
    ["a redirect URI on another host", { redirect_uris: ["https://evil.example/callback"] }],
    ["an http redirect URI that is not loopback", { redirect_uris: ["http://agent.example/callback"] }],
  ])("refuses %s", async (_name, override) => {
    await expect(resolveAgentClient(CLIENT_ID, serving({ ...good, ...override }))).rejects.toThrow();
  });
});

describe("redirectUriAllowed", () => {
  const client = { redirectUris: good.redirect_uris };

  it("matches a listed URI exactly", () => {
    expect(redirectUriAllowed(client, "https://agent.example/oauth/callback")).toBe(true);
    expect(redirectUriAllowed(client, "https://agent.example/oauth/callback?x=1")).toBe(false);
    expect(redirectUriAllowed(client, "https://agent.example/oauth/other")).toBe(false);
  });

  it("does not count the name localhost as loopback for a redirect", async () => {
    // RFC 8252 section 7.3 means the address. A name can be made to resolve somewhere else.
    const named = { ...good, redirect_uris: ["http://localhost/callback"] };
    await expect(resolveAgentClient(CLIENT_ID, serving(named))).rejects.toThrow();
    expect(redirectUriAllowed({ redirectUris: ["http://[::1]/callback"] }, "http://[::1]:4000/callback")).toBe(true);
  });

  it("ignores only the port of a loopback URI", () => {
    expect(redirectUriAllowed(client, "http://127.0.0.1:53211/callback")).toBe(true);
    expect(redirectUriAllowed(client, "http://127.0.0.1:53211/other")).toBe(false);
    expect(redirectUriAllowed(client, "http://localhost:53211/callback")).toBe(false);
    expect(redirectUriAllowed(client, "https://agent.example:8443/oauth/callback")).toBe(false);
  });
});
