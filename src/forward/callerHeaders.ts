import type { CredentialRequest } from "../config.js";

/** Every header Valet writes about a caller starts with this. One arriving from an agent is always
 *  dropped, whether or not the setting is on, so an API that turns it on later was never sent a forged one. */
export const CALLER_HEADER_PREFIX = "valet-";

const encoder = new TextEncoder();

/** One value, made safe for a header: every byte that is not visible ASCII, and "%" itself, becomes
 *  "%XX" over the value's UTF-8. A line break in an ID arrives as "%0D%0A" and can start no header
 *  of its own. The API percent-decodes once to get the exact value back. */
export function encodeHeaderValue(value: string, alsoEncode = ""): string {
  let out = "";
  for (const byte of encoder.encode(value)) {
    const char = String.fromCharCode(byte);
    const plain = byte > 0x20 && byte < 0x7f && char !== "%" && !alsoEncode.includes(char);
    out += plain ? char : `%${byte.toString(16).toUpperCase().padStart(2, "0")}`;
  }
  return out;
}

/** The agent, as each standard names it. */
function agentOf(principal: CredentialRequest["principal"]): string {
  if (principal.standard === "poppy") return encodeHeaderValue(principal.client);
  if (principal.standard === "auth.md") return encodeHeaderValue(principal.registration);
  // A ":" inside the platform's ID is encoded, so the first ":" is always the one between the two.
  return `${encodeHeaderValue(principal.platform, ":")}:${encodeHeaderValue(principal.agent)}`;
}

/** The headers that tell the API who is calling, for `upstream.callerHeaders`. The person's email
 *  is left out: an ID is enough to find them, and an address would be copied into every log on the way. */
export function callerHeaders(caller: CredentialRequest): [name: string, value: string][] {
  return [
    ["valet-standard", caller.principal.standard],
    ["valet-agent", agentOf(caller.principal)],
    ...(caller.person ? [["valet-person", encodeHeaderValue(caller.person.id)] as [string, string]] : []),
    // A scope name has no space in it, so a space can stand between them, as in a pass.
    ["valet-scopes", caller.scopes.map((scope) => encodeHeaderValue(scope)).join(" ")],
  ];
}
