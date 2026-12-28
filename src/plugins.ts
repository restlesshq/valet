import type { ApiKeys, CredentialSource, KeyVerifier, OpenApiDocument } from "./config.js";
import type { Identity, Person } from "./identity.js";
import { describe, fail, isRecord } from "./validate.js";
import { checkOpenApiDocument } from "./validateConfig.js";

// What the owner's own functions hand back is checked where it comes in. A wrong shape is
// refused at once, with a message naming the function, and never used.

function person(where: string, value: unknown, required: boolean): Person | null {
  if (value === null || value === undefined) {
    if (required) fail(`${where} must return a person. It returned ${describe(value)}.`);
    return null;
  }
  // Everything a person owns is stored under this ID. If it were missing, every person would
  // share one record, and with it one API key.
  if (!isRecord(value) || typeof value.id !== "string" || value.id === "") {
    fail(`${where} must return ${required ? "a person" : "null or a person"}: an object with an \`id\` that is text and not empty.`);
  }
  if (value.email !== undefined && typeof value.email !== "string") fail(`${where} returned a person whose email is not text.`);
  if (value.emailVerified !== undefined && typeof value.emailVerified !== "boolean") {
    fail(`${where} returned a person whose emailVerified is not true or false.`);
  }
  return value as unknown as Person;
}

/** The identity plug-in, with what it returns checked. */
export function checkedIdentity(identity: Identity, issuer: string): Identity {
  const checked: Identity = {
    current: async (request) => person("identity.current", await identity.current(request), false),
    signInUrl(returnTo) {
      const url = identity.signInUrl(returnTo);
      // A path on the same host is allowed, for a Valet mounted inside the app that signs people in.
      if (typeof url !== "string" || !URL.canParse(url, issuer)) fail(`identity.signInUrl must return a URL. It returned ${describe(url)}.`);
      const resolved = new URL(url, issuer);
      if (resolved.protocol !== "https:" && resolved.protocol !== "http:") fail("identity.signInUrl must return an http or https URL.");
      return resolved.toString();
    },
  };
  if (identity.findByEmail && identity.create) {
    const { findByEmail, create } = identity;
    checked.findByEmail = async (email) => person("identity.findByEmail", await findByEmail.call(identity, email), false);
    checked.create = async (newPerson) => person("identity.create", await create.call(identity, newPerson), true)!;
  }
  return checked;
}

/** The credential function, with what it returns checked. The value itself is never put in a message. */
export function checkedCredential(credential: CredentialSource): CredentialSource {
  return async (request) => {
    const value: unknown = await credential(request);
    if (value === null || value === undefined) return null;
    if (typeof value !== "string" || value === "") {
      fail(`credential must return the credential as text, or null when there is none. It returned ${value === "" ? "empty text" : describe(value)}.`);
    }
    return value;
  };
}

/** The API key plug-in, with what it returns checked. The value itself is never put in a message. */
export function checkedApiKeys(apiKeys: ApiKeys): ApiKeys {
  return {
    scopes: [...apiKeys.scopes],
    ...(apiKeys.automatic === undefined ? {} : { automatic: apiKeys.automatic }),
    async hint(person) {
      const value: unknown = await apiKeys.hint?.(person);
      if (value === null || value === undefined) return null;
      if (typeof value !== "string" || value === "") fail(`apiKeys.hint must return text or null. It returned ${value === "" ? "empty text" : describe(value)}.`);
      // A whole key returned by mistake would be printed on the page.
      if (value.length > 8) fail("apiKeys.hint must return only the last few characters of the key, 8 at most.");
      return value;
    },
    connect: (approval) => apiKeys.connect(approval),
  };
}

/** The key check, with what it returns checked. Anything truthy would otherwise pass every key. */
export function checkedVerifyKey(verifyKey: KeyVerifier): KeyVerifier {
  return async (check) => {
    const value: unknown = await verifyKey(check);
    if (typeof value !== "boolean") fail(`verifyKey must return true or false. It returned ${describe(value)}.`);
    return value;
  };
}

/** The OpenAPI document, checked each time it is read, since a function may build it afresh. */
export function checkedOpenApi(openapi: OpenApiDocument | (() => Promise<OpenApiDocument>)): () => Promise<OpenApiDocument> {
  if (typeof openapi !== "function") return async () => openapi;
  return async () => {
    const document: unknown = await openapi();
    checkOpenApiDocument("openapi()", document);
    return document as OpenApiDocument;
  };
}

const MAX_FINGERPRINT_LENGTH = 256;
/** A key shorter than this can turn up in an honest hash by chance, so it is not looked for. */
const MIN_KEY_TO_LOOK_FOR = 8;

/** The fingerprint function, with what it returns checked. Its result is written to logs, so the
 *  key itself must never come back out of it. Neither value is put in a message. */
export function checkedKeyFingerprint(keyFingerprint: (key: string) => string | Promise<string>): (key: string) => Promise<string> {
  return async (key) => {
    const value: unknown = await keyFingerprint(key);
    if (typeof value !== "string" || value === "") {
      fail(`keyFingerprint must return text that is not empty. It returned ${value === "" ? "empty text" : describe(value)}.`);
    }
    if (value.length > MAX_FINGERPRINT_LENGTH) fail(`keyFingerprint must return ${MAX_FINGERPRINT_LENGTH} characters at most.`);
    // Returned as it came, or with something around it, the key would be in every log line.
    if (value === key || (key.length >= MIN_KEY_TO_LOOK_FOR && value.includes(key))) fail("keyFingerprint returned the key itself. Return a hash of it, best one keyed with a secret of yours.");
    return value;
  };
}
