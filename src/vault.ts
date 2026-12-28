import type { ApiKeys, ApprovedAgent, Context } from "./config.js";
import type { Person } from "./identity.js";
import { overLimit } from "./limit.js";
import { escapeHtml, keyField } from "./page.js";

/** A pasted "Bearer xyz" is stored as "xyz", so the scheme word is never doubled. */
function clean(key: string): string {
  return key.trim().replace(/^Bearer\s+/i, "");
}

/** A key goes out in a header, so it must be printable ASCII. A stray ellipsis or line break is not. */
export function isSendable(key: string): boolean {
  return key.length <= 4096 && /^[\x20-\x7E]+$/.test(key);
}

/** What a key is locked to. A key locked for one person at one issuer opens for nobody else. */
function lockedTo(ctx: Pick<Context, "issuer">, owner: string): string {
  return `${ctx.issuer}\n${owner}`;
}

/** A key that travels with the agent's own tokens, locked so that only Valet can open it. */
export interface CarriedKey {
  sealed: string;
  /** The last few characters, so the person can tell which key a browser remembers. */
  hint: string;
}

/** Lock a pasted key for the agent to carry. Nothing is kept on this side. */
export async function carryKey(ctx: Context, owner: string, key: string): Promise<CarriedKey> {
  const value = clean(key);
  return { sealed: await ctx.keys.seal(value, lockedTo(ctx, owner)), hint: value.slice(-4) };
}

/** Open a key an agent carried in. Null when it does not open for this person. */
export async function openCarriedKey(ctx: Context, owner: string, sealed: string): Promise<string | null> {
  try {
    return await ctx.keys.open(sealed, lockedTo(ctx, owner));
  } catch (error) {
    // The caller only learns that no credential is connected. The owner needs the real reason,
    // which may be an outage or a missing permission and not a tampered value.
    ctx.onError(error);
    return null;
  }
}

const KEY_CHECK_SECONDS = 10;

/** Ask the owner whether a pasted key works, when they gave a way to ask. The key goes nowhere else. */
export async function verifyPastedKey(
  ctx: Context,
  person: Person,
  key: string,
  request: Request,
): Promise<"ok" | "rejected" | "unchecked" | "limited"> {
  if (!ctx.verifyKey) return "ok";
  // Each check is a call to the owner's API with a key somebody typed. Unlimited, the page would
  // let anyone try keys against that API from Valet's address.
  // The total is what holds when the caller's address cannot be seen, so there is no per-address count.
  const { keyChecksPerMinutePerIp: perIp, keyChecksPerMinute: total } = ctx.limits;
  if (await overLimit(ctx, request, "key-check", { windowSeconds: 60, perIp, total })) return "limited";
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    // A check that never answers would hold the person's page, and a connection, for good.
    const late = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => reject(new Error(`Valet: verifyKey did not answer within ${KEY_CHECK_SECONDS} seconds.`)), KEY_CHECK_SECONDS * 1000);
    });
    return (await Promise.race([ctx.verifyKey({ person, key: clean(key), request }), late])) ? "ok" : "rejected";
  } catch (error) {
    // An outage is not a wrong key. The person is not told to paste another, and the owner gets the reason.
    ctx.onError(error);
    return "unchecked";
  } finally {
    clearTimeout(timer);
  }
}

/** True when each person supplies their own key, which is the case unless the owner supplies one. */
export function usesPastedKeys(ctx: Pick<Context, "upstream" | "credential" | "passThrough">): boolean {
  // A key that is passed through is the caller's, sent with each call. Nobody pastes one to keep.
  return ctx.upstream !== null && ctx.credential === null && ctx.passThrough === null;
}

/** Encrypt a person's API key and keep it. The owner ID is bound in, so a row cannot be moved. */
export async function storeKey(ctx: Context, owner: string, key: string): Promise<void> {
  const value = clean(key);
  await ctx.storage.credentials.save({
    issuer: ctx.issuer,
    owner,
    sealed: await ctx.keys.seal(value, lockedTo(ctx, owner)),
    hint: value.slice(-4),
    updatedAt: ctx.now(),
  });
}

/** The person's key, or null when none is stored or the stored one cannot be opened. */
export async function loadKey(ctx: Context, owner: string): Promise<string | null> {
  const stored = await ctx.storage.credentials.find(owner);
  if (!stored) return null;
  try {
    return await ctx.keys.open(stored.sealed, lockedTo(ctx, owner));
  } catch (error) {
    // A row that will not open is treated as no key. The caller never sees why.
    ctx.onError(error);
    return null;
  }
}

/** The last characters of the stored key, for "already connected" on a consent page. */
export async function keyHint(ctx: Context, owner: string): Promise<string | null> {
  return (await ctx.storage.credentials.find(owner))?.hint ?? null;
}

/** The key section of an approval page for these scopes, or "" when no key is involved. */
export async function keySection(ctx: Context, person: Person, scopes: string[]): Promise<string> {
  if (usesPastedKeys(ctx)) return keyField(ctx.name, await keyHint(ctx, person.id), "stored");
  const { apiKeys } = ctx;
  if (!apiKeys || !scopes.some((name) => apiKeys.scopes.includes(name))) return "";
  if (apiKeys.automatic) return `<p class="muted">${escapeHtml(apiKeys.automatic)}</p>`;
  let hint: string | null = null;
  try {
    hint = await apiKeys.hint!(person);
  } catch (error) {
    // Not worth refusing the page for. The field is shown as if nothing were connected.
    ctx.onError(error);
  }
  return keyField(ctx.name, hint, "optional");
}

/** On approval: hand a pasted key to the owner, or let the owner find one, if a permission that uses it was allowed. */
async function connectOwnersKey(ctx: Context, apiKeys: ApiKeys, approval: Approval): Promise<"ok" | "invalid" | KeyRefusal> {
  const { person, scopes, request, agent } = approval;
  if (!scopes.some((name) => apiKeys.scopes.includes(name))) return "ok";
  const pasted = apiKeys.automatic ? "" : (approval.pasted ?? "").trim();
  if (!pasted && !apiKeys.automatic) return "ok";
  if (pasted && !isSendable(pasted)) return "invalid";
  if (pasted) {
    const verified = await verifyPastedKey(ctx, person, pasted, request);
    if (verified !== "ok") return verified;
  }
  try {
    await apiKeys.connect({ person, key: pasted ? clean(pasted) : null, request, scopes: [...scopes], agent });
    return "ok";
  } catch (error) {
    ctx.onError(error);
    return "failed";
  }
}

/** True when a key was pasted into a field that was offered, and nothing the person allowed uses it.
 *  It would be handed to nobody, and the page would still say the agent was connected. */
export function keyGoesUnused(ctx: Pick<Context, "apiKeys">, pasted: string, offered: string[], allowed: string[]): boolean {
  const { apiKeys } = ctx;
  if (!apiKeys || apiKeys.automatic || pasted.trim() === "") return false;
  const uses = (names: string[]) => names.some((name) => apiKeys.scopes.includes(name));
  return uses(offered) && !uses(allowed);
}

/** Why a sendable key was not kept: the owner's check said no, could not be asked, or keeping it failed. */
type KeyRefusal = "rejected" | "unchecked" | "limited" | "failed";

export interface Approval {
  person: Person;
  pasted: string | null;
  /** What the person allowed, not what the agent asked for. */
  scopes: string[];
  request: Request;
  agent: ApprovedAgent;
}

/** On approval: keep a pasted key, or make sure one is already there. Nothing to do when the owner supplies it. */
export async function connectKey(
  ctx: Context,
  approval: Approval,
): Promise<"ok" | "missing" | "invalid" | KeyRefusal> {
  if (ctx.apiKeys) return connectOwnersKey(ctx, ctx.apiKeys, approval);
  if (!usesPastedKeys(ctx)) return "ok";
  const owner = approval.person.id;
  const key = (approval.pasted ?? "").trim();
  if (!key) return (await keyHint(ctx, owner)) ? "ok" : "missing";
  if (!isSendable(key)) return "invalid";
  // Checked before it is stored, so a key that does not work never replaces one that does.
  const verified = await verifyPastedKey(ctx, approval.person, key, approval.request);
  if (verified !== "ok") return verified;
  try {
    await storeKey(ctx, owner, key);
    return "ok";
  } catch (error) {
    ctx.onError(error);
    return "failed";
  }
}

export const KEY_MISSING = "Paste your API key to continue.";
export const KEY_INVALID = "That does not look like an API key. Copy it again, with nothing before or after it.";
export const KEY_UNUSED = "You pasted an API key, but allowed nothing that uses it. Allow something that uses the key, or clear the field.";
export const KEY_REJECTED = "That API key did not work. Check that it is the right key and still active, then paste it again.";
export const KEY_CHECKS_LIMITED = "Too many API keys have been tried from here. Wait a minute, then try again.";
export const KEY_NOT_CHECKED = "Your API key could not be checked, so nothing was approved. Try again.";
export const KEY_NOT_CONNECTED = "Your API key could not be connected, so nothing was approved. Try again.";
export const KEY_NOT_STORED = "Your API key could not be protected, so nothing was approved. Try again.";
