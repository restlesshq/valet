import type { Context } from "../config.js";
import { base64url, randomBytes, sha256Hex } from "../encoding.js";
import type { Grant } from "../storage.js";

// A sign-in is one approval on the consent page, and everything descended from it: the code,
// each refresh token in turn, and the passes. They share a family ID, so all can be ended at once.
const TEN_YEARS_SECONDS = 10 * 365 * 24 * 3600;

const later = (ctx: Context, seconds: number) => new Date(ctx.now().getTime() + seconds * 1000);

export function newFamily(): string {
  return base64url(randomBytes(12));
}

/** A code or refresh token: its family, a secret, and the locked key the agent carries, if any. */
export function newSecret(family: string, carried?: string): string {
  return `${family}~${base64url(randomBytes(32))}${carried ? `.${carried}` : ""}`;
}

export function familyOf(secret: string): string | null {
  const end = secret.indexOf("~");
  return end > 0 ? secret.slice(0, end) : null;
}

/** The locked key an agent carries after the first "." of its code or refresh token, if any. */
export function carriedIn(secret: string): string | undefined {
  const dot = secret.indexOf(".");
  return dot === -1 ? undefined : secret.slice(dot + 1);
}

/** False once the person or the agent behind a pass has been signed out everywhere. */
export async function isCurrentPass(ctx: Context, personId: string, clientId: string, generation: Grant["generation"]): Promise<boolean> {
  const now = await currentGeneration(ctx, personId, clientId);
  return now.person === generation.person && now.client === generation.client;
}

/** End a sign-in. Its refresh tokens stop working, and so do the passes already issued from it. */
export async function endSignIn(ctx: Context, family: string): Promise<void> {
  await ctx.storage.counters.increment(`signin-ended:${family}`, later(ctx, ctx.lifetimes.refreshTokenSeconds));
}

export async function isEnded(ctx: Context, family: string): Promise<boolean> {
  return (await ctx.storage.counters.read(`signin-ended:${family}`)) > 0;
}

/** Remember that a code or refresh token was redeemed, so a second use of it can be told from a guess. */
export async function markUsed(ctx: Context, hash: string): Promise<void> {
  await ctx.storage.counters.increment(`signin-used:${hash}`, later(ctx, ctx.lifetimes.refreshTokenSeconds));
}

/** A redeemed secret has come back: someone else holds a copy. The whole sign-in ends. */
export async function endIfReused(ctx: Context, secret: string, hash: string): Promise<boolean> {
  const family = familyOf(secret);
  if (!family || (await ctx.storage.counters.read(`signin-used:${hash}`)) === 0) return false;
  await endSignIn(ctx, family);
  return true;
}

const personKey = async (id: string) => `signin-generation:person:${await sha256Hex(id)}`;
const clientKey = async (id: string) => `signin-generation:client:${await sha256Hex(id)}`;

/** How many times this person has been signed out of everything. */
export async function personGeneration(ctx: Context, personId: string): Promise<number> {
  return ctx.storage.counters.read(await personKey(personId));
}

/** The generation a new sign-in for this person and agent belongs to. */
export async function currentGeneration(ctx: Context, personId: string, clientId: string): Promise<Grant["generation"]> {
  const [person, client] = await Promise.all([
    ctx.storage.counters.read(await personKey(personId)),
    ctx.storage.counters.read(await clientKey(clientId)),
  ]);
  return { person, client };
}

/** False once the person or the agent has been signed out everywhere since this grant was made. */
export function isCurrent(ctx: Context, grant: Grant): Promise<boolean> {
  return isCurrentPass(ctx, grant.person.id, grant.clientId, grant.generation);
}

/** Sign a person, or an agent, out of every sign-in at once. Raising the generation strands them all. */
export async function signOutEverywhere(ctx: Context, who: { person?: string; client?: string }): Promise<void> {
  // Called with an ID that turned out to be undefined, this would do nothing and look like it worked.
  const named = [who.person, who.client].filter((id) => id !== undefined);
  if (named.length === 0 || named.some((id) => typeof id !== "string" || id === "")) {
    throw new Error("Valet: signOut needs the ID of a person or of an agent.");
  }
  const until = later(ctx, TEN_YEARS_SECONDS);
  if (who.person !== undefined) await ctx.storage.counters.increment(await personKey(who.person), until);
  if (who.client !== undefined) await ctx.storage.counters.increment(await clientKey(who.client), until);
}
