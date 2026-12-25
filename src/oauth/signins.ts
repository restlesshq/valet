import type { Context } from "../config.js";
import { base64url, randomBytes, sha256Hex } from "../encoding.js";
import type { Grant, RefreshToken } from "../storage.js";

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

/** One agent a person has connected: an approval that still stands. */
export interface SignIn {
  /** Names this sign-in for as long as it lasts. Pass it to `endSignIn`. */
  id: string;
  /** The agent's `client_id`: the URL of its metadata. */
  clientId: string;
  scopes: string[];
  /** The one resource the sign-in named. Absent when it covers every resource. */
  resource?: string;
  /** When it ends if the agent does not use it before then. Each use moves this on. */
  expiresAt: Date;
}

/** The person's refresh tokens that would still be honored, the newest of each sign-in. */
async function liveTokens(ctx: Context, personId: string): Promise<RefreshToken[]> {
  const latest = new Map<string, RefreshToken>();
  for (const token of await ctx.storage.grants.listRefreshTokens(personId)) {
    // Checked again here, whatever storage answered: this decides whose sign-in can be ended.
    if (token.person.id !== personId || token.expiresAt <= ctx.now()) continue;
    const seen = latest.get(token.family);
    if (!seen || seen.expiresAt < token.expiresAt) latest.set(token.family, token);
  }
  const live = await Promise.all(
    [...latest.values()].map(async (token) => (!(await isEnded(ctx, token.family)) && (await isCurrent(ctx, token)) ? token : null)),
  );
  return live.filter((token) => token !== null);
}

const personOnly = (personId: unknown, what: string): void => {
  // An ID that turned out to be undefined must not read as a person with nothing connected.
  if (typeof personId !== "string" || personId === "") throw new Error(`Valet: ${what} needs the ID of a person.`);
};

/** The sign-ins a person has approved (Poppy) that still work, in a steady order. */
export async function listSignIns(ctx: Context, personId: string): Promise<SignIn[]> {
  personOnly(personId, "signIns");
  const signIns = (await liveTokens(ctx, personId)).map((token) => ({
    id: token.family,
    clientId: token.clientId,
    scopes: token.scopes,
    ...(token.resource ? { resource: token.resource } : {}),
    expiresAt: token.expiresAt,
  }));
  return signIns.sort((a, b) => (a.clientId === b.clientId ? (a.id < b.id ? -1 : 1) : a.clientId < b.clientId ? -1 : 1));
}

/** End one of a person's sign-ins. False, and nothing ends, when it is not a live sign-in of theirs. */
export async function endSignInOf(ctx: Context, personId: string, signIn: string): Promise<boolean> {
  personOnly(personId, "endSignIn");
  if (typeof signIn !== "string" || signIn === "") throw new Error("Valet: endSignIn needs the ID of a sign-in.");
  // Found among the person's own, never looked up by its ID alone: an ID is not proof of whose it is.
  const token = (await liveTokens(ctx, personId)).find((candidate) => candidate.family === signIn);
  if (!token) return false;
  // Ended first. If the token then fails to go, it is refused all the same.
  await endSignIn(ctx, token.family);
  await ctx.storage.grants.takeRefreshToken(token.tokenHash);
  ctx.emit({ type: "signin.ended", clientId: token.clientId, personId });
  return true;
}
