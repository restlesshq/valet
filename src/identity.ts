/** The person approving a request. */
export interface Person {
  /** Stable ID for this person in the sign-in system. */
  id: string;
  email?: string;
  emailVerified?: boolean;
}

/** Plug point: who is approving. */
export interface Identity {
  /** The person signed in on this request, or null. */
  current(request: Request): Promise<Person | null>;
  /** Where to send someone to sign in. They must come back to `returnTo`. */
  signInUrl(returnTo: string): string;
}
