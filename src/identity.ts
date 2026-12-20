/** The person approving a request. */
export interface Person {
  /** Stable ID for this person in the sign-in system. */
  id: string;
  email?: string;
  emailVerified?: boolean;
}

/** A person a trusted provider vouches for, who has no account yet. */
export interface NewPerson {
  /** Verified by the provider. Lower-cased. */
  email: string;
  name?: string;
  /** The provider that vouched, by the owner's own name for it, and its ID for the person. */
  provider: { issuer: string; name: string; subject: string };
}

/** Plug point: who is approving. */
export interface Identity {
  /** The person signed in on this request, or null. */
  current(request: Request): Promise<Person | null>;
  /** Where to send someone to sign in. They must come back to `returnTo`. */
  signInUrl(returnTo: string): string;
  /** Optional. The account that has this email, or null. Needed for `create` to be used. */
  findByEmail?(email: string): Promise<Person | null>;
  /** Optional. Create an account on a provider's word alone. It may be called twice for one email. */
  create?(person: NewPerson): Promise<Person>;
}
