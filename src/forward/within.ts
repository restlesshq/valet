/** How long a function of the owner's may take while a caller waits on it. */
export const HOOK_SECONDS = 5;

/** The result of something the owner's code is doing, or a failure once it has taken too long.
 *  A call is never left waiting on a function that does not answer. */
export async function within<T>(work: T | Promise<T>, what: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`Valet: ${what} did not answer within ${HOOK_SECONDS} seconds.`)), HOOK_SECONDS * 1000);
  });
  try {
    return await Promise.race([work, late]);
  } finally {
    clearTimeout(timer);
  }
}
