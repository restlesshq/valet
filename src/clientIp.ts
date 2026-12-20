// The address an adapter saw the request come from. Kept beside the request, not in a header,
// so nothing a caller sends can be mistaken for it.
const addresses = new WeakMap<Request, string>();

/** For an adapter: record where this request came from. */
export function setClientIp(request: Request, address: string): void {
  addresses.set(request, address);
}

/** The caller's address, when the request came through one of the built-in adapters. */
export function adapterClientIp(request: Request): string | undefined {
  return addresses.get(request);
}
