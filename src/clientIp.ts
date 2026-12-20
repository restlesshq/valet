/** The header an adapter puts the caller's address in, after removing any the caller sent. */
export const CLIENT_IP_HEADER = "x-valet-client-ip";

/** For `clientIp` in the config, when Valet runs behind one of the built-in adapters. */
export function adapterClientIp(request: Request): string | undefined {
  return request.headers.get(CLIENT_IP_HEADER) ?? undefined;
}
