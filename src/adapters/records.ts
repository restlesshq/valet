/** A record as JSON text. Dates are tagged, so they come back as dates. */
export function encode(record: unknown): string {
  return JSON.stringify(record, function (this: Record<string, unknown>, key, value) {
    const raw = this[key];
    return raw instanceof Date ? { $date: raw.toISOString() } : value;
  });
}

export function decode<T>(data: string): T {
  return JSON.parse(data, (_key, value) =>
    value && typeof value === "object" && typeof value.$date === "string" ? new Date(value.$date) : value,
  ) as T;
}
