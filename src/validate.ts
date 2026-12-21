/** Refuse a configuration. Every message says which setting is wrong and what it should be. */
export function fail(message: string): never {
  throw new Error(`Valet: ${message}`);
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** How a wrong value is shown in a message: its type, never its content, which may be a secret. */
export function describe(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "a list";
  if (typeof value === "number" && !Number.isFinite(value)) return String(value);
  if (typeof value === "object") return "an object";
  return `a ${typeof value}`.replace("a undefined", "missing").replace("a object", "an object");
}

function distance(a: string, b: string): number {
  const row = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let previous = row[0]!;
    row[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const current = row[j]!;
      row[j] = Math.min(row[j]! + 1, row[j - 1]! + 1, previous + (a[i - 1] === b[j - 1] ? 0 : 1));
      previous = current;
    }
  }
  return row[b.length]!;
}

/** A plain object with no key outside `allowed`. A misspelled setting is an error, not a setting ignored. */
export function settingsOf(where: string, value: unknown, allowed: readonly string[]): Record<string, unknown> {
  if (!isRecord(value)) fail(`${where} must be an object. It was ${describe(value)}.`);
  for (const key of Object.keys(value)) {
    if (allowed.includes(key)) continue;
    const close = allowed.find((name) => distance(name.toLowerCase(), key.toLowerCase()) <= 2);
    fail(`${where}.${key} is not a setting.${close ? ` Did you mean ${close}?` : ""}`);
  }
  return value;
}

export function text(where: string, value: unknown): string {
  if (typeof value !== "string" || value.trim() === "") fail(`${where} must be text that is not empty. It was ${describe(value)}.`);
  return value;
}

export function optionalText(where: string, value: unknown): void {
  if (value !== undefined) text(where, value);
}

export function flag(where: string, value: unknown): void {
  // The text "false" is truthy. In a JSON file it is an easy mistake, and it would switch the setting on.
  if (value !== undefined && typeof value !== "boolean") fail(`${where} must be true or false. It was ${describe(value)}.`);
}

export function func(where: string, value: unknown): void {
  if (typeof value !== "function") fail(`${where} must be a function. It was ${describe(value)}.`);
}

export function optionalFunc(where: string, value: unknown): void {
  if (value !== undefined) func(where, value);
}

export function list(where: string, value: unknown): unknown[] {
  if (!Array.isArray(value)) fail(`${where} must be a list. It was ${describe(value)}.`);
  return value;
}

export function textList(where: string, value: unknown): string[] {
  return list(where, value).map((entry, index) => text(`${where}[${index}]`, entry));
}

export function wholeNumber(where: string, value: unknown, least = 1): void {
  if (typeof value !== "number" || !Number.isInteger(value) || value < least) {
    fail(`${where} must be a whole number of at least ${least}. It was ${typeof value === "number" ? value : describe(value)}.`);
  }
}

/** An object that has every one of these methods. Names the first one missing. */
export function methods(where: string, value: unknown, names: readonly string[], hint = ""): void {
  if (!isRecord(value)) fail(`${where} must be an object with these functions: ${names.join(", ")}. It was ${describe(value)}.`);
  for (const name of names) {
    if (typeof value[name] !== "function") fail(`${where}.${name} must be a function. It was ${describe(value[name])}.${hint}`);
  }
}

export function httpUrl(where: string, value: unknown): URL {
  const given = text(where, value);
  if (!URL.canParse(given)) fail(`${where} must be a full URL, such as https://api.example.com. It was not one.`);
  const url = new URL(given);
  if (url.protocol !== "https:" && url.protocol !== "http:") fail(`${where} must be an http or https URL.`);
  return url;
}
