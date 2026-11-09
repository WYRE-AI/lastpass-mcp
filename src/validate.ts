import { ArgumentError } from './types.js';

/** Every LastPass path ID is an int64 in the OpenAPI spec: 1-19 decimal digits. */
export const ID_PATTERN = '^[0-9]{1,19}$';
const ID_RE = new RegExp(ID_PATTERN);

/**
 * Returns one URL path segment for a LastPass ID, percent-encoded. Accepts a
 * non-negative safe integer or a string of decimal digits (surrounding
 * whitespace trimmed). Everything else is rejected, which rules out `.`,
 * `..`, `/`, `\`, percent-encoded separators, query/fragment characters, and
 * control characters. The URL is also checked against the expected path after
 * it is built (client.ts).
 */
export function pathSegment(value: unknown, key: string): string {
  const invalid = () => new ArgumentError(`Invalid "${key}": must be a numeric LastPass ID (1-19 digits).`);
  let s: string;
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) throw invalid();
    s = String(value);
  } else if (typeof value === 'string') {
    s = value.trim();
  } else {
    throw new ArgumentError(`"${key}" is required and must be a numeric LastPass ID.`);
  }
  if (!ID_RE.test(s)) throw invalid();
  return encodeURIComponent(s);
}
