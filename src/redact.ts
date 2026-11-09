/**
 * Output hygiene for anything returned to the model or written to logs.
 * Order matters: redact first, then truncate, so a secret straddling the
 * truncation boundary can never survive as a partial prefix.
 *
 * LastPass responses carry security-posture fields such as
 * `masterPasswordScore`, so key-name redaction is limited to exact credential
 * names; the key itself is caught by exact match (the key in use) and by
 * shape (any `lpkey_...` key, any `Api-Key`/`Bearer` header value).
 */

export const REDACTED = '[REDACTED]';

/** Normalized (lower-case, no `_`/`-`) key names whose string values are credentials. */
const SENSITIVE_KEYS = new Set([
  'apikey',
  'xlastpassapikey',
  'authorization',
  'password',
  'secret',
  'clientsecret',
  'provhash',
  'provisioninghash',
  // Not in today's payloads; defense in depth in case a future API version adds them.
  'token',
  'accesstoken',
  'refreshtoken',
  'idtoken',
  'scimtoken',
  'privatekey',
  'k1',
  'k2',
]);

function isSensitiveKey(key: string): boolean {
  return SENSITIVE_KEYS.has(key.toLowerCase().replace(/[_-]/g, ''));
}

/** Recursively replaces string values under credential-named keys. Returns a new value; the input is not mutated. */
export function redactValue(value: unknown, depth = 0): unknown {
  if (depth > 64) return REDACTED;
  if (Array.isArray(value)) return value.map((v) => redactValue(v, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
      out[key] = isSensitiveKey(key) && typeof v === 'string' && v.length > 0 ? REDACTED : redactValue(v, depth + 1);
    }
    return out;
  }
  return value;
}

/**
 * Linear-time patterns: each has a literal anchor followed by a single
 * repeat whose character class cannot also match the text that follows it,
 * so a failed attempt never rescans text another attempt already covered.
 * JWTs are handled by redactJwts below, not by a regex.
 */
const TEXT_PATTERNS: RegExp[] = [
  /lpkey_[A-Za-z0-9_-]{8,}/g,
  /\bApi-Key\s+[^\s"',;]+/gi,
  /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi,
];

const DOT = 0x2e;

/** Base64url characters plus ".": [A-Za-z0-9_.-]. */
function isTokenChar(c: number): boolean {
  return (c >= 0x61 && c <= 0x7a) || (c >= 0x41 && c <= 0x5a) || (c >= 0x30 && c <= 0x39) || c === 0x5f || c === 0x2d || c === DOT;
}

/** Index of the first "eyJ" inside text[from, to), or -1. Never looks past `to`. */
function findEyJ(text: string, from: number, to: number): number {
  for (let i = from; i + 3 <= to; i++) {
    if (text.charCodeAt(i) === 0x65 && text.charCodeAt(i + 1) === 0x79 && text.charCodeAt(i + 2) === 0x4a) return i;
  }
  return -1;
}

/**
 * Redacts JWT-shaped tokens: three consecutive dot-separated segments of
 * [A-Za-z0-9_-], each at least 8 characters, the first counted from an "eyJ"
 * (which may sit anywhere in its segment, so a token glued to other text
 * still matches; the text before its "eyJ" is kept).
 *
 * Every segment is tried as a header, and the union of all JWT-shaped
 * triples is redacted. So back-to-back tokens are fully covered even when
 * glued with no separator: in `h1.p1.s1h2.p2.s2` the segment `s1h2` both
 * ends the first token and starts the second.
 *
 * One forward pass, O(n): each maximal run of [A-Za-z0-9_.-] is scanned once
 * to record its segment bounds, then each segment is searched for "eyJ" once,
 * only within itself. The regex this replaces
 * (\beyJ[...]{8,}\.[...]{8,}\.[...]{8,}\b) retried from every "eyJ" of a long
 * run, which is quadratic on input such as "-eyJ" repeated.
 */
function redactJwts(text: string): string {
  const out: string[] = [];
  let copied = 0; // text[0, copied) is already in `out`
  let i = 0;
  while (i < text.length) {
    if (!isTokenChar(text.charCodeAt(i))) {
      i++;
      continue;
    }
    const starts: number[] = [];
    const ends: number[] = [];
    let start = i;
    for (; i < text.length && isTokenChar(text.charCodeAt(i)); i++) {
      if (text.charCodeAt(i) === DOT) {
        starts.push(start);
        ends.push(i);
        start = i + 1;
      }
    }
    starts.push(start);
    ends.push(i);

    let redactFrom = -1; // start of the redaction being extended, or -1 if none yet
    let redactTo = -1; // index of the last segment it covers
    for (let k = 0; k + 2 < starts.length; k++) {
      const at = findEyJ(text, starts[k], ends[k]);
      const isJwt = at >= 0 && ends[k] - at >= 11 && ends[k + 1] - starts[k + 1] >= 8 && ends[k + 2] - starts[k + 2] >= 8;
      if (!isJwt) continue;
      if (k > redactTo) {
        // Segment k is not covered yet: flush the previous redaction and start a new one at this "eyJ".
        if (redactFrom >= 0) {
          out.push(text.slice(copied, redactFrom), REDACTED);
          copied = ends[redactTo];
        }
        redactFrom = at;
      }
      redactTo = k + 2;
    }
    if (redactFrom >= 0) {
      out.push(text.slice(copied, redactFrom), REDACTED);
      copied = ends[redactTo];
    }
  }
  out.push(text.slice(copied));
  return out.join('');
}

/** Pattern-based redaction plus exact removal of any secrets known for this request. */
export function redactText(text: string, knownSecrets: readonly (string | undefined)[] = []): string {
  let out = text;
  for (const secret of knownSecrets) {
    if (secret && secret.length >= 4) out = out.split(secret).join(REDACTED);
  }
  for (const pattern of TEXT_PATTERNS) out = out.replace(pattern, REDACTED);
  return redactJwts(out);
}

export function truncate(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  const omitted = text.length - maxChars;
  return `${text.slice(0, maxChars)}\n\n[truncated: ${omitted} more characters omitted. Narrow the query with max_results, page_token, or filters.]`;
}

/** Serializes compactly and redacts, without truncating. */
export function serializeSafe(value: unknown, knownSecrets: readonly (string | undefined)[] = []): string {
  const text = typeof value === 'string' ? value : (JSON.stringify(redactValue(value)) ?? 'null');
  return redactText(text, knownSecrets);
}

/** Serializes, redacts, then truncates. */
export function renderSafe(value: unknown, maxChars: number, knownSecrets: readonly (string | undefined)[] = []): string {
  return truncate(serializeSafe(value, knownSecrets), maxChars);
}
