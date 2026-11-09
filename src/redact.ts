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

const DOT = 0x2e;

/** [A-Za-z0-9] */
function isAlnum(c: number): boolean {
  return (c >= 0x61 && c <= 0x7a) || (c >= 0x41 && c <= 0x5a) || (c >= 0x30 && c <= 0x39);
}

/** Base64url: [A-Za-z0-9_-]. */
function isBase64Url(c: number): boolean {
  return isAlnum(c) || c === 0x5f || c === 0x2d;
}

/** Base64url characters plus ".": [A-Za-z0-9_.-]. */
function isTokenChar(c: number): boolean {
  return isBase64Url(c) || c === DOT;
}

/** Exactly the code units a JavaScript regex `\s` matches. */
function isSpace(c: number): boolean {
  return (
    (c >= 0x09 && c <= 0x0d) ||
    c === 0x20 ||
    c === 0xa0 ||
    c === 0x1680 ||
    (c >= 0x2000 && c <= 0x200a) ||
    c === 0x2028 ||
    c === 0x2029 ||
    c === 0x202f ||
    c === 0x205f ||
    c === 0x3000 ||
    c === 0xfeff
  );
}

/** Index just past the run of characters accepted by `ok` that starts at `i`. */
function skip(text: string, i: number, ok: (c: number) => boolean): number {
  while (i < text.length && ok(text.charCodeAt(i))) i++;
  return i;
}

/**
 * A secret shape: a literal anchor (a regex with no repeats, so it cannot
 * backtrack or overflow the regex stack) and a manual scan from the end of
 * the anchor that returns where the secret ends, or -1 if it is not one.
 *
 * The regexes these replace (e.g. /lpkey_[A-Za-z0-9_-]{8,}/g) were linear,
 * but V8 throws "RangeError: Maximum call stack size exceeded" from
 * String.replace once a single repeat runs past about 5.6M characters, so a
 * long enough tenant-controlled value broke redaction outright.
 */
interface SecretShape {
  anchor: RegExp;
  end: (text: string, i: number) => number;
}

const SECRET_SHAPES: SecretShape[] = [
  // lpkey_[A-Za-z0-9_-]{8,}
  {
    anchor: /lpkey_/g,
    end: (text, i) => {
      const end = skip(text, i, isBase64Url);
      return end - i >= 8 ? end : -1;
    },
  },
  // \bApi-Key\s+[^\s"',;]+   (case-insensitive)
  {
    anchor: /\bApi-Key/gi,
    end: (text, i) => {
      const value = skip(text, i, isSpace);
      const end = skip(text, value, (c) => !isSpace(c) && c !== 0x22 && c !== 0x27 && c !== 0x2c && c !== 0x3b);
      return value > i && end > value ? end : -1;
    },
  },
  // \bBearer\s+[A-Za-z0-9._~+/-]+=*   (case-insensitive)
  {
    anchor: /\bBearer/gi,
    end: (text, i) => {
      const value = skip(text, i, isSpace);
      const end = skip(text, value, (c) => isTokenChar(c) || c === 0x7e || c === 0x2b || c === 0x2f);
      return value > i && end > value ? skip(text, end, (c) => c === 0x3d) : -1;
    },
  },
];

/**
 * Same result as text.replace(<the shape's original regex>, REDACTED), in one
 * forward pass. A failed scan only covers characters that cannot contain the
 * next anchor (fewer than 8 key characters, or whitespace), so it is O(n).
 */
function redactShape(text: string, { anchor, end }: SecretShape): string {
  const out: string[] = [];
  let copied = 0;
  anchor.lastIndex = 0;
  for (let m = anchor.exec(text); m; m = anchor.exec(text)) {
    const stop = end(text, anchor.lastIndex);
    if (stop < 0) {
      anchor.lastIndex = m.index + 1;
      continue;
    }
    out.push(text.slice(copied, m.index), REDACTED);
    copied = anchor.lastIndex = stop;
  }
  out.push(text.slice(copied));
  return out.join('');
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
 * One forward pass, O(n) time and O(1) extra memory: segments are read one at
 * a time and only the last three are kept, and each segment is searched for
 * "eyJ" once, only within itself. The regex this replaces
 * (\beyJ[...]{8,}\.[...]{8,}\.[...]{8,}\b) retried from every "eyJ" of a long
 * run, which is quadratic on input such as "-eyJ" repeated.
 */
function redactJwts(text: string): string {
  const out: string[] = [];
  let copied = 0; // text[0, copied) is already in `out`
  let from = -1; // pending redaction text[from, to), or -1 if none
  let to = -1;
  const flush = () => {
    if (from < 0) return;
    out.push(text.slice(copied, from), REDACTED);
    copied = to;
  };

  // Bounds of the two segments before the current one in this run (-1 = none), and the current segment's start.
  let s1 = -1;
  let e1 = -1;
  let s2 = -1;
  let e2 = -1;
  let start = -1; // -1 = not inside a run of token characters
  for (let i = 0; i <= text.length; i++) {
    const c = i < text.length ? text.charCodeAt(i) : -1;
    const token = c >= 0 && isTokenChar(c);
    if (start < 0) {
      if (!token) continue;
      start = i;
      s1 = e1 = s2 = e2 = -1;
    }
    if (token && c !== DOT) continue;

    // Segment text[start, i) just ended. With the two before it, it may complete a JWT whose header is segment 1.
    if (s1 >= 0) {
      const at = findEyJ(text, s1, e1);
      if (at >= 0 && e1 - at >= 11 && e2 - s2 >= 8 && i - start >= 8) {
        // Segment 1 is not covered by the pending redaction: flush it and start a new one at this "eyJ".
        if (from < 0 || s1 > to) {
          flush();
          from = at;
        }
        to = i;
      }
    }
    s1 = s2;
    e1 = e2;
    s2 = start;
    e2 = i;
    start = c === DOT ? i + 1 : -1;
  }
  flush();
  out.push(text.slice(copied));
  return out.join('');
}

/** Pattern-based redaction plus exact removal of any secrets known for this request. */
export function redactText(text: string, knownSecrets: readonly (string | undefined)[] = []): string {
  let out = text;
  for (const secret of knownSecrets) {
    if (secret && secret.length >= 4) out = out.split(secret).join(REDACTED);
  }
  for (const shape of SECRET_SHAPES) out = redactShape(out, shape);
  return redactJwts(out);
}

export function truncate(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  const omitted = text.length - maxChars;
  return `${text.slice(0, maxChars)}\n\n[truncated: ${omitted} more characters omitted. Narrow the query with max_results, page_token, or filters.]`;
}

/** Serializes as compact JSON (a string too: quoted and escaped) and redacts that JSON, without truncating. */
export function serializeJson(value: unknown, knownSecrets: readonly (string | undefined)[] = []): string {
  return redactText(JSON.stringify(redactValue(value)) ?? 'null', knownSecrets);
}

/** Like serializeJson, but a string is redacted as-is rather than as JSON. */
export function serializeSafe(value: unknown, knownSecrets: readonly (string | undefined)[] = []): string {
  return typeof value === 'string' ? redactText(value, knownSecrets) : serializeJson(value, knownSecrets);
}

/** Serializes, redacts, then truncates. */
export function renderSafe(value: unknown, maxChars: number, knownSecrets: readonly (string | undefined)[] = []): string {
  return truncate(serializeSafe(value, knownSecrets), maxChars);
}
