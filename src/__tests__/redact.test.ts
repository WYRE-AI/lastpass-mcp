import { Worker } from 'node:worker_threads';
import { describe, expect, it } from 'vitest';
import { maxUpstreamBytes } from '../config.js';
import { redactText, redactValue, REDACTED, renderSafe } from '../redact.js';
import { FAKE_API_KEY } from './helpers.js';

const FULL_KEY = 'lpkey_AAAAAAAAAAAA_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB';

describe('redaction', () => {
  it('removes known secrets, anything shaped like a full lpkey_ key, and Api-Key/Bearer header values', () => {
    expect(redactText(`a ${FAKE_API_KEY} b`, [FAKE_API_KEY])).toBe(`a ${REDACTED} b`);
    expect(redactText(`key ${FULL_KEY} end`)).toBe(`key ${REDACTED} end`);
    expect(redactText('Authorization: Api-Key some-opaque-value')).toBe(`Authorization: ${REDACTED}`);
    expect(redactText('Authorization: Bearer abc.def-ghi')).toBe(`Authorization: ${REDACTED}`);
  });

  it('keeps user security posture fields and IDs (report data, not secrets)', () => {
    const body = {
      id: 555,
      email: 'a@contoso.com',
      securityChallengeScore: 42.5,
      masterPasswordScore: 80,
      adminLevelId: 3,
      lastMasterPasswordChange: '2026-01-01T00:00:00Z',
      nextPageToken: 'tok',
    };
    expect(JSON.parse(renderSafe(body, 10_000))).toEqual(body);
  });

  it('redacts string values under credential-named keys', () => {
    expect(
      redactValue({ 'x-lastpass-api-key': 'k', authorization: 'Api-Key y', api_key: 'z', provhash: 'h', nested: [{ password: 'p' }] }),
    ).toEqual({
      'x-lastpass-api-key': REDACTED,
      authorization: REDACTED,
      api_key: REDACTED,
      provhash: REDACTED,
      nested: [{ password: REDACTED }],
    });
  });

  it('redacts token-type fields a future API version might add (defense in depth)', () => {
    const tokens = { token: 't', accessToken: 'a', refresh_token: 'r', scimToken: 's', privateKey: 'p', k1: 'x', k2: 'y' };
    const posture = { masterPasswordScore: 80, securityChallengeScore: 42.5, nextPageToken: 'tok' };
    expect(redactValue({ ...tokens, ...posture })).toEqual({
      ...Object.fromEntries(Object.keys(tokens).map((k) => [k, REDACTED])),
      ...posture,
    });
  });

  it('serializes tool output compactly (no pretty-print whitespace counted against the cap)', () => {
    expect(renderSafe({ items: [{ id: 1 }], nextPageToken: null }, 10_000)).toBe('{"items":[{"id":1}],"nextPageToken":null}');
  });

  it('caps upstream bodies at 4 MiB by default', () => {
    delete process.env.LASTPASS_MAX_UPSTREAM_BYTES;
    expect(maxUpstreamBytes()).toBe(4 * 1024 * 1024);
  });

  it('redacts before truncating so a key cannot survive as a prefix', () => {
    const out = renderSafe(`${'x'.repeat(10)}${FULL_KEY}`, 30);
    expect(out).not.toContain('lpkey_AAAA');
  });
});

/** A real-shaped HS256 JWT: header, payload and signature. */
const JWT = [
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
  'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkNvbnRvc28ifQ',
  'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
];
const TOKEN = JWT.join('.');
const JWT2 = [
  'eyJhbGciOiJSUzI1NiIsImtpZCI6IjEifQ',
  'eyJhdWQiOiJsYXN0cGFzcyIsImV4cCI6OTk5OX0',
  'MEUCIQDvQ8Y4n0_sig-part-two-AbCdEfGhIjKl',
];
const TOKEN2 = JWT2.join('.');
const leaks = (out: string) => [...JWT, ...JWT2].filter((part) => out.includes(part));

describe('JWT redaction', () => {
  it.each([
    ['alone', TOKEN, REDACTED],
    ['in a sentence', `auth failed for ${TOKEN}, retry`, `auth failed for ${REDACTED}, retry`],
    ['after a dash', `x-${TOKEN}`, `x-${REDACTED}`],
    ['after another dotted segment', `prefix.${TOKEN}`, `prefix.${REDACTED}`],
  ])('redacts a JWT %s', (_why, input, expected) => {
    expect(redactText(input)).toBe(expected);
  });

  it.each([
    ['joined by a dot', `${TOKEN}.${TOKEN2}`],
    ['glued with no separator', `${TOKEN}${TOKEN2}`],
    ['glued after word characters', `abc${TOKEN}${TOKEN2}`],
    ['separated by a space', `${TOKEN} ${TOKEN2}`],
  ])('fully redacts back-to-back JWTs %s', (_why, input) => {
    const out = redactText(input);
    expect(leaks(out)).toEqual([]);
    expect(out).toContain(REDACTED);
  });

  it('leaves ordinary text untouched', () => {
    const text = 'eyJ is a prefix; v1.2.3; a.b@contoso.com; 2026-11-09T10:00:00Z; eyJshort.abc.def; Bearer; Api-Key; lpkey_short';
    expect(redactText(text)).toBe(text);
  });
});

// LastPass fields such as a user's name or a company name are tenant-controlled and an upstream body can be
// up to 4 MiB, so one hostile value must not stall the shared event loop: redaction has to stay linear.
describe('redaction runs in linear time on hostile input', () => {
  const M = 1_000_000;
  const fill = (unit: string, n: number) => unit.repeat(Math.ceil(n / unit.length)).slice(0, n);
  /** Median wall time of three runs, in ms. */
  const time = (fn: () => unknown) => {
    const runs = [0, 1, 2].map(() => {
      const started = performance.now();
      fn();
      return performance.now() - started;
    });
    return runs.sort((a, b) => a - b)[1];
  };
  const expectLinear = (fn: (text: string) => unknown, make: (n: number) => string) => {
    const small = make(M);
    const big = make(4 * M);
    const t1 = time(() => fn(small));
    expect(t1, '1M chars').toBeLessThan(500);
    const t4 = time(() => fn(big));
    expect(t4, '4M chars').toBeLessThan(500);
    // Floor the 1M time at 1 ms so timer noise on a very fast run cannot fail the ratio.
    expect(t4 / Math.max(t1, 1), `4M/1M ratio (${t4.toFixed(1)}ms / ${t1.toFixed(1)}ms)`).toBeLessThan(8);
  };

  it.each([
    ['"-eyJ" repeated', (n: number) => fill('-eyJ', n)],
    ['"eyJ" repeated', (n: number) => fill('eyJ', n)],
    ['dotted JWT near-misses', (n: number) => fill('eyJabcdefgh.abc.', n)],
    ['chained JWT-shaped tokens', (n: number) => fill(`${TOKEN}.`, n)],
    ['glued JWT-shaped tokens', (n: number) => fill(TOKEN, n)],
    ['"lpkey_" near-misses', (n: number) => fill('lpkey_abc!', n)],
    ['"Bearer" near-misses', (n: number) => fill('Bearer \t!', n)],
    ['"Api-Key" near-misses', (n: number) => fill('Api-Key ,', n)],
    ['plain text', (n: number) => fill('x', n)],
  ])('redactText: %s', (_why, make) => {
    expectLinear((text) => redactText(text, [FAKE_API_KEY]), make);
  });

  it('renderSafe: an object with a hostile "-eyJ" field', () => {
    expectLinear((text) => renderSafe({ items: [{ id: 1, name: text }], nextPageToken: 'x' }, 60_000), (n) => fill('-eyJ', n));
  });

  it('chained tokens are each redacted', () => {
    expect(redactText(Array(1000).fill(TOKEN).join(' '))).toBe(Array(1000).fill(REDACTED).join(' '));
    expect(leaks(redactText(Array(1000).fill(TOKEN).join('')))).toEqual([]);
  });
});

// An upstream body can be 4 MiB and JSON escaping can grow a value several times over, so redaction must cope with
// tens of millions of characters. Two ways it used to fail: a regex repeat over a long run throws
// "RangeError: Maximum call stack size exceeded" from String.replace (lpkey_ at about 5.6M characters), and the JWT
// scanner kept two numbers per "."-separated segment, so a long run of dots ran the process out of heap.
describe('redaction of 32M-character hostile values', () => {
  const N = 32_000_000;
  const WORKER = `
    const { parentPort, workerData: { url, prefix, unit, n } } = require('node:worker_threads');
    import(url).then(({ redactText }) => {
      const text = prefix + unit.repeat(Math.ceil(n / unit.length)).slice(0, n);
      parentPort.postMessage(redactText(text).length);
    });`;
  /** Redacts `prefix` + `unit` repeated to N characters in a worker capped at a 128 MB heap: the output length, or the error. */
  const redactInWorker = (prefix: string, unit: string) =>
    new Promise<number | string>((resolve) => {
      const url = new URL('../redact.ts', import.meta.url).href;
      const worker = new Worker(WORKER, { eval: true, workerData: { url, prefix, unit, n: N }, resourceLimits: { maxOldGenerationSizeMb: 128 } });
      worker.once('message', resolve);
      worker.once('error', (error) => resolve(`${error.name}: ${error.message}`));
    });

  it.each([
    ['"lpkey_" then key characters', 'lpkey_', 'a', REDACTED.length],
    ['"lpkey_" repeated', '', 'lpkey_', REDACTED.length],
    ['"Api-Key" then a value', 'Api-Key ', 'a', REDACTED.length],
    ['"Api-Key" then whitespace', 'Api-Key', ' ', 7 + N],
    ['"Bearer" then a token', 'Bearer ', 'a', REDACTED.length],
    ['"Bearer" then padding', 'Bearer a', '=', REDACTED.length],
    ['"Bearer" then whitespace', 'Bearer', '\t', 6 + N],
    ['dots', '', '.', N],
    ['one-character segments', '', 'a.', N],
    ['"-eyJ" repeated', '', '-eyJ', N],
    ['dot-chained JWTs', '', `${TOKEN}.`, undefined],
  ])('%s', async (_why, prefix, unit, expectedLength) => {
    const result = await redactInWorker(prefix, unit);
    expect(typeof result, String(result)).toBe('number');
    if (expectedLength !== undefined) expect(result).toBe(expectedLength);
  }, 60_000);
});

/** Redaction as it was on main before the linear rewrite: the coverage baseline. Fine on the short inputs used here. */
const MAIN_PATTERNS = [
  /lpkey_[A-Za-z0-9_-]{8,}/g,
  /\bApi-Key\s+[^\s"',;]+/gi,
  /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
];
const mainRedact = (text: string) => MAIN_PATTERNS.reduce((out, pattern) => out.replace(pattern, REDACTED), text);

describe('redaction covers everything main redacted', () => {
  /** Deterministic PRNG (mulberry32), so a failure reproduces. */
  const rng = (seed: number) => () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-';
  const FRAGMENTS = [
    'lpkey_', 'Api-Key', 'aPI-kEY', 'Bearer', 'BEARER', 'eyJ', '.', '..', '-', '_', '=', '==', '~', '+', '/',
    ' ', '\t', '\n', ' ', ' ', '　', '﻿', '​', '"', "'", ',', ';', ':', '[', ']', '{', '}', 'x', 'é',
  ];
  /** Random text built from secret-shaped fragments and random base64url "markers" of 1 to 14 characters. */
  const corpus = (seed: number, count: number) => {
    const random = rng(seed);
    const pick = (n: number) => Math.floor(random() * n);
    return Array.from({ length: count }, () => {
      const markers: string[] = [];
      let text = '';
      for (let parts = 1 + pick(24); parts > 0; parts--) {
        if (random() < 0.35) {
          const marker = Array.from({ length: 1 + pick(14) }, () => B64URL[pick(B64URL.length)]).join('');
          markers.push(marker);
          text += marker;
        } else {
          text += FRAGMENTS[pick(FRAGMENTS.length)];
        }
      }
      return { text, markers };
    });
  };
  /** Every 6-character piece of a marker that main removed but redactText leaves in place. */
  const leakedPieces = (text: string, markers: string[]) => {
    const ours = redactText(text);
    const main = mainRedact(text);
    return markers.flatMap((m) =>
      Array.from({ length: Math.max(0, m.length - 5) }, (_, i) => m.slice(i, i + 6)).filter((piece) => !main.includes(piece) && ours.includes(piece)),
    );
  };

  it('gives exactly main\'s output for text with no "eyJ" (lpkey_, Api-Key and Bearer are unchanged)', () => {
    const differ = corpus(1, 20_000)
      .map(({ text }) => text)
      .filter((text) => !text.includes('eyJ') && redactText(text) !== mainRedact(text));
    expect(differ.slice(0, 3)).toEqual([]);
  });

  it('treats every UTF-16 code unit as whitespace exactly when a regex \\s does', () => {
    const differ: number[] = [];
    for (let c = 0; c <= 0xffff; c++) {
      const ch = String.fromCharCode(c);
      const text = `Api-Key${ch}v1${ch}x Bearer${ch}t0k=${ch}y lpkey_abcdefgh${ch}`;
      if (redactText(text) !== mainRedact(text)) differ.push(c);
    }
    expect(differ.map((c) => c.toString(16))).toEqual([]);
  });

  it('never leaves in place a piece of a secret that main removed (random corpus)', () => {
    const leaks = corpus(2, 20_000).filter(({ text, markers }) => leakedPieces(text, markers).length > 0);
    expect(leaks.slice(0, 3)).toEqual([]);
  });

  const LONG_KEY = `lpkey_${'Ab0_-'.repeat(2000)}`;
  it.each([
    ['a full lpkey_ key', `key=${FULL_KEY};`, [FULL_KEY.slice(6)]],
    ['a long lpkey_ key', `x ${LONG_KEY} y`, [LONG_KEY.slice(6)]],
    ['an Api-Key header', 'Authorization: Api-Key s3cr3tV4lue, next', ['s3cr3tV4lue']],
    ['a Bearer header', 'Authorization: Bearer abc.def-ghi~jk+l/m==', ['abc.def-ghi']],
    ['a JWT', TOKEN, JWT],
    ['a word-prefixed JWT', `tokenXYZ${TOKEN}`, JWT],
    ['JWTs glued x3', `${TOKEN}${TOKEN2}${TOKEN}`, [...JWT, ...JWT2]],
    ['JWTs joined by dots', `${TOKEN}.${TOKEN2}.${TOKEN}`, [...JWT, ...JWT2]],
    ['JWTs joined by "-" and "_"', `${TOKEN}-${TOKEN2}_${TOKEN}`, [...JWT, ...JWT2]],
    ['a JWT inside JSON', JSON.stringify({ id: 1, note: `jwt ${TOKEN} end` }), JWT],
    ['a JWT in a URL parameter', `https://h.example/cb?id_token=${TOKEN}&state=1`, JWT],
    ['a Bearer JWT', `Authorization: Bearer ${TOKEN}`, JWT],
  ])('redacts %s at least as fully as main', (_why, text, secrets) => {
    expect(leakedPieces(text, secrets)).toEqual([]);
    const out = redactText(text);
    expect(secrets.filter((s) => out.includes(s))).toEqual([]);
  });
});
