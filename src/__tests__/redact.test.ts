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
