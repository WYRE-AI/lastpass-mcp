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
