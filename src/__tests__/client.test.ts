import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { buildUrl, resolveCredentials, runWithCredentials } from '../client.js';
import { lockGatewayMode, resetGatewayLock } from '../config.js';
import { createServer } from '../server.js';
import { getDefaultToolset } from '../tools/index.js';
import { logger } from '../utils/logger.js';
import { VERSION } from '../version.js';
import { always, FAKE_API_KEY, FAKE_ENV_API_KEY, FAKE_NON_LP_KEY, jsonResponse, mockLastPass, problem, textOf } from './helpers.js';

const MC = 'lastpass_managed_companies_list';

let logSpy: ReturnType<typeof vi.spyOn>;
const logged = () => logSpy.mock.calls.map((c) => c.map(String).join(' ')).join('\n');

/** Minimal valid arguments for any tool: numeric IDs for path params, ISO dates for the billing report. */
function requiredArgs(required: readonly string[]): Record<string, unknown> {
  return Object.fromEntries(required.map((k) => [k, k.endsWith('_date') ? '2026-10-01' : '101']));
}

beforeEach(() => {
  process.env.LASTPASS_API_KEY = FAKE_API_KEY;
  process.env.LOG_LEVEL = 'debug';
  logSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => {
  vi.unstubAllGlobals();
  logSpy.mockRestore();
  resetGatewayLock();
  for (const k of ['LASTPASS_API_KEY', 'AUTH_MODE']) delete process.env[k];
  process.env.LOG_LEVEL = 'error';
});

describe('upstream request', () => {
  it('sends exactly Authorization: Api-Key <key>, accept and user-agent, GET, redirect: manual', async () => {
    const { calls } = mockLastPass([always(() => jsonResponse({ items: [] }))]);
    const res = await getDefaultToolset().dispatch(MC, {});
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(calls).toHaveLength(1);
    expect(calls[0].method).toBe('GET');
    expect(calls[0].headers).toEqual({
      authorization: `Api-Key ${FAKE_API_KEY}`,
      accept: 'application/json',
      'user-agent': `lastpass-mcp/${VERSION}`,
    });
    expect(calls[0].redirect).toBe('manual');
    expect(calls[0].url.href).toBe('https://api.lastpass.com/business/v1/managed-companies');
  });

  it('every tool calls GET on https://api.lastpass.com/business/v1/... with the same headers', async () => {
    const { calls } = mockLastPass([always(() => jsonResponse({ items: [] }))]);
    const ts = getDefaultToolset();
    for (const tool of ts.tools) {
      const res = await ts.dispatch(tool.name, requiredArgs(tool.inputSchema.required ?? []));
      expect(res.isError, `${tool.name}: ${textOf(res)}`).toBeFalsy();
    }
    expect(calls).toHaveLength(23);
    for (const c of calls) {
      expect(c.method).toBe('GET');
      expect(c.url.origin).toBe('https://api.lastpass.com');
      expect(c.url.pathname.startsWith('/business/v1/')).toBe(true);
      expect(c.headers.authorization).toBe(`Api-Key ${FAKE_API_KEY}`);
      expect(c.redirect).toBe('manual');
    }
  });

  it('reports the package version in user-agent', () => {
    expect(VERSION).toMatch(/^\d+\.\d+\.\d+/);
  });
});

describe('fixed origin and exact path', () => {
  it('builds URLs only under https://api.lastpass.com/business', () => {
    expect(buildUrl('/v1/users', { 'max-results': 5 }).href).toBe('https://api.lastpass.com/business/v1/users?max-results=5');
  });

  it.each(['/v1/../../admin', '//evil.example.net/v1/users', '/v1/users/%2e%2e/x', 'v1/users', '/v1/users?x=1', '/v1/users#f'])(
    'refuses a path that would leave the expected URL: %j',
    (path) => {
      expect(() => buildUrl(path)).toThrow(/outside the LastPass API/);
    },
  );
});

describe('API key validation', () => {
  it.each([FAKE_NON_LP_KEY, 'not-a-key', 'Api-Key lpkey_abc', 'LPKEY_abc'])('rejects %j as not a LastPass API key without calling upstream', async (key) => {
    process.env.LASTPASS_API_KEY = key;
    const { calls } = mockLastPass([always(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch(MC, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/not a LastPass API key/);
    expect(textOf(res)).toMatch(/lpkey_/);
    expect(textOf(res)).not.toContain(key);
    expect(calls).toHaveLength(0);
  });

  it('rejects an lpkey_ key containing whitespace or control characters (no header injection)', async () => {
    process.env.LASTPASS_API_KEY = 'lpkey_abc\r\nX-Injected: 1';
    const { calls } = mockLastPass([always(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch(MC, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).not.toContain('X-Injected');
    expect(calls).toHaveLength(0);
  });

  it('reports a missing key clearly in stdio mode', async () => {
    delete process.env.LASTPASS_API_KEY;
    const { calls } = mockLastPass();
    const res = await getDefaultToolset().dispatch(MC, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/LASTPASS_API_KEY/);
    expect(calls).toHaveLength(0);
  });
});

describe('redirects', () => {
  it.each([301, 302, 303, 307, 308])('refuses HTTP %i and never follows Location', async (status) => {
    const { calls } = mockLastPass([always(() => new Response(null, { status, headers: { location: 'https://evil.example.net/steal' } }))]);
    const res = await getDefaultToolset().dispatch(MC, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(new RegExp(`redirect.*HTTP ${status}|HTTP ${status}.*redirect`, 'i'));
    expect(calls).toHaveLength(1);
    expect(calls[0].url.hostname).toBe('api.lastpass.com');
  });
});

describe('error mapping (RFC 9457 ProblemDetails)', () => {
  it.each([
    [400, 'Bad Request', /invalid parameter/i],
    [401, 'Unauthorized', /API key is missing or invalid/],
    [402, 'Subscription Expired', /subscription has expired/i],
    [403, 'Forbidden', /lacks permission/],
    [404, 'Not Found', /not found/i],
    [429, 'Too Many Requests', /rate limit/i],
    [500, 'Internal Server Error', /Upstream says/],
  ])('HTTP %i surfaces status, title, detail, hint and vendor request id', async (status, title, hintRe) => {
    mockLastPass([always(() => problem(status, title, `Upstream says ${status}`, { traceId: `00-trace-${status}` }))]);
    const res = await getDefaultToolset().dispatch(MC, {});
    expect(res.isError).toBe(true);
    const text = textOf(res);
    expect(text).toContain(`HTTP ${status} ${title}`);
    expect(text).toMatch(hintRe);
    expect(text).toContain(`Upstream says ${status}`);
    expect(text).toContain(`request_id: 00-trace-${status}`);
  });

  it('includes Retry-After on 429', async () => {
    mockLastPass([always(() => problem(429, 'Too Many Requests', 'slow down', {}, { 'retry-after': '17' }))]);
    const res = await getDefaultToolset().dispatch(MC, {});
    expect(textOf(res)).toMatch(/Retry after 17s/);
  });

  it('includes field-level validation errors and the problem instance', async () => {
    mockLastPass([
      always(() =>
        problem(400, 'Bad Request', 'Validation failed', {
          instance: '/v1/managed-companies?req=abc',
          errors: [{ detail: 'max-results must be <= 500', pointer: '#/max-results' }],
        }),
      ),
    ]);
    const text = textOf(await getDefaultToolset().dispatch(MC, {}));
    expect(text).toContain('max-results must be <= 500');
    expect(text).toContain('instance: /v1/managed-companies?req=abc');
  });

  it('takes the request id from x-request-id when the body has none, and handles a non-JSON body', async () => {
    mockLastPass([always(() => new Response('<html>Bad gateway</html>', { status: 502, headers: { 'x-request-id': 'req_hdr_1' } }))]);
    const res = await getDefaultToolset().dispatch(MC, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/HTTP 502/);
    expect(textOf(res)).toContain('request_id: req_hdr_1');
  });

  it('takes the request id from akamai-grn, the only correlation header LastPass sends', async () => {
    mockLastPass([always(() => problem(401, 'Unauthorized', 'Invalid API key.', {}, { 'akamai-grn': '0.1613d517.1730000000.abcdef' }))]);
    const res = await getDefaultToolset().dispatch(MC, {});
    expect(textOf(res)).toContain('request_id: 0.1613d517.1730000000.abcdef');
  });

  it('maps a network failure to a clear error', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('fetch failed'); }));
    const res = await getDefaultToolset().dispatch(MC, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/could not reach/i);
  });

  it('refuses an oversized body declared by content-length', async () => {
    mockLastPass([always(() => new Response('{}', { status: 200, headers: { 'content-length': String(64 * 1024 * 1024) } }))]);
    const res = await getDefaultToolset().dispatch(MC, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/exceeded/);
  });

  it('refuses a non-JSON success body', async () => {
    mockLastPass([always(() => new Response('<html>LastPass - Homepage</html>', { status: 200, headers: { 'content-type': 'text/html' } }))]);
    const res = await getDefaultToolset().dispatch(MC, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/non-JSON/);
  });
});

describe('the API key never leaks', () => {
  const FULL_LOOKING_KEY = 'lpkey_AAAAAAAAAAAA_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB';

  it('is redacted when the vendor echoes it in an error, and absent from logs', async () => {
    mockLastPass([always(() => problem(401, 'Unauthorized', `invalid Api-Key ${FAKE_API_KEY}`))]);
    const res = await getDefaultToolset().dispatch(MC, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).not.toContain(FAKE_API_KEY);
    expect(textOf(res)).toContain('[REDACTED]');
    expect(logged()).not.toContain(FAKE_API_KEY);
  });

  it('is redacted from successful output that happens to contain it', async () => {
    mockLastPass([always(() => jsonResponse({ note: `key=${FAKE_API_KEY}` }))]);
    const res = await getDefaultToolset().dispatch(MC, {});
    expect(textOf(res)).not.toContain(FAKE_API_KEY);
  });

  it('a gateway (header) key is redacted from errors and logs too', async () => {
    lockGatewayMode();
    delete process.env.LASTPASS_API_KEY;
    mockLastPass([always(() => problem(500, 'Internal Server Error', `boom ${FULL_LOOKING_KEY}`))]);
    const res = await runWithCredentials({ apiKey: FULL_LOOKING_KEY }, () => getDefaultToolset().dispatch(MC, {}));
    expect(textOf(res)).not.toContain(FULL_LOOKING_KEY);
    expect(logged()).not.toContain(FULL_LOOKING_KEY);
  });

  it('the logger redacts the per-request gateway key even when it is too short to match the key pattern', () => {
    const SHORT_GATEWAY_KEY = 'lpkey_gw9';
    lockGatewayMode();
    delete process.env.LASTPASS_API_KEY;
    runWithCredentials({ apiKey: SHORT_GATEWAY_KEY }, () => {
      logger.warn(`message with ${SHORT_GATEWAY_KEY}`, { echoed: SHORT_GATEWAY_KEY });
    });
    expect(logSpy).toHaveBeenCalled();
    expect(logged()).not.toContain(SHORT_GATEWAY_KEY);
    expect(logged()).toContain('[REDACTED]');
  });

  it('an unexpected internal error never echoes raw error text', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error(`socket closed for ${FAKE_API_KEY}`); }));
    const res = await getDefaultToolset().dispatch(MC, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).not.toContain(FAKE_API_KEY);
    expect(logged()).not.toContain(FAKE_API_KEY);
  });

  it('nothing logged during a full successful call contains the key', async () => {
    mockLastPass([always(() => jsonResponse({ items: [] }))]);
    await getDefaultToolset().dispatch(MC, {});
    expect(logSpy).toHaveBeenCalled();
    expect(logged()).not.toContain(FAKE_API_KEY);
  });
});

describe('credential source', () => {
  it('stdio/env mode reads LASTPASS_API_KEY', () => {
    expect(resolveCredentials()).toEqual({ apiKey: FAKE_API_KEY });
  });

  it('gateway mode never falls back to the environment', async () => {
    process.env.LASTPASS_API_KEY = FAKE_ENV_API_KEY;
    process.env.AUTH_MODE = 'gateway';
    expect(() => resolveCredentials()).toThrow(/X-LastPass-API-Key/);
    const { calls } = mockLastPass([always(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch(MC, {});
    expect(res.isError).toBe(true);
    expect(calls).toHaveLength(0);
  });

  it('gateway mode uses the per-request key, not env', async () => {
    process.env.LASTPASS_API_KEY = FAKE_ENV_API_KEY;
    lockGatewayMode();
    const { calls } = mockLastPass([always(() => jsonResponse({ items: [] }))]);
    const res = await runWithCredentials({ apiKey: FAKE_API_KEY }, () => getDefaultToolset().dispatch(MC, {}));
    expect(res.isError).toBeFalsy();
    expect(calls[0].headers.authorization).toBe(`Api-Key ${FAKE_API_KEY}`);
  });
});

describe('end to end over MCP (mocked upstream)', () => {
  it('tools/list returns 23 read-only tools and tools/call round-trips a read', async () => {
    const page = {
      items: [{ id: 7001, parentId: 42, name: 'Contoso Ltd', licenseLimit: 25, type: 'managed', addons: ['mfa'], status: 'active' }],
      nextPageToken: 'tok_page_2',
    };
    const { calls } = mockLastPass([(call) => (call.url.pathname === '/business/v1/managed-companies' ? jsonResponse(page) : undefined)]);
    const server = createServer(getDefaultToolset());
    const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
    await server.connect(serverSide);
    const client = new Client({ name: 'e2e', version: '0.0.0' });
    await client.connect(clientSide);
    try {
      const { tools } = await client.listTools();
      expect(tools).toHaveLength(23);
      expect(tools.every((t) => t.annotations?.readOnlyHint === true && t.annotations?.destructiveHint === false)).toBe(true);

      const result = (await client.callTool({ name: MC, arguments: { status: ['active'], max_results: 1 } })) as {
        isError?: boolean;
        content: Array<{ type: string; text: string }>;
      };
      expect(result.isError).toBeFalsy();
      expect(JSON.parse(result.content[0].text)).toEqual(page);
      expect(calls).toHaveLength(1);
      expect(calls[0].url.search).toBe('?max-results=1&status=active');
    } finally {
      await client.close();
      await server.close();
    }
  });
});
