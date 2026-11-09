import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { getDefaultToolset } from '../tools/index.js';
import { REDACTED, redactValue } from '../redact.js';
import { always, API_BASE_PATH, API_ORIGIN, FAKE_API_KEY, jsonResponse, mainRedact, mockLastPass, textOf } from './helpers.js';

/**
 * One row per GET operation in the LastPass OpenAPI 1.0.0 spec
 * (developer.lastpass.com/api/openapi.yaml): the tool, the arguments a model
 * sends (snake_case), and the exact upstream request (kebab-case wire names,
 * as the spec defines them). Query pairs are compared as decoded
 * (key, value) lists. Array filters are `explode: false` in the spec, so
 * they go on the wire as ONE comma-separated value, never `name[]=` or a
 * repeated key.
 */
type Row = { tool: string; args: Record<string, unknown>; path: string; query: Array<[string, string]> };

const USER_FILTERS = {
  args: {
    max_results: 500,
    page_token: 'tok_1',
    sort: 'email:asc',
    name: '%smith%',
    email: '%@contoso.com',
    account_status: 'enrolled',
    security_challenge_score: '[:20.0]',
    last_invitation_time: '[2026-01-01:2026-06-01]',
  },
  query: [
    ['max-results', '500'],
    ['page-token', 'tok_1'],
    ['sort', 'email:asc'],
    ['name', '%smith%'],
    ['email', '%@contoso.com'],
    ['account-status', 'enrolled'],
    ['security-challenge-score', '[:20.0]'],
    ['last-invitation-time', '[2026-01-01:2026-06-01]'],
  ] as Array<[string, string]>,
};

const INVITE_FILTERS = {
  args: { max_results: 50, page_token: 'tok_2', sort: 'email:desc', email: 'new%', last_invitation: '[2026-01-01:2026-06-01]' },
  query: [
    ['max-results', '50'],
    ['page-token', 'tok_2'],
    ['sort', 'email:desc'],
    ['email', 'new%'],
    ['last-invitation', '[2026-01-01:2026-06-01]'],
  ] as Array<[string, string]>,
};

const NAMED_LIST = {
  args: { max_results: 50, page_token: 'tok_3', sort: 'name:asc', name: 'Admins%' },
  query: [['max-results', '50'], ['page-token', 'tok_3'], ['sort', 'name:asc'], ['name', 'Admins%']] as Array<[string, string]>,
};

const SORTED_PAGE = {
  args: { max_results: 25, page_token: 'tok_4', sort: 'id:desc' },
  query: [['max-results', '25'], ['page-token', 'tok_4'], ['sort', 'id:desc']] as Array<[string, string]>,
};

const PAGE = {
  args: { max_results: 25, page_token: 'tok_5' },
  query: [['max-results', '25'], ['page-token', 'tok_5']] as Array<[string, string]>,
};

const ROWS: Row[] = [
  // ---- managed companies (MSP) ----
  {
    tool: 'lastpass_managed_companies_list',
    args: {
      max_results: 500,
      page_token: 'tok_mc',
      sort: 'name:asc',
      parent_id: 42,
      name: 'Contoso%',
      license_limit: '[10:100]',
      status: ['active', 'suspended'],
      type: ['managed', 'managed-msp'],
      addon: ['mfa', 'sso'],
    },
    path: '/v1/managed-companies',
    query: [
      ['max-results', '500'],
      ['page-token', 'tok_mc'],
      ['sort', 'name:asc'],
      ['parent-id', '42'],
      ['name', 'Contoso%'],
      ['license-limit', '[10:100]'],
      ['status', 'active,suspended'],
      ['type', 'managed,managed-msp'],
      ['addon', 'mfa,sso'],
    ],
  },
  { tool: 'lastpass_managed_company_get', args: { child_company_id: '7001' }, path: '/v1/managed-companies/7001', query: [] },
  {
    tool: 'lastpass_managed_company_users_list',
    args: { child_company_id: 7001, ...USER_FILTERS.args },
    path: '/v1/managed-companies/7001/users',
    query: USER_FILTERS.query,
  },
  {
    tool: 'lastpass_managed_company_user_get',
    args: { child_company_id: '7001', user_id: '555' },
    path: '/v1/managed-companies/7001/users/555',
    query: [],
  },
  {
    tool: 'lastpass_managed_company_invites_list',
    args: { child_company_id: '7001', ...INVITE_FILTERS.args },
    path: '/v1/managed-companies/7001/invites',
    query: INVITE_FILTERS.query,
  },
  {
    tool: 'lastpass_managed_company_user_groups_list',
    args: { child_company_id: '7001', ...NAMED_LIST.args },
    path: '/v1/managed-companies/7001/user-groups',
    query: NAMED_LIST.query,
  },
  {
    tool: 'lastpass_managed_company_user_group_get',
    args: { child_company_id: '7001', group_id: '12' },
    path: '/v1/managed-companies/7001/user-groups/12',
    query: [],
  },
  {
    tool: 'lastpass_managed_company_user_group_users_list',
    args: { child_company_id: '7001', group_id: '12', ...SORTED_PAGE.args },
    path: '/v1/managed-companies/7001/user-groups/12/users',
    query: SORTED_PAGE.query,
  },
  {
    tool: 'lastpass_managed_company_admin_levels_list',
    args: { child_company_id: '7001', ...NAMED_LIST.args },
    path: '/v1/managed-companies/7001/admin-levels',
    query: NAMED_LIST.query,
  },
  {
    tool: 'lastpass_managed_company_admin_level_get',
    args: { child_company_id: '7001', admin_level_id: '3' },
    path: '/v1/managed-companies/7001/admin-levels/3',
    query: [],
  },
  {
    tool: 'lastpass_managed_company_admin_level_users_list',
    args: { child_company_id: '7001', admin_level_id: '3', ...PAGE.args },
    path: '/v1/managed-companies/7001/admin-levels/3/users',
    query: PAGE.query,
  },
  // ---- MSP reports ----
  {
    tool: 'lastpass_reports_admin_users_list',
    args: { max_results: 500, page_token: 'tok_r' },
    path: '/v1/managed-companies-reports/admin-users',
    query: [['max-results', '500'], ['page-token', 'tok_r']],
  },
  {
    tool: 'lastpass_reports_billing_cycles_list',
    args: { number_of_cycles: 12 },
    path: '/v1/managed-companies-reports/billing-cycles',
    query: [['number-of-cycles', '12']],
  },
  {
    tool: 'lastpass_reports_billing_list',
    args: { start_date: '2026-10-01', end_date: '2026-10-31', license_type: 'msp-managed-company', max_results: 50, page_token: 'tok_b' },
    path: '/v1/managed-companies-reports/billing-reports',
    query: [['start-date', '2026-10-01'], ['end-date', '2026-10-31'], ['license-type', 'msp-managed-company'], ['max-results', '50'], ['page-token', 'tok_b']],
  },
  // ---- own company ----
  { tool: 'lastpass_users_list', args: USER_FILTERS.args, path: '/v1/users', query: USER_FILTERS.query },
  { tool: 'lastpass_user_get', args: { user_id: '555' }, path: '/v1/users/555', query: [] },
  { tool: 'lastpass_invites_list', args: INVITE_FILTERS.args, path: '/v1/invites', query: INVITE_FILTERS.query },
  { tool: 'lastpass_user_groups_list', args: NAMED_LIST.args, path: '/v1/user-groups', query: NAMED_LIST.query },
  { tool: 'lastpass_user_group_get', args: { group_id: '12' }, path: '/v1/user-groups/12', query: [] },
  { tool: 'lastpass_user_group_users_list', args: { group_id: '12', ...SORTED_PAGE.args }, path: '/v1/user-groups/12/users', query: SORTED_PAGE.query },
  { tool: 'lastpass_admin_levels_list', args: NAMED_LIST.args, path: '/v1/admin-levels', query: NAMED_LIST.query },
  { tool: 'lastpass_admin_level_get', args: { admin_level_id: '3' }, path: '/v1/admin-levels/3', query: [] },
  { tool: 'lastpass_admin_level_users_list', args: { admin_level_id: '3', ...PAGE.args }, path: '/v1/admin-levels/3/users', query: PAGE.query },
];

const USERS = ['max_results', 'page_token', 'sort', 'name', 'email', 'account_status', 'security_challenge_score', 'last_invitation_time'];
const INVITES = ['max_results', 'page_token', 'sort', 'email', 'last_invitation'];
const NAMED = ['max_results', 'page_token', 'sort', 'name'];

/** Tool argument names per spec operation (nothing invented, nothing missing). */
const SPEC_PARAMS: Record<string, string[]> = {
  lastpass_managed_companies_list: ['max_results', 'page_token', 'sort', 'parent_id', 'name', 'license_limit', 'status', 'type', 'addon'],
  lastpass_managed_company_get: ['child_company_id'],
  lastpass_managed_company_users_list: ['child_company_id', ...USERS],
  lastpass_managed_company_user_get: ['child_company_id', 'user_id'],
  lastpass_managed_company_invites_list: ['child_company_id', ...INVITES],
  lastpass_managed_company_user_groups_list: ['child_company_id', ...NAMED],
  lastpass_managed_company_user_group_get: ['child_company_id', 'group_id'],
  lastpass_managed_company_user_group_users_list: ['child_company_id', 'group_id', 'max_results', 'page_token', 'sort'],
  lastpass_managed_company_admin_levels_list: ['child_company_id', ...NAMED],
  lastpass_managed_company_admin_level_get: ['child_company_id', 'admin_level_id'],
  lastpass_managed_company_admin_level_users_list: ['child_company_id', 'admin_level_id', 'max_results', 'page_token'],
  lastpass_reports_admin_users_list: ['max_results', 'page_token'],
  lastpass_reports_billing_cycles_list: ['number_of_cycles'],
  lastpass_reports_billing_list: ['start_date', 'end_date', 'license_type', 'max_results', 'page_token'],
  lastpass_users_list: USERS,
  lastpass_user_get: ['user_id'],
  lastpass_invites_list: INVITES,
  lastpass_user_groups_list: NAMED,
  lastpass_user_group_get: ['group_id'],
  lastpass_user_group_users_list: ['group_id', 'max_results', 'page_token', 'sort'],
  lastpass_admin_levels_list: NAMED,
  lastpass_admin_level_get: ['admin_level_id'],
  lastpass_admin_level_users_list: ['admin_level_id', 'max_results', 'page_token'],
};

/** Vendor maximum for max-results per tool, from the spec. */
const MAX_RESULTS: Record<string, number> = {
  lastpass_managed_companies_list: 500,
  lastpass_managed_company_users_list: 500,
  lastpass_reports_admin_users_list: 500,
  lastpass_users_list: 500,
  lastpass_managed_company_invites_list: 50,
  lastpass_managed_company_user_groups_list: 50,
  lastpass_managed_company_user_group_users_list: 50,
  lastpass_managed_company_admin_levels_list: 50,
  lastpass_managed_company_admin_level_users_list: 50,
  lastpass_reports_billing_list: 50,
  lastpass_invites_list: 50,
  lastpass_user_groups_list: 50,
  lastpass_user_group_users_list: 50,
  lastpass_admin_levels_list: 50,
  lastpass_admin_level_users_list: 50,
};

const sorted = (pairs: Array<[string, string]>) => [...pairs].sort((a, b) => (a[0] + a[1]).localeCompare(b[0] + b[1]));

beforeEach(() => {
  process.env.LASTPASS_API_KEY = FAKE_API_KEY;
});
afterEach(() => {
  vi.unstubAllGlobals();
  delete process.env.LASTPASS_API_KEY;
});

describe('endpoint mapping (all 23 spec GET operations)', () => {
  it('covers exactly the 23 exposed tools', () => {
    expect(ROWS).toHaveLength(23);
    expect(ROWS.map((r) => r.tool).sort()).toEqual(getDefaultToolset().tools.map((t) => t.name).sort());
  });

  it.each(ROWS)('$tool -> GET $path', async (row) => {
    const { calls } = mockLastPass([always(() => jsonResponse({ items: [] }))]);
    const res = await getDefaultToolset().dispatch(row.tool, row.args);
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(calls).toHaveLength(1);
    const [call] = calls;
    expect(call.method).toBe('GET');
    expect(call.url.origin).toBe(API_ORIGIN);
    expect(call.url.pathname).toBe(`${API_BASE_PATH}${row.path}`);
    expect(sorted([...call.url.searchParams.entries()])).toEqual(sorted(row.query));
  });

  it('every tool declares exactly the spec parameters', () => {
    const declared = Object.fromEntries(getDefaultToolset().tools.map((t) => [t.name, Object.keys(t.inputSchema.properties ?? {}).sort()]));
    const spec = Object.fromEntries(Object.entries(SPEC_PARAMS).map(([name, params]) => [name, [...params].sort()]));
    expect(declared).toEqual(spec);
  });

  it('marks exactly the path IDs and the billing report dates as required', () => {
    const required = Object.fromEntries(
      getDefaultToolset()
        .tools.filter((t) => (t.inputSchema.required ?? []).length > 0)
        .map((t) => [t.name, [...(t.inputSchema.required ?? [])].sort()]),
    );
    expect(required).toEqual({
      lastpass_managed_company_get: ['child_company_id'],
      lastpass_managed_company_users_list: ['child_company_id'],
      lastpass_managed_company_user_get: ['child_company_id', 'user_id'],
      lastpass_managed_company_invites_list: ['child_company_id'],
      lastpass_managed_company_user_groups_list: ['child_company_id'],
      lastpass_managed_company_user_group_get: ['child_company_id', 'group_id'],
      lastpass_managed_company_user_group_users_list: ['child_company_id', 'group_id'],
      lastpass_managed_company_admin_levels_list: ['child_company_id'],
      lastpass_managed_company_admin_level_get: ['admin_level_id', 'child_company_id'],
      lastpass_managed_company_admin_level_users_list: ['admin_level_id', 'child_company_id'],
      lastpass_reports_billing_list: ['end_date', 'start_date'],
      lastpass_user_get: ['user_id'],
      lastpass_user_group_get: ['group_id'],
      lastpass_user_group_users_list: ['group_id'],
      lastpass_admin_level_get: ['admin_level_id'],
      lastpass_admin_level_users_list: ['admin_level_id'],
    });
  });

  it('declares the vendor max-results maximum in each schema', () => {
    for (const tool of getDefaultToolset().tools) {
      const schema = (tool.inputSchema.properties ?? {}) as Record<string, { maximum?: number }>;
      if (MAX_RESULTS[tool.name] === undefined) expect(schema.max_results, tool.name).toBeUndefined();
      else expect(schema.max_results?.maximum, tool.name).toBe(MAX_RESULTS[tool.name]);
    }
  });
});

describe('path parameters', () => {
  it.each(['', '   ', '.', '..', '1/2', '../users', '..%2fusers', 'a\\b', '%2e%2e', '7%2F1', '12?x=1', '12#f', '1 2', 'bad\nid', 'abc', '-1', '1.5', '0x10', '12345678901234567890'])(
    'rejects %j without calling upstream',
    async (value) => {
      const { calls } = mockLastPass([always(() => jsonResponse({}))]);
      const res = await getDefaultToolset().dispatch('lastpass_managed_company_user_get', { child_company_id: value, user_id: '1' });
      expect(res.isError).toBe(true);
      expect(textOf(res)).toMatch(/child_company_id/);
      expect(calls).toHaveLength(0);
    },
  );

  it.each([-1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 2, true, null, {}, ['1']])('rejects non-ID value %j', async (value) => {
    const { calls } = mockLastPass([always(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch('lastpass_user_get', { user_id: value });
    expect(res.isError).toBe(true);
    expect(calls).toHaveLength(0);
  });

  it('accepts integer or numeric-string IDs, trims, and encodes each into exactly one segment', async () => {
    const { calls } = mockLastPass([always(() => jsonResponse({ id: 1 }))]);
    const ts = getDefaultToolset();
    await ts.dispatch('lastpass_managed_company_user_get', { child_company_id: 7001, user_id: ' 0042 ' });
    expect(calls[0].url.pathname).toBe('/business/v1/managed-companies/7001/users/0042');
    expect(calls[0].url.search).toBe('');
  });

  it('schemas restrict path IDs to digits', () => {
    const tool = getDefaultToolset().tools.find((t) => t.name === 'lastpass_managed_company_admin_level_users_list')!;
    const props = tool.inputSchema.properties as Record<string, { pattern?: string }>;
    expect(props.child_company_id.pattern).toBe('^[0-9]{1,19}$');
    expect(props.admin_level_id.pattern).toBe('^[0-9]{1,19}$');
  });
});

describe('arguments', () => {
  it('caps max_results at the vendor maximum for each endpoint', async () => {
    const { calls } = mockLastPass([always(() => jsonResponse({ items: [] }))]);
    const ts = getDefaultToolset();
    await ts.dispatch('lastpass_managed_companies_list', { max_results: 999_999 });
    await ts.dispatch('lastpass_user_groups_list', { max_results: 999_999 });
    await ts.dispatch('lastpass_reports_billing_cycles_list', { number_of_cycles: 99 });
    expect(calls.map((c) => c.url.searchParams.get('max-results') ?? c.url.searchParams.get('number-of-cycles'))).toEqual(['500', '50', '12']);
  });

  it('array filters go on the wire comma-separated, once, never bracketed or repeated', async () => {
    const { calls } = mockLastPass([always(() => jsonResponse({ items: [] }))]);
    await getDefaultToolset().dispatch('lastpass_managed_companies_list', { status: ['active', 'suspended'], addon: ['sso'] });
    const keys = [...calls[0].url.searchParams.keys()];
    expect(keys.sort()).toEqual(['addon', 'status']);
    expect(keys.some((k) => k.includes('['))).toBe(false);
    expect(calls[0].url.searchParams.getAll('status')).toEqual(['active,suspended']);
    expect(calls[0].url.search).toBe('?status=active%2Csuspended&addon=sso');
  });

  it('an empty array filter is omitted', async () => {
    const { calls } = mockLastPass([always(() => jsonResponse({ items: [] }))]);
    await getDefaultToolset().dispatch('lastpass_managed_companies_list', { status: [] });
    expect(calls[0].url.search).toBe('');
  });

  it('percent-encodes wildcard and range filter values in the query', async () => {
    const { calls } = mockLastPass([always(() => jsonResponse({ items: [] }))]);
    await getDefaultToolset().dispatch('lastpass_users_list', { name: '%a&b=c%', security_challenge_score: '[17:18.1]' });
    expect(calls[0].url.search).toBe('?name=%25a%26b%3Dc%25&security-challenge-score=%5B17%3A18.1%5D');
    expect(calls[0].url.searchParams.get('name')).toBe('%a&b=c%');
  });

  it('rejects out-of-enum and malformed values before calling upstream', async () => {
    const { calls } = mockLastPass([always(() => jsonResponse({}))]);
    const ts = getDefaultToolset();
    for (const [tool, args] of [
      ['lastpass_managed_companies_list', { status: ['deleted'] }],
      ['lastpass_managed_companies_list', { status: 'active' }],
      ['lastpass_managed_companies_list', { type: ['managed,managed-msp'] }],
      ['lastpass_managed_companies_list', { addon: ['vpn'] }],
      ['lastpass_managed_companies_list', { license_limit: '10-100' }],
      ['lastpass_managed_companies_list', { parent_id: 'abc' }],
      ['lastpass_managed_companies_list', { parent_id: 0 }],
      ['lastpass_users_list', { account_status: 'active' }],
      ['lastpass_users_list', { security_challenge_score: '20' }],
      ['lastpass_users_list', { last_invitation_time: '2026-01-01' }],
      ['lastpass_invites_list', { last_invitation: '[2026-01-01' }],
      ['lastpass_users_list', { max_results: 0 }],
      ['lastpass_users_list', { max_results: 'ten' }],
      ['lastpass_users_list', { max_results: 1.5 }],
      ['lastpass_reports_billing_cycles_list', { number_of_cycles: 0 }],
      ['lastpass_reports_billing_list', { start_date: '2026-10-01' }],
      ['lastpass_reports_billing_list', { start_date: '10/01/2026', end_date: '2026-10-31' }],
      ['lastpass_reports_billing_list', { start_date: '2026-10-01', end_date: '2026-10-31', license_type: 'enterprise' }],
      ['lastpass_users_list', { sort: '' }],
      ['lastpass_users_list', { name: 'x'.repeat(1001) }],
    ] as const) {
      const res = await ts.dispatch(tool, args);
      expect(res.isError, `${tool} ${JSON.stringify(args)}`).toBe(true);
    }
    expect(calls).toHaveLength(0);
  });

  it('drops undeclared arguments', async () => {
    const { calls } = mockLastPass([always(() => jsonResponse({ id: 555 }))]);
    await getDefaultToolset().dispatch('lastpass_user_get', { user_id: '555', path: '/v1/managed-companies', baseUrl: 'https://evil.example.net', max_results: 5 });
    expect(calls[0].url.href).toBe('https://api.lastpass.com/business/v1/users/555');
  });
});

describe('pagination passthrough', () => {
  it('returns nextPageToken exactly as the vendor sent it and accepts it back as page_token', async () => {
    const body = { items: [{ id: 1, email: 'a@contoso.com', securityChallengeScore: 42.5 }], nextPageToken: 'page-2-of-5' };
    const { calls } = mockLastPass([always(() => jsonResponse(body))]);
    const ts = getDefaultToolset();
    const first = await ts.dispatch('lastpass_users_list', { max_results: 1 });
    expect(JSON.parse(textOf(first))).toEqual(body);
    await ts.dispatch('lastpass_users_list', { max_results: 1, page_token: body.nextPageToken });
    expect(calls[1].url.searchParams.get('page-token')).toBe(body.nextPageToken);
  });

  it('does not auto-page', async () => {
    const { calls } = mockLastPass([always(() => jsonResponse({ items: [], nextPageToken: 'more' }))]);
    await getDefaultToolset().dispatch('lastpass_managed_companies_list', {});
    expect(calls).toHaveLength(1);
  });
});

/** A user row with every CompanyUser field from the spec, as LastPass sends it. */
const specUser = (i: number) => ({
  id: 100000 + i,
  name: `Contoso User Number ${i}`,
  email: `contoso.user.number.${i}@contoso-subsidiary.example.com`,
  accountStatus: 'enrolled',
  advancedMfaStatus: 'enabled',
  federatedStatus: 'not-federated',
  enabledMfa: 'LastPass Authenticator',
  creationTime: '2025-03-14T09:26:53.589Z',
  lastMasterPasswordChangeTime: '2025-11-02T17:45:12.000Z',
  lastInvitationTime: '2025-03-14T09:27:00.000Z',
  lastLoginTime: '2026-10-30T08:15:42.123Z',
  securityChallengeScore: 87.5,
  masterPasswordScore: 92,
  adminLevelId: 3,
});

const specCompany = (i: number) => ({
  id: 7000 + i,
  parentId: 42,
  name: `Contoso Managed Client Number ${i}`,
  licenseLimit: 250,
  type: 'managed',
  addons: ['mfa', 'sso'],
  status: 'active',
});

/** Answers with the first max-results items, then nextPageToken (the vendor's key order). */
const pageOf = (items: unknown[]) =>
  always((call) => jsonResponse({ items: items.slice(0, Number(call.url.searchParams.get('max-results') ?? 10)), nextPageToken: 'page-2' }));

describe('output cap never returns a partial page', () => {
  it.each([
    ['lastpass_users_list', specUser],
    ['lastpass_managed_companies_list', specCompany],
  ])('%s: a 500-item page over the cap is refused with a max_results that fits, and that page keeps its token', async (tool, row) => {
    const items = Array.from({ length: 500 }, (_, i) => row(i));
    mockLastPass([pageOf(items)]);
    const ts = getDefaultToolset();

    const big = await ts.dispatch(tool, { max_results: 500 });
    expect(big.isError).toBe(true);
    const text = textOf(big);
    expect(text).not.toContain('page-2');
    const k = Number(/max_results <= (\d+)/.exec(text)?.[1]);
    expect(k).toBeGreaterThan(0);
    expect(k).toBeLessThan(500);

    const fits = await ts.dispatch(tool, { max_results: k });
    expect(fits.isError, textOf(fits)).toBeFalsy();
    expect(JSON.parse(textOf(fits))).toEqual({ items: items.slice(0, k), nextPageToken: 'page-2' });
  });

  it('a one-item page over the cap returns that item cut as marked text and keeps nextPageToken', async () => {
    const huge = { ...specUser(0), name: 'x'.repeat(70_000) };
    mockLastPass([pageOf([huge, specUser(1)])]);
    const res = await getDefaultToolset().dispatch('lastpass_users_list', { max_results: 1 });
    expect(res.isError, textOf(res)).toBeFalsy();
    const text = textOf(res);
    const [header, ...rest] = text.split('\n');
    expect(JSON.parse(header)).toMatchObject({ nextPageToken: 'page-2', truncated: true, returned_items: 1, total_items_in_page: 1 });
    expect(rest.join('\n')).toContain('"id":100000');
    expect(text).toMatch(/\[truncated: \d+ more characters omitted/);
    expect(text.length).toBeLessThan(60_000 + 200);
  });

  // Main redacted the whole page as JSON, then truncated it. The one-item fallback must redact that same JSON
  // (not the raw string, where e.g. a tab ends an Api-Key value that the escaped "\t" does not), so its item
  // text is exactly main's redacted page text from the item on, up to the cut.
  it.each([
    ['an Api-Key value with a tab', 'Api-Key abc\tleakedtail1'],
    ['an Api-Key value with a newline', 'Authorization: Api-Key abc\nleakedtail2 end'],
    ['an Api-Key value with a backslash', 'Api-Key abc\\leakedtail3"x'],
    ['a Bearer token', 'Authorization: Bearer abc.leakedtail4~x'],
    ['lpkey_ keys', 'key lpkey_leakedtail5abc\tlpkey_leakedtail6\n'],
    ['the key in use', `key ${FAKE_API_KEY}\t${FAKE_API_KEY}`],
  ])('a one-item page over the cap redacts exactly what main did: an item with %s', async (_why, secret) => {
    for (const item of [`${secret} ${'x'.repeat(70_000)}`, { id: 1, note: secret, name: 'x'.repeat(70_000) }]) {
      const page = { items: [item], nextPageToken: 'page-2' };
      mockLastPass([always(() => jsonResponse(page))]);
      const text = textOf(await getDefaultToolset().dispatch('lastpass_users_list', { max_results: 1 }));
      const main = mainRedact(JSON.stringify(page).split(FAKE_API_KEY).join(REDACTED));
      expect(main).not.toMatch(/leakedtail|testkeynotreal/);

      const itemText = text.slice(text.indexOf('\n') + 1, text.indexOf('\n\n[truncated:'));
      expect(itemText.length).toBeGreaterThan(1000);
      expect(main.startsWith(`{"items":[${itemText}`)).toBe(true);
      expect(text).not.toMatch(/leakedtail|testkeynotreal/);
    }
  });

  // redactValue's depth cap (anything deeper than 64 becomes [REDACTED]) counts from the page, where an item sits at
  // depth 2. Redacting the item on its own would count from the item and let values at item depth 63 and 64 through.
  it.each([62, 63, 64, 65])('a one-item page over the cap applies main\'s depth cap: a value at item depth %i', async (depth) => {
    let item: unknown = 'DEEPVALUE';
    for (let k = 0; k < depth - 1; k++) item = { a: item };
    item = { a: item, pad: 'y'.repeat(70_000) };
    const page = { items: [item], nextPageToken: 'page-2' };
    mockLastPass([always(() => jsonResponse(page))]);
    const text = textOf(await getDefaultToolset().dispatch('lastpass_users_list', { max_results: 1 }));
    const main = mainRedact(JSON.stringify(redactValue(page)).split(FAKE_API_KEY).join(REDACTED));
    expect(main.includes('DEEPVALUE')).toBe(depth + 2 <= 64);

    const itemText = text.slice(text.indexOf('\n') + 1, text.indexOf('\n\n[truncated:'));
    expect(itemText.length).toBeGreaterThan(1000);
    expect(main.startsWith(`{"items":[${itemText}`)).toBe(true);
    expect(text.includes('DEEPVALUE')).toBe(depth + 2 <= 64);
  });

  it('a page whose first item alone is over the cap is refused with max_results <= 1, which then works', async () => {
    const items = [{ ...specUser(0), name: 'x'.repeat(70_000) }, ...Array.from({ length: 9 }, (_, i) => specUser(i + 1))];
    mockLastPass([pageOf(items)]);
    const ts = getDefaultToolset();
    const big = await ts.dispatch('lastpass_users_list', { max_results: 10 });
    expect(big.isError).toBe(true);
    expect(textOf(big)).toMatch(/max_results <= 1\b/);
    const one = await ts.dispatch('lastpass_users_list', { max_results: 1 });
    expect(one.isError).toBeFalsy();
    expect(textOf(one)).toContain('"nextPageToken":"page-2"');
  });

  it('the suggested max_results always fits, even when early items are larger than average', async () => {
    const items = [...Array.from({ length: 5 }, (_, i) => ({ ...specUser(i), name: 'y'.repeat(11_000) })), ...Array.from({ length: 495 }, (_, i) => specUser(i + 5))];
    mockLastPass([pageOf(items)]);
    const ts = getDefaultToolset();
    const k = Number(/max_results <= (\d+)/.exec(textOf(await ts.dispatch('lastpass_users_list', { max_results: 500 })))?.[1]);
    const fits = await ts.dispatch('lastpass_users_list', { max_results: k });
    expect(fits.isError, textOf(fits)).toBeFalsy();
    expect(JSON.parse(textOf(fits))).toEqual({ items: items.slice(0, k), nextPageToken: 'page-2' });
  });

  it('a hostile 3.2 MB "-eyJ" name (under the 4 MiB upstream cap) is rendered quickly', async () => {
    mockLastPass([pageOf([{ ...specUser(0), name: '-eyJ'.repeat(800_000) }])]);
    const started = performance.now();
    const res = await getDefaultToolset().dispatch('lastpass_users_list', { max_results: 1 });
    expect(performance.now() - started).toBeLessThan(1000);
    expect(textOf(res)).toContain('"nextPageToken":"page-2"');
  });

  it('a single object over the cap is still truncated (a smaller page cannot help)', async () => {
    mockLastPass([always(() => jsonResponse({ id: 1, name: 'x'.repeat(70_000) }))]);
    const res = await getDefaultToolset().dispatch('lastpass_user_get', { user_id: '1' });
    expect(res.isError).toBeFalsy();
    expect(textOf(res)).toMatch(/\[truncated: \d+ more characters omitted/);
  });
});

describe('vendor omissions are stated in the descriptions', () => {
  const toolNamed = (name: string) => getDefaultToolset().tools.find((t) => t.name === name)!;

  it.each(['lastpass_users_list', 'lastpass_managed_company_users_list'])('%s says which users the vendor never returns', (name) => {
    const tool = toolNamed(name);
    expect(tool.description).toMatch(/Awaiting approval/);
    expect(tool.description).toMatch(/Staged/);
    expect(tool.description).toMatch(/Pending invitation/);
    const status = (tool.inputSchema.properties as Record<string, { description: string }>).account_status;
    expect(status.description).toMatch(/awaiting-approval.*never returned/i);
  });

  it.each(['lastpass_invites_list', 'lastpass_managed_company_invites_list'])('%s says Awaiting approval and Staged users are omitted', (name) => {
    expect(toolNamed(name).description).toMatch(/Awaiting approval.*Staged/);
  });
});
