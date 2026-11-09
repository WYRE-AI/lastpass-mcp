#!/usr/bin/env node
// Spawns the built stdio server (dist/index.js) and checks the tool surface
// plus key handling. Makes no network call: the upstream host is fixed, so
// the only tool calls made here are ones the server must refuse before any
// request (a non-LastPass key, a traversal ID). Upstream round-trips are
// covered by the mocked tests in src/__tests__.
// Usage: npm run build && npm run smoke
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const NON_LP_KEY = 'sk-smoke-not-a-lastpass-key-0000000000';

const EXPECTED = [
  'lastpass_admin_level_get',
  'lastpass_admin_level_users_list',
  'lastpass_admin_levels_list',
  'lastpass_invites_list',
  'lastpass_managed_companies_list',
  'lastpass_managed_company_admin_level_get',
  'lastpass_managed_company_admin_level_users_list',
  'lastpass_managed_company_admin_levels_list',
  'lastpass_managed_company_get',
  'lastpass_managed_company_invites_list',
  'lastpass_managed_company_user_get',
  'lastpass_managed_company_user_group_get',
  'lastpass_managed_company_user_group_users_list',
  'lastpass_managed_company_user_groups_list',
  'lastpass_managed_company_users_list',
  'lastpass_reports_admin_users_list',
  'lastpass_reports_billing_cycles_list',
  'lastpass_reports_billing_list',
  'lastpass_user_get',
  'lastpass_user_group_get',
  'lastpass_user_group_users_list',
  'lastpass_user_groups_list',
  'lastpass_users_list',
];

function fail(message) {
  console.error(`smoke-stdio: FAIL - ${message}`);
  process.exitCode = 1;
}

const transport = new StdioClientTransport({
  command: process.execPath,
  args: ['dist/index.js'],
  env: { PATH: process.env.PATH ?? '', LOG_LEVEL: 'error', LASTPASS_API_KEY: NON_LP_KEY },
});
const client = new Client({ name: 'smoke', version: '0.0.0' });

try {
  await client.connect(transport);
  const { tools } = await client.listTools();
  const names = tools.map((t) => t.name).sort();
  if (tools.length !== EXPECTED.length) fail(`expected ${EXPECTED.length} tools, got ${tools.length}`);
  if (JSON.stringify(names) !== JSON.stringify(EXPECTED)) fail(`tool names differ: ${names.join(', ')}`);
  if (!tools.every((t) => t.annotations?.readOnlyHint === true && t.annotations?.destructiveHint === false)) fail('a tool is not annotated read-only');

  const refused = await client.callTool({ name: 'lastpass_managed_companies_list', arguments: {} });
  const text = refused.content?.[0]?.text ?? '';
  if (!refused.isError || !/not a LastPass API key/.test(text)) fail(`non-LastPass key was not refused: ${text.slice(0, 200)}`);
  if (text.includes(NON_LP_KEY)) fail('key leaked into tool output');

  const traversal = await client.callTool({ name: 'lastpass_user_get', arguments: { user_id: '../managed-companies' } });
  if (!traversal.isError || !/user_id/.test(traversal.content?.[0]?.text ?? '')) fail('traversal ID was not refused');

  const unknown = await client.callTool({ name: 'lastpass_users_delete', arguments: {} });
  if (!unknown.isError) fail('unknown tool did not error');

  if (!process.exitCode) console.log(`smoke-stdio: OK (${tools.length} read-only tools; non-LastPass key and traversal ID refused without a network call)`);
} catch (err) {
  fail(err instanceof Error ? err.message : String(err));
} finally {
  await client.close().catch(() => {});
}
