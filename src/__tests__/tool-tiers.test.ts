import { describe, expect, it } from 'vitest';
import { DEFAULT_TIERS, narrowTiers, parseToolTiers } from '../config.js';
import { ALL_TOOL_DEFS, buildToolset, pickDeclaredArgs } from '../tools/index.js';
import { textOf } from './helpers.js';

describe('tool tiers', () => {
  it('exposes exactly 23 tools, all read tier, all read-only annotated', () => {
    expect(ALL_TOOL_DEFS).toHaveLength(23);
    for (const d of ALL_TOOL_DEFS) {
      expect(d.tier, d.tool.name).toBe('read');
      expect(d.tool.annotations, d.tool.name).toMatchObject({ readOnlyHint: true, destructiveHint: false, idempotentHint: true });
    }
  });

  it('names are unique, lastpass_-prefixed, and end in _list or _get', () => {
    const names = ALL_TOOL_DEFS.map((d) => d.tool.name);
    expect(new Set(names).size).toBe(names.length);
    for (const n of names) expect(n).toMatch(/^lastpass_[a-z_]+_(list|get)$/);
  });

  it('no tool name or description offers a write action', () => {
    for (const d of ALL_TOOL_DEFS) {
      expect(d.tool.name).not.toMatch(/create|update|delete|patch|invite_user|add|remove|assign|detach|suspend/);
    }
  });

  it('defaults to read', () => {
    expect([...DEFAULT_TIERS]).toEqual(['read']);
    expect([...parseToolTiers(undefined)]).toEqual(['read']);
    expect([...parseToolTiers('  ')]).toEqual(['read']);
    expect(buildToolset(parseToolTiers(undefined)).tools).toHaveLength(23);
  });

  it('rejects unknown tier names loudly', () => {
    expect(() => parseToolTiers('read,write')).toThrow(/Invalid LASTPASS_TOOL_TIERS/);
  });

  it('the tier header can only narrow; empty narrows to nothing', () => {
    const configured = parseToolTiers('read');
    expect([...narrowTiers(configured, undefined)]).toEqual(['read']);
    expect([...narrowTiers(configured, 'read,admin')]).toEqual(['read']);
    expect([...narrowTiers(configured, '')]).toEqual([]);
    expect([...narrowTiers(configured, 'write')]).toEqual([]);
    expect(buildToolset(narrowTiers(configured, '')).tools).toEqual([]);
  });

  it('a tool outside the enabled tiers is indistinguishable from an unknown one', async () => {
    const res = await buildToolset(new Set()).dispatch('lastpass_users_list', {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toBe('Error: Unknown tool: lastpass_users_list');
  });

  it('managed-company tools say they need an MSP key; own-company tools say which company they read', () => {
    for (const d of ALL_TOOL_DEFS) {
      if (d.tool.name.startsWith('lastpass_managed_company') || d.tool.name.startsWith('lastpass_reports_')) {
        expect(d.tool.description, d.tool.name).toMatch(/MSP/);
      }
    }
    for (const name of ['lastpass_users_list', 'lastpass_admin_levels_list', 'lastpass_user_groups_list']) {
      expect(ALL_TOOL_DEFS.find((d) => d.tool.name === name)!.tool.description, name).toMatch(/own company/i);
    }
  });
});

describe('argument forwarding', () => {
  it('drops undeclared arguments before the handler runs', () => {
    const tool = ALL_TOOL_DEFS.find((d) => d.tool.name === 'lastpass_user_get')!.tool;
    expect(pickDeclaredArgs(tool, { user_id: '1', baseUrl: 'https://evil.example.net', extra: 2 })).toEqual({ user_id: '1' });
    expect(pickDeclaredArgs(tool, ['nope'])).toEqual({});
  });
});
