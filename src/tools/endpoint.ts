/**
 * Builds a read-only tool from a declarative description of one LastPass API
 * GET operation, so every tool validates, encodes, and sends parameters the
 * same way:
 * - each `{name}` in the path is a required numeric ID, validated and encoded;
 * - argument names are snake_case; the wire name is the spec's kebab-case
 *   (`max_results` -> `max-results`);
 * - array filters are `explode: false` in the spec, so they are sent as ONE
 *   comma-separated value (`status=active,suspended`); every array is
 *   enum-constrained, so an item can never smuggle in a comma;
 * - integers above `maximum` are capped to the vendor maximum.
 */
import type { Tool, ToolAnnotations } from '@modelcontextprotocol/sdk/types.js';
import { lastpassGet, type QueryValue } from '../client.js';
import { ArgumentError } from '../types.js';
import { ID_PATTERN, pathSegment } from '../validate.js';
import type { ToolArgs, ToolDef } from './types.js';

export const READ_ONLY: ToolAnnotations = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true };

type Common = { description: string; required?: boolean };

export type StringParam = Common & { type: 'string'; enum?: readonly string[]; pattern?: string; example?: string };

export type Param =
  | StringParam
  | (Common & { type: 'integer'; minimum: number; maximum?: number })
  | (Common & { type: 'array'; enum: readonly string[] });

export interface Endpoint {
  name: string;
  description: string;
  /** Path under https://api.lastpass.com/business, e.g. `/v1/users/{user_id}`. */
  path: string;
  /** Description for each `{placeholder}` in `path`. */
  pathParams?: Record<string, string>;
  query?: Record<string, Param>;
}

const MAX_STRING = 1000;

function schemaFor(p: Param): Record<string, unknown> {
  switch (p.type) {
    case 'string':
      if (p.enum) return { type: 'string', description: p.description, enum: [...p.enum] };
      return { type: 'string', description: p.description, maxLength: MAX_STRING, ...(p.pattern ? { pattern: p.pattern } : {}) };
    case 'integer':
      return { type: 'integer', description: p.description, minimum: p.minimum, ...(p.maximum !== undefined ? { maximum: p.maximum } : {}) };
    case 'array':
      return { type: 'array', description: p.description, items: { type: 'string', enum: [...p.enum] }, uniqueItems: true, maxItems: p.enum.length };
  }
}

function checkString(value: unknown, key: string, p: { enum?: readonly string[]; pattern?: string; example?: string }): string {
  if (typeof value !== 'string' || value.trim() === '') throw new ArgumentError(`"${key}" must be a non-empty string.`);
  const s = value.trim();
  if (s.length > MAX_STRING) throw new ArgumentError(`"${key}" is too long (max ${MAX_STRING}).`);
  if (p.enum && !p.enum.includes(s)) throw new ArgumentError(`"${key}" must be one of: ${p.enum.join(', ')}.`);
  if (p.pattern && !new RegExp(p.pattern).test(s)) {
    throw new ArgumentError(`"${key}" has the wrong format${p.example ? `; expected e.g. ${p.example}` : ''}.`);
  }
  return s;
}

function queryValue(key: string, p: Param, value: unknown): QueryValue | undefined {
  switch (p.type) {
    case 'string':
      return checkString(value, key, p);
    case 'integer': {
      const n = typeof value === 'string' && value.trim() !== '' ? Number(value) : value;
      if (typeof n !== 'number' || !Number.isSafeInteger(n)) throw new ArgumentError(`"${key}" must be an integer.`);
      if (n < p.minimum) throw new ArgumentError(`"${key}" must be at least ${p.minimum}.`);
      return p.maximum !== undefined ? Math.min(n, p.maximum) : n;
    }
    case 'array': {
      if (!Array.isArray(value)) throw new ArgumentError(`"${key}" must be an array of strings.`);
      const items = [...new Set(value.map((item, i) => checkString(item, `${key}[${i}]`, p)))];
      return items.length > 0 ? items.join(',') : undefined;
    }
  }
}

const wireName = (key: string) => key.replace(/_/g, '-');

export function endpointTool(spec: Endpoint): ToolDef {
  const pathParams = spec.pathParams ?? {};
  const placeholders = [...spec.path.matchAll(/\{(\w+)\}/g)].map((m) => m[1]);
  if (placeholders.join() !== Object.keys(pathParams).join()) {
    throw new Error(`${spec.name}: pathParams must match the placeholders in ${spec.path}.`);
  }
  const query = spec.query ?? {};

  const properties: Record<string, object> = {};
  for (const [key, description] of Object.entries(pathParams)) properties[key] = { type: 'string', pattern: ID_PATTERN, description };
  for (const [key, p] of Object.entries(query)) properties[key] = schemaFor(p);
  const required = [...placeholders, ...Object.entries(query).filter(([, p]) => p.required).map(([key]) => key)];

  const tool: Tool = {
    name: spec.name,
    description: spec.description,
    inputSchema: { type: 'object', properties, ...(required.length ? { required } : {}), additionalProperties: false },
    annotations: READ_ONLY,
  };

  return {
    tier: 'read',
    tool,
    handler: (args: ToolArgs, creds) => {
      const path = spec.path.replace(/\{(\w+)\}/g, (_match, key: string) => pathSegment(args[key], key));
      const params: Record<string, QueryValue | undefined> = {};
      for (const [key, p] of Object.entries(query)) {
        const value = args[key];
        if (value === undefined || value === null) {
          if (p.required) throw new ArgumentError(`"${key}" is required.`);
          continue;
        }
        params[wireName(key)] = queryValue(key, p, value);
      }
      return lastpassGet(creds, { path, query: params });
    },
  };
}
