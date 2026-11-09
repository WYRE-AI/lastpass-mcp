import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import { resolveCredentials, runWithAbortSignal } from '../client.js';
import { ALL_TIERS, maxResponseChars, parseToolTiers, type ToolTier } from '../config.js';
import { redactText, redactValue, renderSafe, serializeSafe, truncate } from '../redact.js';
import { LastPassApiError, ApiKeyError, ArgumentError } from '../types.js';
import { logger } from '../utils/logger.js';
import { CATALOG_TOOLS } from './catalog.js';
import type { CallToolResult, ToolArgs, ToolDef } from './types.js';

/** Every tool this server knows, in tools/list order. Tier filtering happens in buildToolset. */
export const ALL_TOOL_DEFS: readonly ToolDef[] = CATALOG_TOOLS;

export interface Toolset {
  tiers: ReadonlySet<ToolTier>;
  tools: Tool[];
  dispatch: (name: string, args: unknown, signal?: AbortSignal) => Promise<CallToolResult>;
}

function errorResult(message: string): CallToolResult {
  return { content: [{ type: 'text', text: `Error: ${message}` }], isError: true };
}

/** Keeps only arguments declared in the tool's input schema; anything else never reaches a handler or LastPass. */
export function pickDeclaredArgs(tool: Tool, args: unknown): ToolArgs {
  const declared = Object.keys(tool.inputSchema.properties ?? {});
  const source = args && typeof args === 'object' && !Array.isArray(args) ? (args as ToolArgs) : {};
  const out: ToolArgs = {};
  for (const key of declared) {
    if (Object.prototype.hasOwnProperty.call(source, key)) out[key] = source[key];
  }
  return out;
}

/**
 * The single exit path for tool output: serialized, redacted, then capped.
 * A list page over the cap is refused rather than truncated: the vendor sends
 * `items` before `nextPageToken`, so truncation would drop the token and
 * silently skip the cut-off items. The suggested max_results is exact: the
 * largest prefix of items that fits, measured from items redacted once each.
 *
 * A page of one item over the cap cannot be helped by a smaller page, so its
 * other fields (nextPageToken) come first as JSON, then the item's JSON,
 * clearly marked and truncated. The whole page is redacted once, as one value,
 * so every item keeps its depth in the page (redactValue's depth cap counts
 * from the page); each item is then the JSON it is in the page (a string item
 * too, quoted and escaped) with redactText applied, so the fallback redacts
 * exactly what redacting the whole page would. A single object is truncated as text.
 */
function renderOutput(value: unknown, maxChars: number, knownSecrets: readonly (string | undefined)[]): CallToolResult {
  const ok = (text: string): CallToolResult => ({ content: [{ type: 'text', text }] });
  const text = serializeSafe(value, knownSecrets);
  if (text.length <= maxChars) return ok(text);
  const items = (value as { items?: unknown } | null)?.items;
  if (!Array.isArray(items) || items.length === 0) return ok(truncate(text, maxChars));

  // Largest prefix of items that fits: the page with no items, plus each item and its comma.
  // JSON.stringify gives undefined for an undefined or function item, which the page's JSON writes as null.
  const page = redactValue(value) as { items: unknown[] };
  const itemTexts = page.items.map((item) => redactText(JSON.stringify(item) ?? 'null', knownSecrets));
  let size = serializeSafe({ ...page, items: [] }, knownSecrets).length;
  let fits = 0;
  for (; fits < items.length; fits++) {
    size += itemTexts[fits].length + (fits > 0 ? 1 : 0);
    if (size > maxChars) break;
  }

  if (items.length > 1) {
    return errorResult(
      `This page of ${items.length} items is ${text.length} characters, over the ${maxChars}-character output cap, so it was not returned ` +
        `(a cut-off page would lose nextPageToken and skip items). Re-run the same call with max_results <= ${Math.max(fits, 1)}.`,
    );
  }
  const header = serializeSafe(
    {
      ...page,
      items: undefined,
      truncated: true,
      returned_items: 1,
      total_items_in_page: 1,
      truncation_note: `The only item in this page is ${itemTexts[0].length} characters, over the ${maxChars}-character output cap. It follows as JSON, cut off; the fields above (such as nextPageToken) are complete.`,
    },
    knownSecrets,
  );
  if (header.length >= maxChars) return ok(truncate(text, maxChars));
  return ok(`${header}\n${truncate(itemTexts[0], maxChars - header.length - 1)}`);
}

/** Only messages this server wrote are shown; anything unexpected becomes a generic message (and is logged redacted). */
function describeError(err: unknown): string {
  if (err instanceof ArgumentError || err instanceof ApiKeyError || err instanceof LastPassApiError) return err.message;
  return 'Unexpected internal error while calling the LastPass API.';
}

export function buildToolset(tiers: ReadonlySet<ToolTier>): Toolset {
  const enabled = ALL_TOOL_DEFS.filter((d) => tiers.has(d.tier));
  const byName = new Map(enabled.map((d) => [d.tool.name, d]));
  const tools = enabled.map((d) => d.tool);

  async function dispatch(name: string, rawArgs: unknown, signal?: AbortSignal): Promise<CallToolResult> {
    const def = byName.get(name);
    if (!def || !tiers.has(def.tier)) return errorResult(`Unknown tool: ${name}`);

    const started = Date.now();
    let apiKey: string | undefined;
    try {
      const creds = resolveCredentials();
      apiKey = creds.apiKey;
      const value = await runWithAbortSignal(signal, () => def.handler(pickDeclaredArgs(def.tool, rawArgs), creds));
      logger.info('Tool call succeeded', { tool: name, ms: Date.now() - started });
      return renderOutput(value, maxResponseChars(), [apiKey]);
    } catch (err) {
      logger.warn('Tool call failed', {
        tool: name,
        ms: Date.now() - started,
        status: err instanceof LastPassApiError ? err.status : undefined,
        requestId: err instanceof LastPassApiError ? err.requestId : undefined,
        errorType: err instanceof Error ? err.constructor.name : typeof err,
      });
      if (!(err instanceof ArgumentError || err instanceof ApiKeyError || err instanceof LastPassApiError)) {
        logger.error('Unexpected tool error', { tool: name, error: renderSafe(String(err), 500, [apiKey]) });
      }
      return errorResult(renderSafe(describeError(err), 4000, [apiKey]));
    }
  }

  return { tiers, tools, dispatch };
}

let defaultToolset: Toolset | undefined;
const toolsetCache = new Map<string, Toolset>();

/** Toolset for this process, from LASTPASS_TOOL_TIERS. Built once so tools/list is stable. */
export function getDefaultToolset(): Toolset {
  defaultToolset ??= buildToolset(parseToolTiers(process.env.LASTPASS_TOOL_TIERS));
  return defaultToolset;
}

/**
 * Toolset for a per-request tier set (already narrowed against the default
 * toolset's tiers by the caller). Tiers outside the process configuration are
 * dropped here as well, so this can never widen the surface.
 */
export function toolsetForTiers(requested: ReadonlySet<ToolTier>): Toolset {
  const base = getDefaultToolset();
  const tiers = ALL_TIERS.filter((t) => base.tiers.has(t) && requested.has(t));
  if (tiers.length === base.tiers.size) return base;
  const key = tiers.join(',');
  let toolset = toolsetCache.get(key);
  if (!toolset) {
    toolset = buildToolset(new Set(tiers));
    toolsetCache.set(key, toolset);
  }
  return toolset;
}

/** Test-only. */
export function resetToolsets(): void {
  defaultToolset = undefined;
  toolsetCache.clear();
}
