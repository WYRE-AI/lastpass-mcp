/**
 * The only path to the LastPass API. The host is a compile-time constant
 * (never tenant-supplied), so there is no base-URL, host-allowlist, or
 * DNS-pinning layer; what remains is the request contract:
 * - GET only, fixed headers, redirect: "manual" and every 3xx is an error;
 * - the URL is built from an already-encoded path and checked to stay on
 *   https://api.lastpass.com/business at exactly that path;
 * - response bodies are bounded while streaming;
 * - vendor errors (RFC 9457 ProblemDetails) keep HTTP status, title, detail,
 *   field errors, and any vendor request ID.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import { validateApiKey } from './auth.js';
import { API_KEY_ENV, isGatewayMode, maxUpstreamBytes, requestTimeoutMs } from './config.js';
import { ApiKeyError, ArgumentError, LastPassApiError, type LastPassCredentials } from './types.js';
import { VERSION } from './version.js';

/** From the OpenAPI `servers` entry: https://api.lastpass.com/business. */
export const LASTPASS_ORIGIN = 'https://api.lastpass.com';
export const LASTPASS_BASE_PATH = '/business';

const credentialStore = new AsyncLocalStorage<LastPassCredentials>();
const callerSignal = new AsyncLocalStorage<AbortSignal>();

/** Runs fn with per-request credentials (gateway mode: from X-LastPass-API-Key). */
export function runWithCredentials<T>(creds: LastPassCredentials, fn: () => T): T {
  return credentialStore.run(creds, fn);
}

/** The per-request (gateway) key in scope, if any. Used by the logger to redact it exactly. */
export function scopedApiKey(): string | undefined {
  return credentialStore.getStore()?.apiKey.trim() || undefined;
}

/** Per-request credentials if in scope; otherwise LASTPASS_API_KEY, except in gateway mode, which never reads env. */
export function resolveCredentials(): LastPassCredentials {
  const scoped = credentialStore.getStore();
  if (scoped) return scoped;
  if (isGatewayMode()) {
    throw new ApiKeyError('No LastPass API key on this request. Gateway mode requires the X-LastPass-API-Key header.');
  }
  const apiKey = process.env[API_KEY_ENV]?.trim();
  if (!apiKey) throw new ApiKeyError(`No LastPass API key configured. Set ${API_KEY_ENV}.`);
  return { apiKey };
}

/** Runs fn with the MCP request's cancellation signal, so upstream calls abort when the client cancels or disconnects. */
export function runWithAbortSignal<T>(signal: AbortSignal | undefined, fn: () => T): T {
  return signal ? callerSignal.run(signal, fn) : fn();
}

function requestSignal(): AbortSignal {
  const timeout = AbortSignal.timeout(requestTimeoutMs());
  const caller = callerSignal.getStore();
  return caller ? AbortSignal.any([timeout, caller]) : timeout;
}

export type QueryValue = string | number | boolean;

export interface LastPassRequest {
  /** Path under the base path, e.g. `/v1/users/12`, with every dynamic segment already validated and encoded. */
  path: string;
  /** Wire names as the vendor expects them (kebab-case). Array filters are already comma-joined. */
  query?: Record<string, QueryValue | undefined>;
}

/** A `/v1/...` path of non-empty segments with no query, fragment, or backslash. */
const PATH_SHAPE = /^\/v1(\/[^/?#\\]+)+$/;

export function buildUrl(path: string, query: LastPassRequest['query'] = {}): URL {
  const outside = () => new ArgumentError('Refusing to call a path outside the LastPass API.');
  if (!PATH_SHAPE.test(path)) throw outside();
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined) params.append(key, String(value));
  }
  const qs = params.toString();
  const expectedPath = `${LASTPASS_BASE_PATH}${path}`;
  const url = new URL(`${expectedPath}${qs ? `?${qs}` : ''}`, LASTPASS_ORIGIN);
  if (url.origin !== LASTPASS_ORIGIN || url.pathname !== expectedPath) throw outside();
  return url;
}

export async function lastpassGet(creds: LastPassCredentials, req: LastPassRequest): Promise<unknown> {
  const apiKey = validateApiKey(creds.apiKey);
  const url = buildUrl(req.path, req.query);
  const headers: Record<string, string> = {
    authorization: `Api-Key ${apiKey}`,
    accept: 'application/json',
    'user-agent': `lastpass-mcp/${VERSION}`,
  };

  let res: Response;
  try {
    res = await fetch(url, { method: 'GET', headers, redirect: 'manual', signal: requestSignal() });
  } catch (err) {
    const aborted = err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
    throw new LastPassApiError(aborted ? 'The LastPass API request timed out or was cancelled.' : 'Could not reach the LastPass API (network error).');
  }

  if ((res.status >= 300 && res.status < 400) || res.type === 'opaqueredirect') {
    await res.body?.cancel().catch(() => undefined);
    throw new LastPassApiError(`LastPass API answered GET ${req.path} with a redirect (HTTP ${res.status}); refusing to follow it.`, res.status);
  }
  if (!res.ok) throw await vendorError(res);

  const text = await readBoundedText(res, maxUpstreamBytes());
  if (!text) return null;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new LastPassApiError(`LastPass API returned a non-JSON body for GET ${req.path}.`, res.status);
  }
}

const MAX_VENDOR_TEXT = 1000;

const STATUS_HINTS: Record<number, string> = {
  400: ': invalid parameter or filter value',
  401: ': the API key is missing or invalid, or the LastPass API is not enabled for this account (early access needs opt-in)',
  402: ': the LastPass subscription has expired',
  403: ': the API key lacks permission for this endpoint (managed-company and report tools need an MSP account key)',
  404: ': resource not found',
  429: ': rate limit reached (some limits are shared by every key in the company)',
};

type Problem = { title?: unknown; detail?: unknown; instance?: unknown; errors?: unknown; traceId?: unknown; requestId?: unknown };

const str = (v: unknown): string | undefined => (typeof v === 'string' && v.trim() ? v.trim() : undefined);

/**
 * Maps a non-2xx response to an error. The spec defines RFC 9457
 * ProblemDetails bodies but no request-ID header, so the request ID is taken
 * best-effort from the body (`traceId`, `requestId`) or common headers.
 */
async function vendorError(res: Response): Promise<LastPassApiError> {
  const body = await readBoundedText(res, 64 * 1024).catch(() => '');
  let problem: Problem = {};
  let rawText: string | undefined;
  try {
    const parsed = JSON.parse(body) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) problem = parsed as Problem;
  } catch {
    rawText = body.trim() || undefined;
  }

  const fieldErrors = Array.isArray(problem.errors)
    ? problem.errors
        .map((e) => str((e as { detail?: unknown } | null)?.detail))
        .filter((d): d is string => Boolean(d))
        .slice(0, 10)
    : [];
  const requestId =
    str(problem.traceId) ??
    str(problem.requestId) ??
    str(res.headers.get('x-request-id')) ??
    str(res.headers.get('request-id')) ??
    str(res.headers.get('x-correlation-id')) ??
    str(res.headers.get('akamai-grn'));
  const instance = str(problem.instance);
  const title = str(problem.title);
  const status = res.status;
  const retryAfter = status === 429 ? Number.parseInt(res.headers.get('retry-after') ?? '', 10) : Number.NaN;

  const parts = [
    `LastPass API error (HTTP ${status}${title ? ` ${title}` : ''})${STATUS_HINTS[status] ?? ''}.`,
    (str(problem.detail) ?? rawText)?.slice(0, MAX_VENDOR_TEXT),
    fieldErrors.length ? `Field errors: ${fieldErrors.join('; ').slice(0, MAX_VENDOR_TEXT)}.` : undefined,
    Number.isFinite(retryAfter) ? `Retry after ${retryAfter}s.` : undefined,
    instance ? `(instance: ${instance.slice(0, 200)})` : undefined,
    requestId ? `(request_id: ${requestId.slice(0, 200)})` : undefined,
  ];
  return new LastPassApiError(parts.filter(Boolean).join(' '), status, requestId);
}

/** Reads a response body as text, cancelling the stream as soon as it exceeds maxBytes. */
async function readBoundedText(res: Response, maxBytes: number): Promise<string> {
  const tooLarge = () => new LastPassApiError(`LastPass API response exceeded ${maxBytes} bytes; narrow the query with max_results or filters.`);
  const declared = Number.parseInt(res.headers.get('content-length') ?? '', 10);
  if (Number.isFinite(declared) && declared > maxBytes) {
    await res.body?.cancel().catch(() => undefined);
    throw tooLarge();
  }
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw tooLarge();
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}
