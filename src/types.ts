/** A single LastPass API key (lpkey_...). The upstream host is fixed, so the key is the whole credential. */
export interface LastPassCredentials {
  apiKey: string;
}

/** Caller-supplied arguments failed validation. Never reaches LastPass. */
export class ArgumentError extends Error {}

/** The API key is missing or malformed. Messages never contain the key. */
export class ApiKeyError extends Error {}

/** Any non-2xx, redirect, oversized, malformed, or unreachable upstream response. */
export class LastPassApiError extends Error {
  constructor(
    message: string,
    readonly status?: number,
    readonly requestId?: string,
  ) {
    super(message);
  }
}
