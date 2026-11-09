import { ApiKeyError } from './types.js';

export const API_KEY_PREFIX = 'lpkey_';

/**
 * Accepts only LastPass API keys (created in the Admin Console under
 * Advanced > LastPass API; they start with `lpkey_`). The key is also
 * restricted to visible ASCII so it can never inject header lines. No error
 * message here ever includes the key.
 */
export function validateApiKey(raw: string): string {
  const key = raw.trim();
  if (!key) throw new ApiKeyError('No LastPass API key was provided.');
  if (!key.startsWith(API_KEY_PREFIX)) {
    throw new ApiKeyError(
      `This is not a LastPass API key. The LastPass API only accepts keys that start with "${API_KEY_PREFIX}" (Admin Console > Advanced > LastPass API). Send the bare key, without an "Api-Key " prefix.`,
    );
  }
  if (!/^[\x21-\x7e]+$/.test(key)) throw new ApiKeyError('The LastPass API key contains invalid characters.');
  return key;
}
