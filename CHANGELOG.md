# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Released versions are appended by semantic-release from Conventional Commits.

## [Unreleased]

### Added

- Read-only MCP server for the LastPass Business and MSP admin API (WYREAI-569), with stdio and stateless streamable HTTP (Conduit gateway) transports.
- 23 read-tier tools, one for each `GET` operation in the LastPass OpenAPI 1.0.0 spec. They cover managed companies, managed-company users, invites, user groups, group members, admin levels and admin-level holders, and the MSP reports (cross-tenant admin users, billing cycles, billing reports). They also cover the key's own company: users, invites, user groups, and admin levels.
- List tools pass `max_results` and `page_token` through and return the vendor's `nextPageToken` unchanged. There is no automatic paging, and `max_results` is capped at each endpoint's vendor maximum (500 or 50).
- A list page larger than the output cap is never truncated, since truncation would drop the trailing `nextPageToken` and skip items. The call returns a tool error naming a `max_results` that fits instead.
- The user and invite list descriptions state which users LastPass omits (Awaiting approval always; Staged and Pending invitation in some cases), so an empty result is not read as "none".
- The README documents that only `api.lastpass.com` is known, and that EU-hosted accounts are unverified.
- Array filters are sent as one comma-separated value (the spec says `explode: false`), and every item is checked against the spec enum. Range filters take the vendor's `[from:to]` form.
- Vendor errors (RFC 9457 ProblemDetails) surface as tool errors with HTTP status, title, detail, field errors, the problem `instance`, and a best-effort request ID (including the `akamai-grn` header, the only correlation header LastPass sends). 401, 402, 403 and 429 include a hint, and 429 includes `Retry-After`.

### Fixed

- JWT redaction is now a single linear pass instead of a regex that was quadratic on input such as `-eyJ` repeated (a 100 KB value took 2.6 s; 4 MB now takes about 12 ms). Back-to-back JWTs glued with no separator are now fully redacted.
- Redaction no longer fails on very long values. `lpkey_` followed by about 5.6M key characters made `String.replace` throw `RangeError: Maximum call stack size exceeded` (V8's regex backtrack stack), and the JWT scanner stored two numbers for every `.`-separated segment, so 32M characters of dots ran a 256 MB heap out of memory. The `lpkey_`, `Api-Key` and `Bearer` shapes are now a repeat-free anchor regex plus a manual scan with exactly the old regexes' output, and the JWT scanner keeps only the last three segments. Values up to 32M characters redact in well under a second within a 128 MB heap, and a differential test checks that nothing the previous regexes redacted is left in place.
- The `max_results` suggested for an oversized list page is now the exact number of items that fits, not a proportional estimate that could still be over the cap.
- A one-item list page over the output cap now returns its other fields (`nextPageToken`) intact, followed by the item's JSON as clearly marked truncated text, instead of cutting off the token. The item is redacted as JSON, exactly as the whole page would be, so a string item gets the same redaction as before (redacting the raw string let an `Api-Key` value end at a tab or newline that JSON escapes, leaving the rest of the value visible). The page is redacted once as a whole before its item is taken out, so the nesting-depth cap still counts from the page: redacting the item on its own let values nested 63 or 64 levels inside it through.
- The HTTP transport answers 400 to an unparseable request target (such as `//h:99999/`) instead of raising an unhandled rejection, and any other unexpected request error is answered with 500.
- The `[from:to]` range filter pattern is unambiguous (linear) and accepts the same values.

### Security


- Bump vite to 7.3.8 (via lockfile refresh) to fix CVE-2026-140097 / GHSA-p4f5-76q4-ffq7 in the dev server (WYREAI-2194).
- The upstream base URL is fixed at `https://api.lastpass.com/business`, and no setting, header, or field can change it. Each built URL is checked to stay on that origin at exactly the expected path.
- Path IDs must be numeric (int64 in the spec) and are percent-encoded. This rules out `.`, `..`, `/`, `\`, encoded separators, query and fragment characters, and control characters.
- Redirects are never followed (`redirect: "manual"`), and any 3xx response is an error.
- Only keys that start with `lpkey_` are accepted, sent as `Authorization: Api-Key <key>`. Any other key is refused before a request is made.
- In gateway mode (`AUTH_MODE=gateway`) the key is read only from `X-LastPass-API-Key`, never from the environment, and the process stays locked to gateway mode once the HTTP server starts. stdio reads `LASTPASS_API_KEY`.
- The key is redacted from tool output, tool errors, and logs. Redaction catches the env key and the per-request gateway key by exact match, plus any `lpkey_` key and any `Api-Key` or `Bearer` header value. Token-type field names (`token`, `accessToken`, `refreshToken`, `idToken`, `scimToken`, `privateKey`, `k1`, `k2`) are redacted by name in case a future API version adds them.
- Every POST, PUT, PATCH, and DELETE operation is excluded. That covers user create, update and delete, invites, admin-level grant and revoke, and managed-company create, update and detach.
- Upstream bodies are capped at 4 MiB by default (`LASTPASS_MAX_UPSTREAM_BYTES`). Tool output is serialized compactly, redacted, then truncated.
- The HTTP transport keeps the fleet contract: `X-Gateway-S2S` verification, and a fail-closed `CONDUIT_S2S_SECRET` that must be 32+ characters and not a placeholder. `X-Conduit-Tool-Tiers` can only narrow the tool set, and an empty header means zero tools. Requests are capped at 1 MiB.
- A test sends 16 concurrent gateway requests with different tenant keys and checks that each one reaches LastPass with its own key and gets its own data.
- CI installs dependencies with `npm ci --ignore-scripts`, and checkouts use `persist-credentials: false`.

### Changed

- Release images are now signed with cosign keyless signing (Sigstore, GitHub OIDC), by digest. The release workflow pin moves to `WYRE-AI/reusable-workflows@4c8ca03`, and the caller grants `actions: read` where it was missing. See "Verifying the image" in the README.

