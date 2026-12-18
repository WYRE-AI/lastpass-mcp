# LastPass MCP Server

A read-only [Model Context Protocol](https://modelcontextprotocol.io) server for the [LastPass API](https://developer.lastpass.com/business/docs) (Business and MSP admin). It gives an MSP a view across its LastPass client book: managed companies, their users and security scores, groups, admin levels (RBAC), pending invites, a cross-tenant admin-user report, and billing reports.

Every tool is a `GET` against the fixed base URL `https://api.lastpass.com/business`. Nothing here can create, change, or delete anything. The API returns no vault contents or passwords.

## Before you start: early access

The LastPass API is in **early access**. The account (Business, Business Max, or MSP) must submit the [opt-in form](https://info.lastpass.com/2026-API-Early-Access-Program.html) and wait for LastPass to enable the API before an API key can be created. Expect HTTP 401 or 403 on accounts that are not enrolled.

**Region.** The spec documents one host, `api.lastpass.com`, and this server calls only that host. LastPass also runs an EU data center (`lastpass.eu`), and it is not confirmed that EU-hosted accounts are served by `api.lastpass.com`. An EU account that gets 401 may be hitting this, not early-access enrollment. Confirm with LastPass or an EU tenant before relying on this server for EU accounts. No base-URL override exists, and none will be added unless LastPass documents a second host.

## Tools

| # | Tool | Endpoint |
| --- | --- | --- |
| 1 | `lastpass_managed_companies_list` | `GET /v1/managed-companies` |
| 2 | `lastpass_managed_company_get` | `GET /v1/managed-companies/{child-company-id}` |
| 3 | `lastpass_managed_company_users_list` | `GET /v1/managed-companies/{child-company-id}/users` |
| 4 | `lastpass_managed_company_user_get` | `GET /v1/managed-companies/{child-company-id}/users/{user-id}` |
| 5 | `lastpass_managed_company_invites_list` | `GET /v1/managed-companies/{child-company-id}/invites` |
| 6 | `lastpass_managed_company_user_groups_list` | `GET /v1/managed-companies/{child-company-id}/user-groups` |
| 7 | `lastpass_managed_company_user_group_get` | `GET /v1/managed-companies/{child-company-id}/user-groups/{group-id}` |
| 8 | `lastpass_managed_company_user_group_users_list` | `GET /v1/managed-companies/{child-company-id}/user-groups/{group-id}/users` |
| 9 | `lastpass_managed_company_admin_levels_list` | `GET /v1/managed-companies/{child-company-id}/admin-levels` |
| 10 | `lastpass_managed_company_admin_level_get` | `GET /v1/managed-companies/{child-company-id}/admin-levels/{admin-level-id}` |
| 11 | `lastpass_managed_company_admin_level_users_list` | `GET /v1/managed-companies/{child-company-id}/admin-levels/{admin-level-id}/users` |
| 12 | `lastpass_reports_admin_users_list` | `GET /v1/managed-companies-reports/admin-users` |
| 13 | `lastpass_reports_billing_cycles_list` | `GET /v1/managed-companies-reports/billing-cycles` |
| 14 | `lastpass_reports_billing_list` | `GET /v1/managed-companies-reports/billing-reports` |
| 15 | `lastpass_users_list` | `GET /v1/users` |
| 16 | `lastpass_user_get` | `GET /v1/users/{user-id}` |
| 17 | `lastpass_invites_list` | `GET /v1/invites` |
| 18 | `lastpass_user_groups_list` | `GET /v1/user-groups` |
| 19 | `lastpass_user_group_get` | `GET /v1/user-groups/{group-id}` |
| 20 | `lastpass_user_group_users_list` | `GET /v1/user-groups/{group-id}/users` |
| 21 | `lastpass_admin_levels_list` | `GET /v1/admin-levels` |
| 22 | `lastpass_admin_level_get` | `GET /v1/admin-levels/{admin-level-id}` |
| 23 | `lastpass_admin_level_users_list` | `GET /v1/admin-levels/{admin-level-id}/users` |

Tools 1-14 need an **MSP** account key. Tools 15-23 read the key's **own** company (a Business tenant, or the MSP's own company). The whole catalog is one table in [`src/tools/catalog.ts`](src/tools/catalog.ts).

**Not covered.** Shared-folder metadata and event/security reports are not in the LastPass REST API. They exist only in the legacy Enterprise API (`lastpass.com/enterpriseapi.php`, `cid` plus a provisioning hash that is itself a full-admin credential). That API is out of scope for this release. Every write operation in the REST API (create, update and delete users, send invites, grant or revoke admin levels, create, update or detach managed companies) is deliberately left out.

**Pagination.** List tools take `max_results` and `page_token` and return the vendor's `nextPageToken` unchanged. The server never pages automatically. `max_results` is capped at the vendor maximum for each endpoint (500 or 50). A page is never cut short: if a page is larger than `LASTPASS_MAX_RESPONSE_CHARS`, the call returns a tool error that names a `max_results` small enough to fit, because a truncated page would lose `nextPageToken` and skip items.

**Missing users.** The user list tools never return users in Awaiting approval status. They also omit Staged and Pending invitation users whose email already has a LastPass subscription. The invite tools omit Awaiting approval and Staged users. These are vendor behaviors, and the tool descriptions say so. An empty result for `account_status=awaiting-approval` does not mean there are none.

**Parameters.** Tool arguments are snake_case and go on the wire as the spec's kebab-case (`max_results` becomes `max-results`). Array filters (`status`, `type`, `addon`) are `explode: false` in the spec, so they are sent as one comma-separated value (`status=active,suspended`) and every item is checked against the spec enum. Range filters (`security_challenge_score`, `license_limit`, `last_invitation_time`, `last_invitation`) take the vendor's `[from:to]` form. Path IDs must be numeric (int64 in the spec). They are validated and percent-encoded.

**Errors.** Vendor errors (RFC 9457 ProblemDetails) come back as tool errors (`isError: true`) with the HTTP status, title, detail, field errors, problem `instance`, and a request ID when LastPass sends one (`traceId`/`requestId` in the body, or an `x-request-id`/`request-id`/`x-correlation-id`/`akamai-grn` header; LastPass currently sends only `akamai-grn`). The spec defines no request-ID header, so this is best effort. 401, 402, 403 and 429 carry a hint. 429 includes `Retry-After`; some LastPass limits are shared by every key in a company.

## Authentication

LastPass API keys start with `lpkey_` and are created in the Admin Console under **Advanced > LastPass API**. Anything else is rejected before any request with "This is not a LastPass API key". Upstream requests send `Authorization: Api-Key <key>`, `accept: application/json`, and `user-agent: lastpass-mcp/<version>`.

| Mode | Where the key comes from |
| --- | --- |
| stdio | `LASTPASS_API_KEY` |
| HTTP, `AUTH_MODE=env` | `LASTPASS_API_KEY` (startup refuses a missing or malformed key) |
| HTTP, `AUTH_MODE=gateway` (container default) | The `X-LastPass-API-Key` header on each request, **only**. The environment is never read, and the process stays locked to gateway mode once started. |

**Blast radius.** One MSP key reaches every child and grandchild company. The OpenAPI spec documents no key scopes or read-only keys, so assume every key can write. This server enforces read-only by exposing only `GET` operations.

## Tool tiers

All tools are tier `read`, and `read` is the default (`LASTPASS_TOOL_TIERS=read`). The tier machinery matches the rest of the fleet: Conduit's `X-Conduit-Tool-Tiers` header can only narrow the set, and a present-but-empty (or non-`read`) header exposes zero tools.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `LASTPASS_API_KEY` | unset | API key for stdio and `AUTH_MODE=env`. Ignored in gateway mode. |
| `LASTPASS_TOOL_TIERS` | `read` | Comma-separated tiers. Only `read` is valid. |
| `MCP_TRANSPORT` | `stdio` | `stdio` or `http`. The image sets `http`. |
| `AUTH_MODE` | `env` | `env` or `gateway`. The image sets `gateway`. |
| `MCP_HTTP_HOST` | `127.0.0.1` | HTTP bind address. The image sets `0.0.0.0`. |
| `MCP_HTTP_PORT` | `8080` | HTTP port. |
| `MCP_ALLOWED_HOSTS` | unset | Optional `Host` header allowlist for `/mcp`. |
| `CONDUIT_S2S_SECRET` | unset | Required for HTTP. 32+ characters, not a placeholder (`openssl rand -hex 32`). Never logged. |
| `MCP_ALLOW_INSECURE_DEV` | unset | `1` = local development without S2S; binds 127.0.0.1 only. |
| `LASTPASS_REQUEST_TIMEOUT_MS` | `30000` | Upstream request timeout (max 120000). |
| `LASTPASS_MAX_RESPONSE_CHARS` | `60000` | Tool output cap (redacted first, then truncated). |
| `LASTPASS_MAX_UPSTREAM_BYTES` | `4194304` (4 MiB) | Upstream body cap, enforced while streaming (max 128 MiB). |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`. Logs go to stderr and are redacted. |

See [`.env.example`](.env.example).

## Running

### stdio

```bash
npm ci --ignore-scripts && npm run build
LASTPASS_API_KEY=lpkey_... node dist/index.js
```

### HTTP behind the Conduit gateway

```bash
export CONDUIT_S2S_SECRET="$(openssl rand -hex 32)"
docker compose up --build
```

`GET /health` is unauthenticated liveness only and reads no credentials. `POST /mcp` requires a valid `X-Gateway-S2S` header and, in gateway mode, `X-LastPass-API-Key`.

## Security

- Fixed upstream origin and base path; no base-URL override exists, and the built URL is checked to stay on `https://api.lastpass.com/business` at the expected path.
- Redirects are never followed; any 3xx is an error.
- Only `lpkey_` keys are accepted; the key is restricted to visible ASCII.
- The key is redacted from tool output, tool errors, and logs. Unexpected internal errors are reported generically.
- HTTP fails closed without a real `CONDUIT_S2S_SECRET`; S2S verification is the fleet's shared `s2s-verify.ts`.
- Only arguments declared in a tool's schema reach the handler.
- Responses carry PII (names, emails) and security posture (security and master-password scores, MFA status, last login). Treat tool output as sensitive and tenant-scoped.

## Development

```bash
npm ci --ignore-scripts
npm run build
npm test
npm run lint
npm run lint:destructive
npm run typecheck
npm run smoke
```

Tests mock `fetch`; nothing calls a LastPass host. `npm run smoke` starts the built stdio server and checks the 23-tool read-only surface, key refusal, and traversal refusal without any network call.

## Verifying the image

Release images on `ghcr.io/wyre-ai/lastpass-mcp` are signed with
[cosign](https://docs.sigstore.dev/cosign/overview/) keyless signing (Sigstore,
GitHub OIDC) by the shared
[release workflow](https://github.com/WYRE-AI/reusable-workflows#verifying-the-image).
Releases published before signing was turned on are not signed.

**cosign v3 or later is required.** Images are signed with cosign v3, which uses
the new Sigstore bundle format; cosign v2 does not find the signature.

Resolve the tag to a digest, then verify the digest:

```bash
IMAGE=ghcr.io/wyre-ai/lastpass-mcp
DIGEST=$(docker buildx imagetools inspect "$IMAGE:latest" --format '{{json .Manifest.Digest}}' | tr -d '"')

cosign verify "$IMAGE@$DIGEST" \
  --certificate-identity-regexp '^https://github\.com/WYRE-AI/reusable-workflows/\.github/workflows/mcp-server-release\.yml@.+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository WYRE-AI/lastpass-mcp \
  --certificate-github-workflow-ref refs/heads/main \
  --certificate-github-workflow-trigger push
```

Deploy by the `@sha256:...` digest, not a tag. Each release's workflow summary
prints the digest and this command with the values filled in.

## License

[Apache-2.0](LICENSE)
