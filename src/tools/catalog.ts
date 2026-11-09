/**
 * The 23 LastPass API GET operations this server exposes, one tool each, all
 * read tier. Paths, parameter names, enums, and limits follow the official
 * OpenAPI 1.0.0 spec (https://developer.lastpass.com/api/openapi.yaml);
 * review changes against it line by line. Every POST/PUT/PATCH/DELETE
 * operation in the spec (create/delete users, invites, admin-level grants,
 * managed-company create/update/detach) is deliberately absent.
 */
import { endpointTool, type Endpoint, type Param, type StringParam } from './endpoint.js';
import type { ToolDef } from './types.js';

// ---- shared parameters ----------------------------------------------------

function maxResults(maximum: 50 | 500): Param {
  return { type: 'integer', minimum: 1, maximum, description: `Results per page (1-${maximum}; larger values are capped). Vendor default 10.` };
}

const pageToken: Param = {
  type: 'string',
  description: 'Continuation token: pass nextPageToken from the previous response to get the next page. Omit for the first page.',
};

const sort = (fields: string): Param => ({ type: 'string', description: `Sort as field:direction, e.g. ${fields}.` });

const wildcard = (what: string): Param => ({
  type: 'string',
  description: `Search on ${what}; % is the wildcard (e.g. %smith%, name%, %first%second%).`,
});

/**
 * `[from:to]` with either side optional. Either side may itself contain `:` (ISO timestamps), so only the brackets and one colon are checked.
 * The part before the first colon excludes `:`, so the split is unambiguous and matching is linear (same accepted set as `[^[\]]*:[^[\]]*`).
 */
const RANGE: Pick<StringParam, 'pattern'> = { pattern: '^\\[[^\\[\\]:]*:[^\\[\\]]*\\]$' };

const ACCOUNT_STATUS = ['expired-invitation', 'staged', 'awaiting-approval', 'enrolled', 'pending-invitation', 'disabled'] as const;

/** Filters shared by both user list endpoints (own company and managed company). */
const USER_FILTERS: Record<string, Param> = {
  max_results: maxResults(500),
  page_token: pageToken,
  sort: sort('name:asc, email:desc, id:asc'),
  name: wildcard("the user's full name"),
  account_status: {
    type: 'string',
    enum: ACCOUNT_STATUS,
    description: 'Only users with this account status. The vendor accepts awaiting-approval, but those users are never returned by this endpoint, so an empty result does not mean none exist.',
  },
  email: wildcard("the user's email"),
  security_challenge_score: {
    type: 'string',
    ...RANGE,
    example: '[:20.0]',
    description: 'Security Score range [from:to], either side optional. [:20.0] = 20.0 or lower (weakest users first when combined with sort).',
  },
  last_invitation_time: {
    type: 'string',
    ...RANGE,
    example: '[2026-01-01:2026-06-01]',
    description: 'Last invitation range [from:to] as yyyy-MM-dd or ISO 8601 timestamps, either side optional, e.g. [2026-01-01:] or [:2026-06-01T23:59:59Z].',
  },
};

const INVITE_FILTERS: Record<string, Param> = {
  max_results: maxResults(50),
  page_token: pageToken,
  sort: sort('email:asc'),
  email: wildcard('the invited email'),
  last_invitation: {
    type: 'string',
    ...RANGE,
    example: '[2026-01-01:2026-06-01]',
    description: 'Last invitation date range [from:to] in yyyy-MM-dd, either side optional.',
  },
};

const namedList = (what: string): Record<string, Param> => ({
  max_results: maxResults(50),
  page_token: pageToken,
  sort: sort('name:asc'),
  name: wildcard(`the ${what} name`),
});

const groupMembers: Record<string, Param> = { max_results: maxResults(50), page_token: pageToken, sort: sort('name:asc') };
const page50: Record<string, Param> = { max_results: maxResults(50), page_token: pageToken };

const CHILD = { child_company_id: 'Managed (child or grandchild) company ID, from lastpass_managed_companies_list.' };
const MSP_ONLY = 'Needs an MSP account API key.';
const OWN = "Reads the API key's own company (a Business tenant, or the MSP's own company).";
/** Omission notes from the vendor's list-users and list-invites docs. */
const USERS_OMITTED =
  'LastPass omits users in Awaiting approval status, and Staged or Pending invitation users whose email already has a LastPass subscription, so this list is not a complete roster of those statuses (use the invites tool for Pending invitation).';
const INVITES_OMITTED = 'LastPass omits users in Awaiting approval or Staged status from this list.';
const NO_SECRETS ='Returns account metadata and security posture only; LastPass never returns vault contents or passwords through this API.';

// ---- endpoints ------------------------------------------------------------

const ENDPOINTS: Endpoint[] = [
  // ---- managed companies (MSP) ----
  {
    name: 'lastpass_managed_companies_list',
    description: `List the MSP's managed companies (children and grandchildren): id, parentId, name, licenseLimit, type, addons, status. Start here to find a client's child_company_id. ${MSP_ONLY}`,
    path: '/v1/managed-companies',
    query: {
      max_results: maxResults(500),
      page_token: pageToken,
      sort: sort('name:asc, id:desc'),
      parent_id: { type: 'integer', minimum: 1, description: 'Only this company and all of its managed companies below it in the hierarchy.' },
      name: wildcard('the company name'),
      license_limit: { type: 'string', ...RANGE, example: '[10:100]', description: 'License limit range [min:max], either side optional, e.g. [:25].' },
      status: { type: 'array', enum: ['active', 'suspended'], description: 'Only these statuses (active = billed this month; suspended = not billed).' },
      type: { type: 'array', enum: ['managed', 'managed-msp'], description: 'Only these company types (managed-msp = an MSP managed by this MSP).' },
      addon: { type: 'array', enum: ['mfa', 'sso'], description: 'Only companies with these add-ons enabled.' },
    },
  },
  {
    name: 'lastpass_managed_company_get',
    description: `Get one managed company (name, parent, license limit, type, add-ons, status). ${MSP_ONLY}`,
    path: '/v1/managed-companies/{child_company_id}',
    pathParams: CHILD,
  },
  {
    name: 'lastpass_managed_company_users_list',
    description: `List a client company's users with account status, MFA and federation status, last login, last master password change, securityChallengeScore, masterPasswordScore and adminLevelId. Use the security score filter to find weak accounts. ${USERS_OMITTED} ${NO_SECRETS} ${MSP_ONLY}`,
    path: '/v1/managed-companies/{child_company_id}/users',
    pathParams: CHILD,
    query: USER_FILTERS,
  },
  {
    name: 'lastpass_managed_company_user_get',
    description: `Get one user in a client company, including security scores and MFA status. ${NO_SECRETS} ${MSP_ONLY}`,
    path: '/v1/managed-companies/{child_company_id}/users/{user_id}',
    pathParams: { ...CHILD, user_id: 'User ID, from lastpass_managed_company_users_list.' },
  },
  {
    name: 'lastpass_managed_company_invites_list',
    description: `List outstanding invitations in a client company: users who were invited but never enrolled. ${INVITES_OMITTED} ${MSP_ONLY}`,
    path: '/v1/managed-companies/{child_company_id}/invites',
    pathParams: CHILD,
    query: INVITE_FILTERS,
  },
  {
    name: 'lastpass_managed_company_user_groups_list',
    description: `List a client company's user groups. ${MSP_ONLY}`,
    path: '/v1/managed-companies/{child_company_id}/user-groups',
    pathParams: CHILD,
    query: namedList('group'),
  },
  {
    name: 'lastpass_managed_company_user_group_get',
    description: `Get one user group in a client company. ${MSP_ONLY}`,
    path: '/v1/managed-companies/{child_company_id}/user-groups/{group_id}',
    pathParams: { ...CHILD, group_id: 'Group ID, from lastpass_managed_company_user_groups_list.' },
  },
  {
    name: 'lastpass_managed_company_user_group_users_list',
    description: `List the members of a user group in a client company. ${MSP_ONLY}`,
    path: '/v1/managed-companies/{child_company_id}/user-groups/{group_id}/users',
    pathParams: { ...CHILD, group_id: 'Group ID.' },
    query: groupMembers,
  },
  {
    name: 'lastpass_managed_company_admin_levels_list',
    description: `List a client company's admin levels (RBAC roles) and their permissions. ${MSP_ONLY}`,
    path: '/v1/managed-companies/{child_company_id}/admin-levels',
    pathParams: CHILD,
    query: namedList('admin level'),
  },
  {
    name: 'lastpass_managed_company_admin_level_get',
    description: `Get one admin level and its permissions in a client company. ${MSP_ONLY}`,
    path: '/v1/managed-companies/{child_company_id}/admin-levels/{admin_level_id}',
    pathParams: { ...CHILD, admin_level_id: 'Admin level ID, from lastpass_managed_company_admin_levels_list.' },
  },
  {
    name: 'lastpass_managed_company_admin_level_users_list',
    description: `List the users who hold an admin level in a client company. Use it for privileged-access reviews. ${MSP_ONLY}`,
    path: '/v1/managed-companies/{child_company_id}/admin-levels/{admin_level_id}/users',
    pathParams: { ...CHILD, admin_level_id: 'Admin level ID.' },
    query: page50,
  },
  // ---- MSP reports ----
  {
    name: 'lastpass_reports_admin_users_list',
    description: `Cross-tenant report of every admin user across all child and grandchild companies (userEmail, adminLevel, company). The fastest privileged-access review for the whole client book. ${MSP_ONLY}`,
    path: '/v1/managed-companies-reports/admin-users',
    query: { max_results: maxResults(500), page_token: pageToken },
  },
  {
    name: 'lastpass_reports_billing_cycles_list',
    description: `List recent MSP billing cycles (startDate, endDate). Use a cycle's dates as start_date/end_date for lastpass_reports_billing_list. ${MSP_ONLY}`,
    path: '/v1/managed-companies-reports/billing-cycles',
    query: { number_of_cycles: { type: 'integer', minimum: 1, maximum: 12, description: 'How many recent cycles to return (1-12; larger values are capped). Vendor default 1.' } },
  },
  {
    name: 'lastpass_reports_billing_list',
    description: `Per-company license consumption for a date range (dailyAverageLicenseCount, licenseType, addons, parentId) for MSP billing reconciliation. ${MSP_ONLY}`,
    path: '/v1/managed-companies-reports/billing-reports',
    query: {
      start_date: { type: 'string', required: true, pattern: '^\\d{4}-\\d{2}-\\d{2}$', example: '2026-10-01', description: 'Start of the range (inclusive), yyyy-MM-dd.' },
      end_date: { type: 'string', required: true, pattern: '^\\d{4}-\\d{2}-\\d{2}$', example: '2026-10-31', description: 'End of the range (inclusive), yyyy-MM-dd.' },
      license_type: {
        type: 'string',
        enum: ['msp', 'msp-trial', 'msp-managed-company', 'msp-distributor', 'managed-msp'],
        description: 'Only this license type.',
      },
      max_results: maxResults(50),
      page_token: pageToken,
    },
  },
  // ---- own company ----
  {
    name: 'lastpass_users_list',
    description: `List users with account status, MFA status, last login, securityChallengeScore and masterPasswordScore. ${USERS_OMITTED} ${OWN} ${NO_SECRETS}`,
    path: '/v1/users',
    query: USER_FILTERS,
  },
  {
    name: 'lastpass_user_get',
    description: `Get one user, including security scores and MFA status. ${OWN} ${NO_SECRETS}`,
    path: '/v1/users/{user_id}',
    pathParams: { user_id: 'User ID, from lastpass_users_list.' },
  },
  {
    name: 'lastpass_invites_list',
    description: `List pending invitations (invited but not enrolled). ${INVITES_OMITTED} ${OWN}`,
    path: '/v1/invites',
    query: INVITE_FILTERS,
  },
  {
    name: 'lastpass_user_groups_list',
    description: `List user groups. ${OWN}`,
    path: '/v1/user-groups',
    query: namedList('group'),
  },
  {
    name: 'lastpass_user_group_get',
    description: `Get one user group. ${OWN}`,
    path: '/v1/user-groups/{group_id}',
    pathParams: { group_id: 'Group ID, from lastpass_user_groups_list.' },
  },
  {
    name: 'lastpass_user_group_users_list',
    description: `List the members of a user group. ${OWN}`,
    path: '/v1/user-groups/{group_id}/users',
    pathParams: { group_id: 'Group ID.' },
    query: groupMembers,
  },
  {
    name: 'lastpass_admin_levels_list',
    description: `List admin levels (RBAC roles) and their permissions. ${OWN}`,
    path: '/v1/admin-levels',
    query: namedList('admin level'),
  },
  {
    name: 'lastpass_admin_level_get',
    description: `Get one admin level and its permissions. ${OWN}`,
    path: '/v1/admin-levels/{admin_level_id}',
    pathParams: { admin_level_id: 'Admin level ID, from lastpass_admin_levels_list.' },
  },
  {
    name: 'lastpass_admin_level_users_list',
    description: `List the users who hold an admin level. Use it for privileged-access reviews. ${OWN}`,
    path: '/v1/admin-levels/{admin_level_id}/users',
    pathParams: { admin_level_id: 'Admin level ID.' },
    query: page50,
  },
];

export const CATALOG_TOOLS: ToolDef[] = ENDPOINTS.map(endpointTool);
