"""Tool definitions for the Illumio Console feature.

Kept out of server.py's main list on purpose: they are advertised only when
features.feature_enabled("console") is true, by the same predicate that
admits their ToolSpecs to the visible registry.
"""
import mcp.types as types

_SCOPE = {"type": "object", "properties": {
    "type": {"type": "string", "description": "Kind of scope object as the Console names it, e.g. label or label_group"},
    "value": {"type": "string", "description": "Identifier of the scope object"}}, "required": ["type", "value"]}
_GRANTS = {
    "type": "array",
    "description": "Roles to grant, each with the scope it applies to. role_id values come from console-get-roles; an unscoped role takes no scope entries",
    "items": {"type": "object", "properties": {
        "role_id": {"type": "string", "description": "e.g. owner, admin, viewer, policy_manager (console-get-roles lists them)"},
        "scope": {"type": "array", "items": _SCOPE}}, "required": ["role_id"]},
}
_RESTRICTION_ID = {"type": "string", "description": "id of an access restriction (console-get-access-restrictions)"}


def console_tool_definitions() -> list[types.Tool]:
    return [
        types.Tool(
            name="console-get-users",
            description=("Users of the Illumio Console (the tenant's user and permission plane, separate from the PCE) "
                         "with their roles and scopes, type (local or external), locked state and last activity. "
                         "`owners` lists who holds Owner. Filter by email, role_id or type."),
            inputSchema={"type": "object", "properties": {
                "email": {"type": "string", "description": "Exact email (server-side filter)"},
                "role_id": {"type": "string", "description": "Only users holding this role, e.g. owner"},
                "type": {"type": "string", "enum": ["local", "external"]},
                "include_grants": {"type": "boolean", "description": "Include the full roles_and_scopes per user (default true)"},
            }},
        ),
        types.Tool(
            name="console-get-roles",
            description=("The grantable Console roles: their ids (what roles_and_scopes.role_id takes) and, with "
                         "detail, whether each is a system role and whether it needs a scope."),
            inputSchema={"type": "object", "properties": {
                "detail": {"type": "boolean", "description": "Read each role's detail (one request per role; default true)"},
            }},
        ),
        types.Tool(
            name="console-get-service-accounts",
            description=("Service accounts of the Console with their roles, access restriction and API keys "
                         "(key id, age, expiry status, last use). Secrets are never returned."),
            inputSchema={"type": "object", "properties": {
                "name": {"type": "string", "description": "Exact name, case-insensitive"},
            }},
        ),
        types.Tool(
            name="console-get-api-keys",
            description=("Every API key of the tenant, user and service-account keys alike, with age_days, "
                         "expires_at, status (no_expiry, expired, expires_in_N_days), never_used and "
                         "older_than_policy against the tenant's maximum key lifetime. `summary` counts them. "
                         "Use it for key hygiene; secrets are never returned."),
            inputSchema={"type": "object", "properties": {
                "type": {"type": "string", "enum": ["user", "service_account"], "description": "Default: both"},
                "include_expired": {"type": "boolean", "description": "Default true"},
                "max_results": {"type": "integer", "description": "Per type (default 1000)"},
            }},
        ),
        types.Tool(
            name="console-get-external-groups",
            description="External (identity provider) groups of the Console: the IdP claim each maps and the roles it grants.",
            inputSchema={"type": "object", "properties": {}},
        ),
        types.Tool(
            name="console-get-access-restrictions",
            description=("Access restrictions of the Console: named source-IP allowlists that users and service "
                         "accounts can be bound to, with their enforcement exclusions."),
            inputSchema={"type": "object", "properties": {}},
        ),
        types.Tool(
            name="console-get-settings",
            description=("Tenant settings of the Console, read-only: api_keys (maximum key lifetime, expired "
                         "retention), session (token lifetimes), authentication (which sign-in methods are on), "
                         "password_policy (incl. mfa_required), saml, oidc, passkey, trusted_proxy_ips. "
                         "Certificates are summarised, secrets are not returned."),
            inputSchema={"type": "object", "properties": {
                "sections": {"type": "array", "items": {"type": "string", "enum": [
                    "api_keys", "session", "authentication", "password_policy", "saml", "oidc", "passkey",
                    "trusted_proxy_ips"]}, "description": "Default: all"},
            }},
        ),
        types.Tool(
            name="console-access-review",
            description=("One-call access review of the Console: who holds Owner, inactive and locked users, "
                         "MFA and SSO state, API keys that never expire, were never used or outlive the key "
                         "lifetime policy, service accounts without an access restriction, trusted proxies. "
                         "Findings carry severity and evidence; the users, service accounts and settings they "
                         "rest on are included. Read-only. Use it for an audit, a compliance evidence pack or "
                         "'is this tenant's access hygiene fine'."),
            inputSchema={"type": "object", "properties": {
                "inactive_days": {"type": "integer", "description": "A user not active for this long is a finding (default 90)"},
                "unused_key_days": {"type": "integer", "description": "A never-used key older than this is a finding (default 30)"},
            }},
        ),
        types.Tool(
            name="console-create-user",
            description=("Create a Console user with roles. A user with the same email exists already: answered as "
                         "a conflict with the existing id, nothing changed. The Console may mail an invitation."),
            inputSchema={"type": "object", "properties": {
                "email": {"type": "string"}, "first_name": {"type": "string"}, "last_name": {"type": "string"},
                "type": {"type": "string", "enum": ["local", "external"], "description": "Default local"},
                "roles_and_scopes": _GRANTS,
                "access_restriction_id": _RESTRICTION_ID,
            }, "required": ["email", "first_name", "last_name"]},
        ),
        types.Tool(
            name="console-update-user",
            description=("Update a Console user: names, locked, type (local/external), access restriction "
                         "(\"\" clears it) or the whole roles_and_scopes set (replaces every grant; an empty list "
                         "removes all roles). Only what is given is sent."),
            inputSchema={"type": "object", "properties": {
                "user_id": {"type": "string"},
                "first_name": {"type": "string"}, "last_name": {"type": "string"},
                "locked": {"type": "boolean"},
                "type": {"type": "string", "enum": ["local", "external"]},
                "access_restriction_id": {"type": "string", "description": "id to bind, or \"\" to clear"},
                "roles_and_scopes": _GRANTS,
            }, "required": ["user_id"]},
        ),
        types.Tool(
            name="console-delete-user",
            description="Delete a Console user by id.",
            inputSchema={"type": "object", "properties": {"user_id": {"type": "string"}}, "required": ["user_id"]},
        ),
        types.Tool(
            name="console-create-service-account",
            description=("Create a Console service account with at least one role and its first API key. The "
                         "response carries the key's secret ONCE; it cannot be read again. A same-named account "
                         "is answered as a conflict with the existing id."),
            inputSchema={"type": "object", "properties": {
                "name": {"type": "string"}, "description": {"type": "string"},
                "roles_and_scopes": _GRANTS,
                "expires_in_seconds": {"type": "integer", "description": "Key lifetime; omit for the tenant default, -1 for none where allowed"},
                "access_restriction_id": _RESTRICTION_ID,
            }, "required": ["name", "roles_and_scopes"]},
        ),
        types.Tool(
            name="console-rotate-service-account-key",
            description=("Create a new API key for a service account (secret returned ONCE) and, with "
                         "delete_old=true, remove the keys it had before, so a rotation is one call. Default keeps "
                         "the old keys so a consumer can switch first."),
            inputSchema={"type": "object", "properties": {
                "service_account_id": {"type": "string"},
                "expires_in_seconds": {"type": "integer"},
                "delete_old": {"type": "boolean", "description": "Remove the previous keys after creating the new one (default false)"},
            }, "required": ["service_account_id"]},
        ),
        types.Tool(
            name="console-delete-service-account",
            description="Delete a Console service account and all its API keys.",
            inputSchema={"type": "object", "properties": {"service_account_id": {"type": "string"}},
                         "required": ["service_account_id"]},
        ),
        types.Tool(
            name="console-create-access-restriction",
            description=("Create an access restriction: a named list of source IPs or CIDRs that users or service "
                         "accounts bound to it may sign in from, with optional enforcement exclusions."),
            inputSchema={"type": "object", "properties": {
                "name": {"type": "string"}, "description": {"type": "string"},
                "ips": {"type": "array", "items": {"type": "string"}, "description": "Addresses or CIDRs, at least one"},
                "enforcement_exclusions": {"type": "array", "items": {"type": "string"}},
            }, "required": ["name", "ips"]},
        ),
        types.Tool(
            name="console-delete-access-restriction",
            description="Delete an access restriction by id.",
            inputSchema={"type": "object", "properties": {"access_restriction_id": {"type": "string"}},
                         "required": ["access_restriction_id"]},
        ),
        types.Tool(
            name="console-create-external-group",
            description=("Map an identity-provider group claim to Console roles. A group with the same claim "
                         "exists already: answered as a conflict with the existing id."),
            inputSchema={"type": "object", "properties": {
                "name": {"type": "string"}, "claim": {"type": "string", "description": "The group claim value the IdP sends"},
                "roles_and_scopes": _GRANTS,
            }, "required": ["name", "claim"]},
        ),
        types.Tool(
            name="console-delete-external-group",
            description="Delete an external group mapping by id.",
            inputSchema={"type": "object", "properties": {"external_group_id": {"type": "string"}},
                         "required": ["external_group_id"]},
        ),
    ]
