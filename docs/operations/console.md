---
title: Illumio Console (optional)
layout: default
nav_exclude: true
search_exclude: true
---

# Illumio Console integration

Optional, configuration-enabled, and deliberately not on the front page. The
Illumio Console (`https://<tenant>.illumio.ai`) owns what moved out of the
PCE: users and their roles, external (identity provider) groups, service
accounts, API keys, access restrictions and the tenant's authentication,
session and API-key settings. Its REST API lives under `/api/public/v3`, has
no organization in its paths, and authenticates with the **PCE API key** over
Basic auth. The key must hold the Owner role in the Console.

When the one extra variable below is set, eighteen `console-*` tools exist;
when it is missing, the server behaves as if the feature had never been
written -- they are not advertised, calling one is an ordinary unknown tool,
and the public tool reference does not list them.

| Var | Meaning |
|---|---|
| `CONSOLE_HOST` | the tenant's Console, e.g. `https://my-tenant.illumio.ai` (tenant specific; it cannot be derived from the PCE host) |
| `API_KEY` / `API_SECRET` | the PCE API key already configured; the Console uses the same one |
| `CONSOLE_TLS_VERIFY` | optional, `false` for a private endpoint with its own CA |
| `MCP_HIDE_FEATURES` | optional, `console` hides the feature even when configured |

The client carries the same bounded retry and timeout policy as the PCE
client. A 404 and a 409 are typed: a removed object is reported as
`not_found`, a duplicate email, claim or name as `conflict` with the existing
object's id. Nothing is adopted or changed on a conflict.

## Tools

| Tool | Access | Does |
|---|---|---|
| `console-get-users` | read | users with roles and scopes, type, locked, last activity; `owners` lists who holds Owner; filter by email, role or type |
| `console-get-roles` | read | the grantable role ids (`owner`, `admin`, `viewer`, `policy_manager`, ...) and whether each takes a scope |
| `console-get-service-accounts` | read | service accounts with roles, access restriction and keys (age, expiry, last use); no secrets |
| `console-get-api-keys` | read | every user and service-account key: `age_days`, `expires_at`, `status`, `never_used`, `older_than_policy`, with a summary |
| `console-get-external-groups` | read | IdP group claims and the roles they grant |
| `console-get-access-restrictions` | read | named source-IP allowlists and their enforcement exclusions |
| `console-get-settings` | read | api_keys, session, authentication, password_policy, saml, oidc, passkey, trusted_proxy_ips; certificates summarised |
| `console-access-review` | read | one-call review: Owner holders, inactive and locked users, MFA and SSO state, keys that never expire or were never used or outlive the policy, unrestricted service accounts, trusted proxies; findings with severity and evidence |
| `console-create-user` / `console-update-user` / `console-delete-user` | write (operator, admin) | users and their grants; update sends only what is given, `roles_and_scopes` replaces the set, `type` switches local/external |
| `console-create-service-account` | write | account with at least one role and its first key; the secret is returned once |
| `console-rotate-service-account-key` | write | new key (secret once); `delete_old: true` removes the previous keys |
| `console-delete-service-account` | write | removes the account and its keys |
| `console-create-access-restriction` / `console-delete-access-restriction` | write | source-IP allowlists |
| `console-create-external-group` / `console-delete-external-group` | write | IdP claim to roles |

Grants are given as `roles_and_scopes: [{role_id, scope: [{type, value}]}]`
or, for an unscoped role, just the role id string. Settings are read-only
here: the Terraform provider manages them, and a password-policy write was
refused by one tenant for its own current value.

Verified 2026-12-04 on a live tenant with the demo PCE's key: every read in
about 200 ms; the access restriction, external group, service account (create,
rotate key, delete) and user (create, update, delete) lifecycles, each
cleaning up after itself, in `tests/test_console_live.py`, which runs only
when `CONSOLE_HOST` is set.
