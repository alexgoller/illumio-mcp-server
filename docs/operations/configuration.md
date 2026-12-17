---
title: Configuration reference
layout: default
parent: Operations
---

# Configuration Reference

Every environment variable the server understands. In stdio mode only the first group applies. All other groups are for HTTP deployments.

---

## Stdio + shared PCE credentials

These are the PCE connection settings used by stdio mode and by HTTP shared mode (`MCP_PCE_MODE=shared`).

| Var | Required when | Default | Format | Example |
|---|---|---|---|---|
| `PCE_HOST` | Always (stdio or shared HTTP) | — | URL | `https://pce.example.com` |
| `PCE_PORT` | Always | — | Integer | `8443` |
| `PCE_ORG_ID` | Always | — | Integer | `1` |
| `API_KEY` | Always | — | String | `api_key_abc123` |
| `API_SECRET` | Always | — | String | `secret_xyz...` |
| `PCE_TLS_VERIFY` | Optional | `true` | `true` or `false` | `false` (disable for self-signed cert) |
| `MCP_PCE_REQUEST_TIMEOUT` | Optional | `30` | Seconds per HTTP attempt | `15` |
| `MCP_PCE_RETRIES` | Optional | `1` | Retries per request on 429/5xx or connection failure | `0` |
| `MCP_PCE_RETRY_AFTER_CAP` | Optional | `15` | Longest `Retry-After` honoured, seconds | `5` |
| `MCP_TOOL_TIMEOUT_SECONDS` | Optional | `300` | Wall-clock budget for one tool call | `120` |

A PCE that is down must become an **error, quickly, with the status named** --
not silence. With the Illumio SDK's own policy (5 retries, backoff up to 32 s,
`Retry-After` honoured without a cap) a front end answering 504 cost about
three minutes per request, and `check-pce-connection` makes two. The three
`MCP_PCE_*` knobs bound one request (worst case with the defaults: 2 attempts
x 30 s + 1 s); `MCP_TOOL_TIMEOUT_SECONDS` bounds the whole call and
returns `{"error": "tool_timeout", ...}` naming the tool. The handler thread
cannot be cancelled and runs on; only the caller's wait is bounded.

---

## HTTP transport

| Var | Required when | Default | Format | Example |
|---|---|---|---|---|
| `MCP_HTTP_HOST` | Optional | `127.0.0.1` | IP or hostname | `0.0.0.0` |
| `MCP_HTTP_PORT` | Optional | `8080` | Integer | `443` |
| `MCP_DEV_INSECURE` | Never in production | unset | `1` | `1` |

`MCP_DEV_INSECURE=1` disables all auth, skips OAuth config validation, and allows binding non-loopback addresses. The server logs a prominent warning. Never set this in production.

---

## OAuth Resource Server

Required for all authenticated HTTP deployments (i.e., any deployment where `MCP_DEV_INSECURE` is not set).

| Var | Required when | Default | Format | Example |
|---|---|---|---|---|
| `MCP_OAUTH_ISSUER` | HTTP auth mode | — | URL | `https://login.microsoftonline.com/<tid>/v2.0` |
| `MCP_OAUTH_JWKS_URL` | HTTP auth mode | — | URL | `https://login.microsoftonline.com/<tid>/discovery/v2.0/keys` |
| `MCP_OAUTH_AUDIENCE` | HTTP auth mode | — | String | `https://mcp.illumio.example` |
| `MCP_OAUTH_REQUIRED_SCOPE` | Optional | `illumio-mcp.use` | String | `illumio-mcp.use` |
| `MCP_PUBLIC_URL` | HTTP auth mode | — | URL | `https://mcp.illumio.example` |

`MCP_PUBLIC_URL` is the public-facing URL of this server, used in the RFC 9728 Protected Resource Metadata document (`/.well-known/oauth-protected-resource`). It must match the `resource_url` field MCP clients expect.

---

## PCE mode and keystore

| Var | Required when | Default | Format | Example |
|---|---|---|---|---|
| `MCP_PCE_MODE` | Optional | `per_user` | `per_user`, `shared` or `hybrid` | `hybrid` |
| `MCP_KEK` | `MCP_PCE_MODE=per_user` or `hybrid`, auth mode | — | Base64 of 32 random bytes | (generate — see below) |
| `MCP_KEYSTORE_PATH` | Optional | `./data/keys.db` | File path | `/var/lib/illumio-mcp/keys.db` |

`hybrid` tries the keystore first and falls back to the shared service account
(the `PCE_*` / `API_*` vars above), so it needs both sets of configuration and
fails fast at startup without either. PCE-side audit is then mixed by design;
the MCP audit log's `effective_pce_mode` column (`per_user` or `shared`, added
in place to an existing database) says which credentials each call used.

The `MCP_KEK` (Key-Encryption-Key) encrypts the per-user PCE secrets at rest. It is never stored in the SQLite database. Loss of `MCP_KEK` means all per-user credentials are permanently unrecoverable (intentional, fail-closed). In production, source it from KMS or Vault rather than a shell export.

---

## Role mapping

Configure which IdP groups grant which MCP roles. Users are granted the highest role that any of their groups qualifies for.

| Var | Required when | Default | Format | Example |
|---|---|---|---|---|
| `MCP_ROLE_GROUPS_ADMIN` | Recommended | — | Comma-separated group names | `sg-illumio-mcp-admin` |
| `MCP_ROLE_GROUPS_OPERATOR` | Recommended | — | Comma-separated group names | `sg-illumio-mcp-operator,sg-illumio-mcp-admin` |
| `MCP_ROLE_GROUPS_READER` | Recommended | — | Comma-separated group names | `sg-illumio-mcp-readonly,sg-illumio-mcp-operator,sg-illumio-mcp-admin` |
| `MCP_ROLE_DEFAULT` | Optional | unset (refuse) | `reader`, `operator`, or `admin` | `reader` |

If `MCP_ROLE_DEFAULT` is unset and a user's JWT groups match none of the configured lists, the user receives a `forbidden_no_role` error and the call is denied.

---

## Diagnostic logging

| Var | Required when | Default | Format | Example |
|---|---|---|---|---|
| `MCP_LOG_LEVEL` | Optional | `INFO` | Python log level name | `DEBUG` |

Controls the level of the `illumio_mcp` diagnostic log. Case-insensitive. An
unrecognised value falls back to `INFO` and warns **on stderr** -- the warning is
emitted before the file handler is attached, so it does not appear in the log
file itself. `NOTSET` is rejected rather than honoured: it means "defer to the
parent", which with `propagate=False` resolves to `WARNING`, quieter than the
documented floor.

The log path is `./illumio-mcp.log` (the working directory) unless the
`DOCKER_CONTAINER` environment variable is set, in which case it is
`/var/log/illumio-mcp/illumio-mcp.log`. The container image sets it; a container
started without it writes to the working directory instead.

**Leave this at `INFO` in production.** At `DEBUG` the tool handlers echo the
full arguments of every call. Sensitive values (`api_key`, `api_secret`,
`confirm_token`) are redacted before they reach the log, but the remaining
payload still describes your policy and workload topology in detail, and the
log file is long-lived on disk. `DEBUG` should be a deliberate, temporary
choice while diagnosing a problem.

This is a separate concern from MCP protocol logging: the server never sends
`notifications/message` to clients.

---

## Audit log

| Var | Required when | Default | Format | Example |
|---|---|---|---|---|
| `MCP_AUDIT_LOG_PATH` | Optional | Derived from `MCP_KEYSTORE_PATH` | File path | `/var/lib/illumio-mcp/audit.db` |

Default path is `<keystore_directory>/audit.db`. If `MCP_KEYSTORE_PATH` is also unset, defaults to `./data/audit.db`.

---

## Confirm tokens

Required for HTTP auth mode (the server refuses to start without `MCP_CONFIRM_HMAC_KEY` when auth is enabled).

| Var | Required when | Default | Format | Example |
|---|---|---|---|---|
| `MCP_CONFIRM_HMAC_KEY` | HTTP auth mode | — | Base64 of 32 random bytes | (generate — see below) |
| `MCP_CONFIRM_TTL_SECONDS` | Optional | `120` | Integer | `300` |
| `MCP_CONFIRM_JTI_PATH` | Optional | Derived from keystore dir | File path | `/var/lib/illumio-mcp/jti.db` |
| `MCP_CONFIRM_FRESH_AUTH_SECONDS` | Optional | unset | Integer | `300` |

`MCP_CONFIRM_FRESH_AUTH_SECONDS` requires the JWT's `auth_time` claim to be within this many seconds of the `/confirm` request. When set, the user must have re-authenticated recently before they can mint a confirm token — the strongest prompt-injection defense. Requires the IdP to issue `auth_time` (Entra and Okta do for OIDC flows).

---

## Request limits

| Var | Default | Meaning |
|---|---|---|
| `MCP_MAX_BODY_BYTES` | `4194304` | largest request body any route accepts; `/setup` and `/confirm` are capped at 64 KB regardless |
| `MCP_PREAUTH_RATE_LIMIT` | `120` | requests per minute per client address on `/mcp`, `/confirm`, `/setup`, counted before authentication (behind one reverse proxy this is a shared budget) |
| `MCP_RATE_LIMIT_SETUP` | `10` | per-subject requests per minute to `/setup`, alongside `MCP_RATE_LIMIT_CONFIRM` and `MCP_RATE_LIMIT_MCP` |
| `MCP_JWKS_TIMEOUT_SECONDS` | `5` | how long one JWKS fetch may take; validation as a whole gets this plus two seconds |
| `MCP_MAX_INFLIGHT_PER_SUBJECT` | `8` | concurrent tool calls one subject may have running; a timed-out call counts until its deadline stops it |

---

## Optional integrations: Console, unified traffic, cloud inventory

Three features that exist only when configured. Unconfigured, their tools are
not advertised, not routable and absent from the tool reference; a feature
whose variables are all set switches its tools on at the next start.

| Var | Feature | Required when | Meaning |
|---|---|---|---|
| `CONSOLE_HOST` | `console`, `cloud-traffic` | either feature | the tenant's Console, e.g. `se13.illumio.ai` (tenant specific; not derivable from the PCE host) |
| `API_KEY` / `API_SECRET` | `console` | — | the PCE key above; it must hold the Owner role in the Console |
| `CONSOLE_TLS_VERIFY` | `console` | optional, default `true` | `false` for a private Console with its own CA |
| `CLOUD_TRAFFIC_API_KEY` / `CLOUD_TRAFFIC_API_SECRET` | `cloud-traffic` | the feature | a **Unified Console service account** (Console › Access › Service Accounts, role Viewer). Not a user key, not a CloudSecure key |
| `CLOUD_TRAFFIC_API_HOST` | `cloud-traffic` | optional | only if the traffic API is served somewhere other than `CONSOLE_HOST` |
| `CLOUD_API_HOST` | `cloud` | the feature | e.g. `https://cloud.illum.io` |
| `CLOUD_API_KEY` / `CLOUD_API_SECRET` | `cloud` | the feature | a CloudSecure service-account key pair |
| `CLOUD_TENANT_ID` | `cloud` | the feature | the tenant the key belongs to (sent to the traffic API too when set) |
| `CLOUD_TLS_VERIFY` | `cloud` | optional, default `true` | `false` for a private endpoint with its own CA |
| `MCP_HIDE_FEATURES` | all | optional | comma-separated feature names to switch off while still configured, e.g. `cloud,cloud-traffic,console` |

| Feature | Adds | Page |
|---|---|---|
| `console` | 18 `console-*` tools: users, roles, service accounts, API keys, external groups, access restrictions, settings, access review | [Illumio Console](console.md) |
| `cloud-traffic` | 3 tools: unified PCE + cloud traffic queries and download | [Cloud Platform](cloud-platform.md), with the step-by-step service-account setup |
| `cloud` | 3 tools: cloud inventory and labeling | [Cloud Platform](cloud-platform.md) |

### Full example (stdio, everything on)

```bash
# --- PCE (required) --------------------------------------------------------
PCE_HOST=demo100.illum.io
PCE_PORT=443
PCE_ORG_ID=1
API_KEY=api_...                    # a PCE API key (user or service account)
API_SECRET=...
PCE_TLS_VERIFY=true

# --- Illumio Console: feature `console` -------------------------------------
CONSOLE_HOST=se13.illumio.ai       # reuses API_KEY/API_SECRET; Owner role in the Console
CONSOLE_TLS_VERIFY=true

# --- Unified traffic: feature `cloud-traffic` --------------------------------
# A Unified Console service account (Console > Access > Service Accounts,
# role Viewer). Served by CONSOLE_HOST.
CLOUD_TRAFFIC_API_KEY=api_...
CLOUD_TRAFFIC_API_SECRET=...

# --- Cloud inventory and labeling: feature `cloud` ---------------------------
CLOUD_API_HOST=https://cloud.illum.io
CLOUD_API_KEY=cloud_...            # a CloudSecure service account
CLOUD_API_SECRET=...
CLOUD_TENANT_ID=...
CLOUD_TLS_VERIFY=true

# --- server knobs (defaults shown) -------------------------------------------
MCP_LOG_LEVEL=INFO
MCP_TOOL_TIMEOUT_SECONDS=300
MCP_PCE_REQUEST_TIMEOUT=30
MCP_PCE_RETRIES=1
```

With all four blocks set the server advertises 56 + 18 + 3 + 3 = 80 tools;
with the PCE block alone, 56. The same values go in the `env` block of a
Claude Desktop or Claude Code MCP entry, or in the file passed to
`uvx --env-file`.

---

## Generate all the secrets at once

```bash
echo "MCP_KEK=$(python -c 'import os, base64; print(base64.b64encode(os.urandom(32)).decode())')"
echo "MCP_CONFIRM_HMAC_KEY=$(python -c 'import os, base64; print(base64.b64encode(os.urandom(32)).decode())')"
```

Store the output in your secrets manager or KMS. Never commit these values to version control.
