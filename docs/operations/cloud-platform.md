---
title: Cloud Platform (optional)
layout: default
nav_exclude: true
search_exclude: true
---

# Illumio Cloud Platform integration

Optional, configuration-enabled, and deliberately not on the front page. Two
features, because the platform wants two identities ("Illumio Platform APIs
for Cloud", March 2026):

| Feature | Tools | Identity | Auth |
|---|---|---|---|
| `cloud` | inventory, labeling | a **Cloud (CS) service account** | `Authorization: Basic` + `X-Tenant-Id` |
| `cloud-traffic` | unified traffic (FQS), served by the **Console host** (`<tenant>.illumio.ai`) | a **Unified Console service account** — Console › Access › Service Accounts, role Owner/Admin/Viewer | `x-api-key` + `x-api-secret` |

When a feature's variables are set its tools exist; when any is missing the
server behaves as if the feature had never been written -- not advertised,
calling one is an ordinary unknown tool, and the public tool reference does
not list it. A tenant with only the Cloud key gets inventory and labeling and
no traffic tools, rather than three tools that answer 500.

| Var | Feature | Meaning |
|---|---|---|
| `CLOUD_API_HOST` | both | e.g. `https://cloud.illum.io` |
| `CLOUD_API_KEY` / `CLOUD_API_SECRET` | `cloud` | the Cloud service-account key pair |
| `CLOUD_TENANT_ID` | `cloud` (sent to FQS too when set) | the tenant the key belongs to |
| `CONSOLE_HOST` | `cloud-traffic` | the Console host, e.g. `se13.illumio.ai`; shared with the Console tools |
| `CLOUD_TRAFFIC_API_HOST` | `cloud-traffic` | optional override of the host FQS is called on |
| `CLOUD_TRAFFIC_API_KEY` / `CLOUD_TRAFFIC_API_SECRET` | `cloud-traffic` | the Unified Console service-account key pair |
| `CLOUD_TLS_VERIFY` | both | optional, `false` for a private endpoint with its own CA |
| `MCP_HIDE_FEATURES` | both | optional, `cloud,cloud-traffic` hides them even when configured |

**Why two keys.** Sent the Cloud key over Basic auth, FQS passes the gateway
and fails inside: `500 Failed to authenticate user with Core` on create,
`500 Failed to read CSI value` on list. For a month that read as an
entitlement problem. It is an identity problem: the Unified Traffic API joins
PCE and cloud flows and needs a caller Core knows, which a Cloud service
account is not. The tools now say so when they see either error.

**Why the Console host, and why a service account.** Measured 2026-12-08:
`cloud.illum.io` answers 401 to any key in `x-api-key`; the Console host
answers the FQS path with a JSON *Service account does not exist* for a key it
has not issued -- an FQS-aware auth layer -- and HTML 404 to Basic auth. The
check is literal: a **user** API key (the kind most `.env` files carry, and the
kind the Console's own API accepts with the Owner role) is refused by name,
because it is not a service account. A key created in the Cloud UI (`cloud_…`)
is refused the same way. The key FQS wants is issued by Console › Access ›
Service Accounts; it is an ordinary `api_…` pair, the same kind the PCE uses,
and the Viewer role is enough for the three tools.

**Response shapes differ from the document.** `info` is a list on the list
endpoint and a dict on create; an empty list endpoint answers `{}`. The tools
accept both.

Both clients carry the same bounded retry and timeout policy as the PCE
client.

## Setting up unified traffic, step by step

Three steps: one in the Illumio Console, one check on the tenant, one in the
MCP configuration. Ten minutes if the tenant is already unified.

**1. Create a service account in the Console (once per tenant).**
`https://<tenant>.illumio.ai` › **Access › Service Accounts › Create**.

| Field | Value |
|---|---|
| Name | anything you will recognise in an access review, e.g. `illumio-mcp-traffic` |
| Role | **Viewer** -- enough for all three tools (measured). Owner or Admin add nothing here |
| Access restriction | *None* (the only option for service accounts) |
| API key expires in | your policy; the default is never |

Save, then copy the **Authentication Username** (`api_…`) and the **Secret**.
The secret is shown once.

What does *not* work, so nobody loses a day to it: a **user** API key, even
with the Owner role -- FQS refuses it by name; a **CloudSecure** service
account (`cloud_…`) -- that one is for inventory and labeling; the PCE host
or `cloud.illum.io` as the endpoint -- FQS is served by the Console host.

**2. Check the tenant is unified.** The Console must be the one that fronts
your PCE, and for cloud flows to appear beside PCE flows the CloudSecure
tenant must be bound to that same Console. Both are Illumio-side onboarding,
not something the server can do. The quick tell: with your PCE API key, `GET
https://<tenant>.illumio.ai/api/public/v3/service_accounts` over Basic auth
answers 200 when the Console fronts that PCE.

**3. Configure the server.** Add to the environment the server runs with --
`.env` for stdio, the `env` block of your Claude Desktop or Claude Code MCP
entry, or the container environment:

```json
"env": {
  "PCE_HOST": "demo100.illum.io",
  "PCE_PORT": "443",
  "PCE_ORG_ID": "1",
  "API_KEY": "api_…",
  "API_SECRET": "…",

  "CONSOLE_HOST": "se13.illumio.ai",
  "CLOUD_TRAFFIC_API_KEY": "api_…",
  "CLOUD_TRAFFIC_API_SECRET": "…",

  "CLOUD_API_HOST": "https://cloud.illum.io",
  "CLOUD_API_KEY": "cloud_…",
  "CLOUD_API_SECRET": "…",
  "CLOUD_TENANT_ID": "…"
}
```

The last four are the separate `cloud` feature (inventory and labeling) and
are optional for traffic. Restart the server: stdio reads its environment at
start.

**Check it worked.** Ask the session to run `cloud-get-traffic-queries`.

| Answer | Meaning |
|---|---|
| `{"total_queries": 0}` or a list | configured correctly; on a fresh account the list is empty |
| the tool is not in the list | one of `CONSOLE_HOST`, `CLOUD_TRAFFIC_API_KEY`, `CLOUD_TRAFFIC_API_SECRET` is unset, or `MCP_HIDE_FEATURES` hides it |
| an error with a `hint` naming the Unified Console service account | the key is the wrong kind (user key or CloudSecure key) |
| `Service account does not exist` | same: the Console did not issue this key |

Then the normal flow: `cloud-create-traffic-query` with `start_date` and
`end_date` (ISO-8601) and optional label filters, `cloud-get-traffic-queries`
until the status is `completed` (a one-day query on a 200-workload estate
completes in seconds), `cloud-get-traffic-flows` with the `query_id`.

---

| Tool | Access | Does |
|---|---|---|
| `cloud-get-resources` | read | the inventory's shape by default (`summary`: counts by cloud, account, category, object type, region; label coverage; 5 sample rows); `compact` pages 100 rows with labels as columns, `full` pages 25 raw resources, both continued with `page_token`; every filter narrows every mode |
| `cloud-assign-labels` / `cloud-remove-labels` | write (operator, admin) | label assignments by `csp_id`; the response lists `failed_resources` |
| `cloud-get-traffic-queries` | read | unified-traffic (FQS) async query statuses |
| `cloud-create-traffic-query` | write | create an async FQS query |
| `cloud-get-traffic-flows` | read | download a completed query, grouped by endpoint pair, port, protocol and decision |

Verified 2026-11-08 on a live tenant: inventory lists 4,532 resources with
labels as columns. Verified 2026-12-08 with a Console service account (Viewer):
list, a one-day query (601 matches, 400 flows, completed within seconds) and
download, with and without `X-Tenant-Id`. FQS with the Cloud key answered the
two 500s above -- the wrong identity, not the tenant.
