# Changelog

Notable changes to the Illumio MCP server.

This file is **read by the server itself**. A long-running MCP session caches
`tools/list` at connect time and forms assumptions about how tools behave from
the responses it has seen. When the server is updated underneath it, neither the
cache nor those assumptions are refreshed — the session keeps calling tools the
old way and silently gets different answers.

So a session can ask, without reconnecting:

- tool `get-server-changelog` — what changed, optionally `since` a version
- resource `illumio://changelog` — the same content for resource-reading clients

Each release lists **Unlearn** entries: assumptions a session formed against an
earlier build that are now wrong. Those matter more than the feature list —
a new tool is discoverable, a changed contract is not.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.18.0] — 2026-12-17

### Security

Nine findings from a repository-wide static scan (codex/daybreak, revision
`6a324a1`, 17 Dec 2026), each verified against the code first. Eight fixed;
DNS rebinding of an accepted `pce_host` stays a documented gap by decision.
`docs/security-model.md` carries the table.

- **Caller HREFs are bound to the caller's organisation.** Every tool that
  took an `href`, `ruleset_href`, `cluster_href` or `profile_href` built its
  request from it unchanged. With a credential that spans organisations an
  operator could update or delete another organisation's service, rule or
  container profile. `require_href` now refuses anything outside
  `/orgs/<the client's org>/`, anything that is not the expected collection,
  and any absolute URL, encoded path or query string -- before a request
  exists. Reader paths that used the process-global `PCE_ORG_ID` derive the
  organisation from the client instead.
- **Console identity and credential writes are admin-only and need a
  confirm token.** The backend key holds Owner; an operator creating a service
  account through it left with a durable Owner credential. The ten writes
  (users, service accounts and key rotation, access restrictions, external
  groups) are now `admin` with `requires_confirm`. Reads are unchanged.
- **Request bodies are bounded before any route parses them.** `/setup` and
  `/confirm` are plain routes outside the MCP session manager's own limit and
  read whatever arrived. An outermost middleware answers 413 before parsing:
  64 KB for those two, 4 MB elsewhere (`MCP_MAX_BODY_BYTES`). `/setup` is
  rate-limited at 10/min like `/confirm`.
- **Redirects are refused on every outbound session** (PCE, Cloud, Console).
  None of those APIs redirects; following one carried the request, credentials
  attached, to a destination the host guard never saw.
- **Unknown JWT key IDs no longer cost a JWKS fetch each.** An unsigned
  `kid` triggered a synchronous refresh inside the event loop, ahead of the
  limiter. Misses are cached for 60 s, refreshes are single-flight, the fetch
  is bounded (`MCP_JWKS_TIMEOUT_SECONDS`, 5 s), validation runs off the loop
  with a timeout, and a per-address limiter sits before authentication
  (`MCP_PREAUTH_RATE_LIMIT`, 120/min).
- **Timed-out tool calls stop working.** The handler thread cannot be
  cancelled; the async-query poll loop now reads the call's deadline and
  stops at it, and each subject may have at most `MCP_MAX_INFLIGHT_PER_SUBJECT`
  (8) calls running.
- **`/setup` enforces the same policy as `register-pce-credentials`:**
  operator or admin, and the host goes through the SSRF guard before anything
  is stored.

### Unlearn

- **An HREF from another organisation is refused, not forwarded.** A session
  used to receive whatever the PCE answered; it now receives `invalid_href`
  naming the organisation mismatch. Pass HREFs from this PCE's own listings.
- **Operators no longer have the Console write tools.** `console-create-*`,
  `console-update-user`, `console-delete-*` and
  `console-rotate-service-account-key` need the admin role and a confirm
  token; an operator sees them as `forbidden`.
- **A tool call that times out is no longer silently still running.** Work
  stops at the deadline; a repeat of the call starts fresh.
- **`get-pce-capacity` reports a 3xx as the status it is** instead of the
  redirected destination's body.

---

## [0.17.2] — 2026-12-11

Two fixes from David Killian (#96, #97).

### Fixed

- **FQDN IP lists accept nested wildcards** (`*.*.cdp.microsoft.com`). The PCE
  takes one `*` per DNS label and Microsoft publishes Windows Update and CDP
  endpoints in that form; the shape check allowed a single leading `*.` and
  refused the rest. Any number of leading `*.` labels is accepted. (#96)

- **Several IPs in one traffic include filter are ORed.** A list made only
  of IPs / CIDR blocks became one AND-block, and one endpoint has one address,
  so `["9.46.172.20", "9.46.168.13"]` could never match and silently returned
  nothing. Each address is now its own block. Any other mix (label + IP,
  labels only) is still ANDed, and caller-built `[[...]]` blocks are untouched.
- **CIDR blocks work as traffic filters** (`"9.46.168.0/24"` -> `ip_address`),
  on include and exclude. They fell through every resolver branch and the
  SDK's inet_aton parser rejected them.
- **`get-traffic-flows` no longer clamps the PCE query to 500 flows.** It
  groups (`group_by`) before responding, yet asked the PCE for only
  `MCP_BUG_MAX_RESULTS` rows, so the grouping covered whatever 500 flows
  Explorer returned first -- on a busy POC tenant under a day of a 30-day
  window. It now pulls `max_results` (default 10,000, ceiling
  `MCP_QUERY_MAX_RESULTS`) and still returns at most 500 grouped rows, busiest
  first. New response fields `pce_max_results` and `pce_cap_hit`.
- `get-traffic-flows-summary`'s truncation note named the response cap (500)
  as the "server ceiling" for `max_results`; it names `MCP_QUERY_MAX_RESULTS`.

### Unlearn

- **`get-traffic-flows` `total_pce_flows: 500` no longer means the PCE stopped
  there.** The query is wider now; check `pce_cap_hit`. `returned_rows` is
  still at most 500.
- **A list of IPs in `include_*` means any of them**, not all of them.

---

## [0.17.1] — 2026-12-08

### Fixed

- **`cloud-get-resources` answers with the shape of the inventory, not 500
  rows.** On a 4,571-resource tenant the default returned 500 resources, which
  at full detail (5 KB each) hit the 800 KB response cap and was refused by the
  client: "result exceeds maximum allowed tokens". The default is now
  `detail_level=summary` -- counts by cloud, account, category, object type and
  region, label coverage, five sample rows; 4 KB for that tenant. `compact`
  pages 100 rows and `full` 25, both with `next_page_token` and `page_token`
  for continuation, bounded at 200 KB rather than the global cap. A page cut to
  fit the budget withholds its continuation token with a note, because a token
  pointing past the dropped rows would skip them silently.

### Unlearn

- **`cloud-get-resources` with no `detail_level` is a summary.** A session that
  parsed `columns`/`data` from the default call must ask for `compact`; one
  that wanted everything must page with `page_token` instead of raising
  `max_results`.

---

## [0.17.0] — 2026-12-08

Illumio Console and unified traffic together: the Console's own API, and the
traffic API that turned out to live on the Console host and want a Console
service account.

### Added

- **Illumio Console tools, configuration-enabled.** The Console
  (`https://<tenant>.illumio.ai`, API `/api/public/v3`) owns what moved out
  of the PCE: users and their roles, external (IdP) groups, service accounts,
  API keys, access restrictions and the tenant's authentication, session and
  API-key settings. It authenticates with the PCE API key, so one setting
  turns the feature on; without it the server behaves as if the tools had
  never been written, like the Cloud Platform set. Eighteen tools: eight
  reads including `console-access-review` (who holds Owner, inactive users,
  MFA and SSO state, keys that never expire or were never used or outlive the
  key policy, unrestricted service accounts) and ten writes for users,
  service accounts and their keys, access restrictions and external groups.
  A duplicate is answered as a conflict with the existing id, never adopted.
  Verified on a live tenant, reads and the write lifecycles. Configuration is
  in `docs/operations/console.md`, intentionally outside the navigation.

### Fixed

- **Unified traffic (FQS) authenticates as a Unified Console service
  account.** "Illumio Platform APIs for Cloud" (March 2026) gives the traffic
  API its own identity -- a Console service account in `x-api-key` /
  `x-api-secret` -- where inventory and labeling take the Cloud service
  account over Basic auth. We sent the Cloud key to both, and FQS answered
  `500 Failed to authenticate user with Core` on create and `500 Failed to
  read CSI value` on list, which read as an entitlement problem for a month.
  It is also served by the Console host (`CONSOLE_HOST`, the same one the
  Console tools use), not by `cloud.illum.io`, which answers 401 to any
  Console key. The three `cloud-*-traffic-*` tools are now the
  `cloud-traffic` feature, configured by `CONSOLE_HOST` plus
  `CLOUD_TRAFFIC_API_KEY` / `CLOUD_TRAFFIC_API_SECRET`; the tools name the
  fix when they see either error. The check is literal: a user API key is
  refused by name ("Service account does not exist"), however many roles it
  holds; the key must be issued by Console > Access > Service Accounts, and
  Viewer is enough. Verified live: list, a one-day query (601 matches, 400
  flows) and download.

- **`cloud-create-traffic-query` no longer fails on a successful create.**
  The platform answers create with `info` as a dict where the document shows
  a list, and an empty list endpoint answers `{}`; indexing `[0]` into the
  dict became "missing required argument 0". Both shapes are accepted, and
  flow rows now carry `process_name`, `user_name` and `origin`.

### Unlearn

- **A tenant configured with only `CLOUD_API_*` no longer has the three
  traffic tools.** They appear when the Console service-account key is set.
  Inventory and labeling are unchanged.

---

## [0.16.0] — 2026-12-06

### Added

- **EC2 and the rest of AWS are attributed.** `aws-ec2` and `aws` join the
  table. EC2 was excluded as "somewhere in AWS, not worth the bytes" until a
  live estate showed 67 of one user's 109 external destinations were EC2
  addresses -- unattributed, each its own bucket. Coarse is better than 67
  anonymous hosts: that user now has 36 external destinations, one of them
  `aws-ec2`. `aws-ec2` yields any prefix a named service also claims (AWS lists
  `15.177.0.0/18` under both EC2 and Route 53 health checks); `aws` is the
  `AMAZON` superset minus everything named, so nothing is published twice.

- **Twelve more providers**, each from its own list: `oracle-cloud`,
  `digitalocean`, `linode` (clouds, ambiguous); `zscaler`, `okta`, `datadog`,
  `stripe`, `stripe-webhooks` (vendor-published, likely); `apple` and `meta`
  (RDAP, likely). Okta and Stripe webhooks are addresses the vendor connects
  **from**, so a hit as a source is the vendor reaching a workload --
  `docs/operations/destination-attribution.md` has the direction table.

### Changed

- **Every bucket is collapsed** -- adjacent and contained prefixes merged --
  before it ships. Same address space, a third of the entries: S3 1,155 -> 745,
  Google Cloud 1,153 -> 495, Okta 6,571 -> 2,278. The table is 40 providers,
  11,184 prefixes, 315 KB (was 28 / 4,331 / 125 KB) and loads in under
  half a second. Lookup is unaffected: a merged supernet is still shorter than
  any more-specific range another provider holds inside it.

- **The refresh retries rdap.org.** It answers 429 after about ten quick
  lookups and resets connections under load; the table now has ten RDAP seeds.
  Unretried, a vendor shipped with part of its space or none of it -- two of
  Meta's five blocks on the first run.

### Unlearn

- **An EC2 address now attributes as `aws-ec2` (ambiguous)**, not nothing. A
  session that read "no attribution" as "unknown host" should read `aws-ec2`
  as "a tenant on AWS, which one is not knowable from the address". Cursor,
  Slack and anything else that resolves into EC2 now reports as `aws-ec2`.
- **Identity-graph external destinations shrink again.** Hosts that were
  separate `1.2.3.4 (internet)` entries collapse into `aws-ec2 (internet)`,
  `oracle-cloud (internet)` and so on; `external_destinations` drops
  accordingly. The per-address view is still in `get-traffic-flows`.
- **Range counts in the table are collapsed counts.** `aws-s3` at 745 is the
  same address space as Amazon's 1,155 published prefixes, not a subset.

---

## [0.15.0] — 2026-11-10

### Added

- **`get-traffic-fingerprint`: a snapshot of traffic shape, and the drift
  since an earlier one.** For the org, one environment (`scope: {env}`) or
  one app (`scope: {app, env}`): the source x destination x service keys of
  one window with the decision set each was seen with, and per-app shape
  (peers in and out, external destinations and sources, services, blocked
  share, attributed providers). `baseline` (a fingerprint this tool returned
  earlier) or `baseline_days` (the N days before the window, a second query)
  turns it into a compare: new, changed and gone keys, drift per app, the
  peers and providers that came and went. The rules are illumio-tui's
  traffic and snapshot compare, so the two agree: identity never counts, no
  `first_detected`, truncation and unequal windows are warned because they
  inflate `new` or `gone`, and a compare across another PCE, org, scope or
  identity axis is refused. The default window is exactly `lookback_days`
  long and ends now, so `baseline_days` equal to it compares like for like.
  Documented in `docs/traffic-analysis.md`.

## [0.14.0] — 2026-11-09

### Added

- **Optional, configuration-enabled integrations.** `ToolSpec` gained a
  `feature` field; a tool with one is visible only while its feature is
  configured -- not advertised, not routable, not in `docs/tools.md` otherwise.
  The first such feature is the Illumio Cloud Platform set from the
  `feature/cloud-platform-api` branch, ported onto the current registry and
  context, with the server's bounded waits and the auth model the platform
  actually accepts. Configuration is in `docs/operations/cloud-platform.md`,
  intentionally outside the navigation.

- **AI agents reaching your workloads are attributable.** Six providers from
  vendor-published egress lists, all `likely`: `openai-gptbot` (12),
  `openai-searchbot` (33), `openai-chatgpt-user` (235), `openai-agents` (6
  addresses OpenAI lists under more than one agent), `perplexity-bot` (13),
  `perplexity-user` (10) and `google-user-fetchers` (504). A hit on one of
  these as a *source* means an AI agent fetched from the workload;
  `find-unknown-endpoints` reports it as `likely_provider` with no new code.
  Table: 21 -> 28 providers, 3,518 -> 4,331 ranges.

  Surveyed before adding: the AI *APIs* themselves -- OpenAI, Mistral,
  Perplexity, xAI, Groq, Together, Replicate, Stability, OpenRouter
  (Cloudflare), DeepSeek, Hugging Face (CloudFront), Cohere, ElevenLabs,
  Fireworks, Ollama (Google Cloud), Cursor (EC2) -- are not attributable by
  address and the table still says nothing about them. Anthropic and GitHub
  Copilot already were.

### Fixed

- **The weekly range refresh explains itself when it cannot open a PR.** It
  failed on 2 and 4 Nov at the last step -- the repository did not allow
  Actions to create pull requests -- after generating a correct table. The
  job now names the cause, the one-time setting, and the branch holding the
  refreshed table.
- **`.gitignore` `data/` is anchored to the repo root**; it also matched
  `src/illumio_mcp/data`, where the attribution table lives.

### Docs

- **Install and run with `uvx`, no clone**: `uvx --env-file <env> --from
  "git+https://github.com/alexgoller/illumio-mcp-server@v0.13.1" illumio-mcp`,
  for the shell, Claude Code (`claude mcp add … -- uvx …`) and Claude Desktop
  (absolute path to `uvx`). The wheel carries the attribution data;
  `--env-file` replaces the repository `.env`. Verified end to end.

### Unlearn

- **A `likely_provider` of `openai-*` on a SOURCE is an agent, not an API
  call.** Nothing in the table attributes traffic *to* OpenAI; that goes to
  Cloudflare and is reported as `cloudflare-fronted`.

---

## [0.13.1] — 2026-10-31

### Fixed

- **FQDN IP lists can be created and updated.** They never could: the
  handler required `ip_ranges` (an FQDN-only call died with
  `KeyError: 'ip_ranges'`), and it forwarded the schema's single `fqdn`
  string under that name, which the PCE rejects with 406 *additional
  properties ["fqdn"] outside of the schema* -- the field is `fqdns`, a list
  of `{fqdn, description}`. `create-iplist` and `update-iplist` now take
  `fqdns` (strings or objects), `ip_ranges` is optional, at least one entry
  is required, and each FQDN is checked for shape before the PCE sees it.
  Responses carry `fqdns` as data. Verified live on demo100: FQDN-only create,
  read-back, update, and the old `fqdn` spelling, which still works.

### Unlearn

- **`create-iplist` / `update-iplist` take `fqdns`, a list; `fqdn` is a
  deprecated alias.** A session that passed `fqdn` and saw 406 or
  `KeyError` was never wrong about the PCE -- the server was.
- **`ip_ranges` is no longer required on `create-iplist`.** An FQDN-only
  list is a normal list.
- **The create/update responses say `fqdns`, not `fqdn`** (which was always
  `null`).

---

## [0.13.0] — 2026-10-30

### Added

- **`collect-compliance-evidence`** (#54) -- audit evidence for segmentation
  controls, per app/env scope pair, from **active** policy and observed
  traffic. Runs the framework-independent tests of the
  illumio-compliance-evidence skill server-side and returns, per test and per
  pair, `{result: PASS|FAIL|EXCEPTION|NOT_TESTED, measured, rows, evidence}`:
  - T1 inventory (one workload pull per pair, both labels in one AND block),
    T2 100% full enforcement, T3 VEN health (active, heartbeat under 24h,
    synced or applied, no health errors), T4 unmanaged in scope.
  - T5 providing rules described, T6 no broad consumer (all-workloads with
    `unscoped_consumers` or in an unscoped ruleset; an IP list named or ranged
    0.0.0.0/0 or ::/0), T7 admitted services with port ranges and **service
    objects expanded to ports** from the services list, cleartext ports
    flagged, compared to `approved_services` when given.
  - T8 inbound crossings with intra-scope rows dropped, zero potentially
    blocked, blocked rows and connections, a per-day timeline with the spike
    rule; T9 outbound crossings, public destinations first; T11 pending draft
    changes filtered to the pair's rulesets; T14 events and flows in window.
  - `scope: [{app, env}]` resolved to hrefs, `pversion` (default active, echoed
    as `policy_version`), `lookback_days` or `start_date`/`end_date`,
    `approved_services: [{port, proto, direction, justification}]`, `tests`
    subset, `max_results`, `max_rows`. Output carries `overall` (worst of FAIL,
    EXCEPTION, NOT_TESTED, PASS), `queries`, `window`, `scope` with workload
    counts, and `not_run` for T10, T12, T13 with the reason. No framework
    mapping; that stays in the `illumio://compliance/*` resources.
  - A capped pull never yields PASS: a clean capped result is EXCEPTION, a
    violation in one is FAIL. An unknown scope label is an error.
- **`nis2`** in `compliance-check`'s framework enum and the
  `illumio://compliance/nis2` resource: Directive (EU) 2022/2555 Art 21(2)
  and Implementing Regulation (EU) 2024/2690 Annex 3.2, 6.7, 6.8, 11 and 12.4
  mapped to the evidence the tools produce.
- `raw_flows_to_dataframe` takes an optional `label_map` so a tool issuing
  several queries per call reads the label list once.

- **`get-events` carries what an auditor needs** (#55). Each event now has
  `created_by` as `{type: user|agent|system, username, href}`,
  `resource_changes` as `[{resource_type, href, name, change_type, changes}]`
  -- which ruleset, rule, deny rule, workload or IP list changed, and the
  before/after the PCE recorded -- `notifications` as
  `[{notification_type, info}]`, and `action` as
  `{api_endpoint, api_method, src_ip, http_status_code}`. Empty lists are
  omitted.
- **`event_type` takes a list** (OR) and a new **`kind`** filter names the
  groups an audit trail asks for: `policy` (provisioning, ruleset / rule /
  deny rule / IP list / service create-update-delete), `enforcement`
  (workload updates whose changes name `enforcement_mode`), `ven`
  (pairing, unpairing, tampering) and `auth` (login, logout, 403s). The PCE
  filters on one `event_type` per request, so a list or kind is one request
  per type, merged newest-first and capped at `max_results`;
  `event_types_queried` and `truncated` say so. The strings are in
  `tools/infra.py::EVENT_KINDS`, each marked verified or expected.
  Verified on demo100 (26.30): `rule_set.*`, `sec_rule.create/delete`,
  `deny_rule.*`, `ip_list.*`, `service.*`, `workloads.bulk_update`,
  `request.authorization_failed`. Expected (Illumio's documented names, not
  seen inside that PCE's 30-day retention): `sec_policy.create/restore`,
  `sec_rule.update`, `workload.update`, `agent.*`, `workloads.unpair`,
  `user.*`. `event_types_unverified` lists them per call.
- **`get-rulesets` passes through `created_at`, `updated_at`, `update_type`,
  `created_by` and `updated_by`** on every ruleset and rule (allow, deny,
  override_deny) when the PCE sends them. Actors are `{username, href}`; the
  username comes from `GET /users` (root-level, org-owner only) and is null
  when that key may not list users or the href is a service account.
  "When was this rule last changed, by whom" is now answerable from policy.

- **`find-unknown-endpoints`** (#48) -- which IP addresses show up in traffic
  that the PCE does not know as a workload at all, and what they do. Unknown
  means Explorer attached no workload to that side of the flow **and** the IP
  is not an interface address of any inventoried workload, managed or
  unmanaged. One Explorer pull over the window (allowed, potentially blocked,
  blocked), one workload inventory pull, one draft IP-list pull, each with its
  own truncation flag.
  - Per endpoint: `fqdn`, `address_class` (private, public, link_local,
    multicast, broadcast, loopback), `ip_lists` (named lists containing it,
    exclusions honoured, the `0.0.0.0/0` default list dropped),
    `likely_provider` for public addresses, `neighbourhood` (the /24 or /64
    shared with N managed workloads), `as_source` / `as_destination` blocks
    (connections, flows, peer workloads, peer apps as `app (env)`, top-10
    ports with an `admin` flag, policy mix, first/last seen,
    `allowed_into_enforced`), `peers_enforced`, and `profile` shapes with
    their evidence: `scanner`, `fan_in_server`, `admin_reach`, `high_volume`,
    `single_peer`. Thresholds match the illumio-unknown-endpoints skill's
    rubric.
  - `ip` profiles one address: Explorer is filtered to it server-side (one
    query per direction), the peer x port table is complete, and a `timeline`
    reuses the timeline tool's bucketing and spike rule (1h up to two days,
    else 1d). An inventoried address is answered as `known` without a query.
  - Noise classes are counted in `totals.noise_endpoints` and listed only with
    `include_noise`. Unlabelled workloads are counted, not profiled.
  - Not verified against a live PCE yet; the fixture estate in
    `tests/test_unknown_endpoints.py` is the contract.

- **`get-iplists` answers as data** (#49). `ip_ranges` is
  `[{from_ip, to_ip, exclusion, description}]` and `fqdns` is
  `[{fqdn, description}]`, the same move #45 made for rulesets.
  - `pversion: draft | active` (default draft), echoed as `policy_version`
    in the envelope, which keeps `ip_lists` and `total_count`.
  - `contains_ip: "10.20.30.40"` returns only the lists whose ranges contain
    that address, evaluated server-side with `ipaddress`: a `from_ip` may be
    a CIDR, a single address, or the start of a span to `to_ip`; exclusion
    ranges carve addresses back out; IPv4 and IPv6 never cross. Each
    returned list carries `matched_range`, and the argument is echoed as
    `contains_ip`. The existing `ip_address` filter is unchanged and is the
    PCE's substring match on the range text, which matches `10.20.30.4`
    against `10.20.30.40/32` and never looks inside a CIDR.
  - `is_default: true` on any list with an inclusion range equal to
    `0.0.0.0/0` or `::/0`, so a caller deciding whether an address is
    "covered by an IP list" can drop the built-in Any list.

### Changed

- The SIEM resource text named `enforcement_mode_changed`,
  `policy_provisioned` and `workload.unpaired` as event types. None of those
  exist; it now names `workload.update` / `workloads.bulk_update`,
  `sec_policy.create` and `agent.deactivate` / `workloads.unpair` and points
  at `get-events kind=`.

### Fixed

- **`compliance-check` no longer runs estate-wide on an unknown `app_name` or
  `env_name`.** It used to drop the label silently and report the whole
  estate as the app's result; it now returns `unresolved_label_filter` with
  the valid values. The match is exact, where the PCE matches `?value=` as a
  substring.
- The `_label_filter` docstring in policy.py said `[[a], [b]]` was the AND
  encoding, contradicting `label_refs.encode_label_filter` (and the code,
  which always produced `[[a, b]]`). The later live measurement in
  tests/test_label_filters.py is the ground truth: `[[a, b]]` is the
  intersection (23 hosts), `[[a], [b]]` the union (138). Docstring and code
  now agree; `_label_filter` delegates to `encode_label_filter`.

- **Traffic include filters accept IPs, IP-list/workload HREFs, FQDNs and
  transmission types** (#47). `include_sources` / `include_destinations` on
  `get-traffic-flows`, `get-traffic-flows-summary`, `get-traffic-timeline`,
  `discover-process-egress` and `build-identity-graph` documented those forms
  but only labels worked: the server nests entries into one AND-block, and the
  SDK parses filter strings only at the top level, so `["10.0.0.5"]` reached
  validation raw and failed with `Invalid value for include: [['10.0.0.5']]`.
  Every form is now resolved before nesting, the way labels already were:
  IPv4/IPv6 -> `ip_address`, `/ip_lists/` HREF -> `ip_list`, `/workloads/`
  HREF -> `workload`, FQDN -> `fqdn`, broadcast/multicast/unicast ->
  `transmission`. `exclude_*` keeps its flat shape.
- **An FQDN or transmission filter on the source side is a structured error**
  (`unsupported_source_filter`), not a PCE rejection of the whole query. The
  Explorer API only accepts those on destinations; the response names the
  offending filters and where they belong.

### Unlearn

- **`compliance-check` is a first look; evidence comes from
  `collect-compliance-evidence`**, which reads active policy and returns
  per-test results, not a score. Do not cite a `compliance_score` to an
  auditor.
- **`compliance-check` with a misspelt app or env now errors** instead of
  answering for the whole estate. A session that treated "0 findings" from a
  typo as a clean result was reading the wrong scope.

- **`get-events` `created_by` is an object now, not dict text.** It was
  `str()` of the PCE dict (`"{'user': {...}}"`, single quotes, not JSON).
  Read `created_by.username` and `created_by.type`; do not parse the string.
- **`notification_type` is gone from `get-events`.** It was always null (the
  field belongs to the SDK's NotificationEvent, not Event). The same value
  is in `notifications[].notification_type` when the PCE sends one.
- **`get-events` with a list or `kind` is several PCE requests.** A 500-event
  `max_results` on `kind=policy` is up to 17 requests of 500 each before the
  merge; bound it with `timestamp_gte`.

---

- **`find-unmanaged-traffic` means unlabelled, not unknown.** Its test is "no
  `app` label", so it lists an unlabelled VEN and drops a labelled unmanaged
  workload, and it carries no policy decision, FQDN, IP-list name or
  truncation flag. Use `find-unknown-endpoints` for addresses the PCE does not
  know; filter `find-unmanaged-traffic` against the inventory if you still use
  it for that.
- **An IP-list match is not an inventory entry.** `get-traffic-flows-summary`
  labels an external destination by its IP-list name, so on a PCE where the
  default list matches, every unknown destination collapses into one row
  named `Any (0.0.0.0/0 and ::/0)`. `find-unknown-endpoints` keeps `ip` as its
  own field and never cites the default list as coverage.

---

- **IP, FQDN and IP-list HREF strings in `include_*` now work; the object
  form is no longer needed.** `include_sources: ["10.20.30.40"]` and
  `include_sources: ["/orgs/1/sec_policy/draft/ip_lists/1"]` (with the
  default `exclude_workloads_from_ip_list_query: true`, the "endpoints that
  are not workloads" idiom) are the documented way. A session that learned to
  pass `{"ip_list": {"href": ...}}` dicts, or to give up on IP filters, can
  stop.
- **`include_sources` never accepted FQDNs or broadcast/multicast/unicast**,
  whatever the old description said; the PCE rejects them on the consumer
  side. Put them in `include_destinations` / `exclude_destinations`.

- **`ip_ranges` are objects now, not `IPRange(...)` text; a session that
  regexed `from_ip=` out of reprs can stop.** Same for `fqdns`, which were
  `FQDN(...)` strings. `get-iplists` also reads draft unless told
  `pversion: active`, and says which in `policy_version`; before, the
  version was implicit.

### Security

- **certifi >= 2026.10.18** for GHSA-6q48-6c7w-9gw2 / PYSEC-2026-4320
  (published 2026-10-20): earlier bundles trust emSign root CAs whose
  intermediate keys were compromised. certifi is the CA bundle this server
  uses to verify the PCE's TLS certificate, so a stale bundle is not a
  theoretical problem here. Transitive via requests; pinned as a constraint.
  OSV: 2 advisories -> 0.

### Docs

- **Claude Code setup in one command** -- `claude mcp add … -- uv --directory
  <repo> run illumio-mcp` -- in the README, the stdio-mode page and
  getting-started, with the scope flags explained and the `.env`-via-
  `--directory` behaviour spelled out. Verified end to end before writing.


## [0.12.0] — 2026-10-16

### Added

- **`get-pce-capacity`** -- how full the PCE is against its limits, from the
  endpoints that exist today, plus an honest probe of the one that is gated.
  - `traffic_flows/database_metrics`: flow storage and retention per source
    (server, endpoint, scanner, flowlink) as percent of each limit. Live on
    demo100 this surfaced endpoint retention at 135.7% of its 14-day limit.
  - `reports/time_series_statistics`: managed-workload count per day over the
    window, with earliest/latest/change. The spec lists two more properties;
    this PCE answers 406 `unsupported_property` for both, reported as such.
  - `events`: `soft_limit_exceeded` / `hard_limit_exceeded` counts and latest.
  - `/api/v2/object_limit_profiles` and `/api/v2/api_usage_limit_profiles`:
    the object-limit API. Root-level (no org in the path), absent from the
    published 26.3 and 26.4 OpenAPI specs, present in their audit-resource
    list, and it answers **403** to an org-scoped key while logging a
    `request.authorization_failed` event naming the endpoint. A 403 is
    reported as "exists, this key is not allowed" with the request id, a 404
    as "not on this PCE version", a 200 passed through raw with a best-effort
    soft/hard/current summary -- the shape is unknown until a key with access
    returns one.
  - `warnings` lists anything at or above 80% of a limit or above a soft
    limit; `headline` is the one-line answer.

### Security

- **mcp 1.29.1 -> 1.30.0** for GHSA-84m7-p3x7-pcfv (unbounded session
  accumulation in the Streamable HTTP transport, published 2026-10-15). This
  server runs the transport stateless, so sessions were never retained here;
  the floor is raised so nobody has to reason about that. OSV: 1 advisory -> 0.

### Unlearn

- **A 403 from the PCE is not "no such endpoint".** `get-pce-capacity`
  keeps 403 and 404 apart because that difference is the finding: the
  object-limit API is there, your key just cannot read it.
- **`include_object_limits: false`** exists because every probe without
  permission writes an audit event on the PCE; a scheduled check that cannot
  read the route should not fill the audit log with its own refusals.

---

## [0.11.1] — 2026-10-15

### Fixed

- **A dead PCE now produces an error in bounded time, not silence.** Reported
  from a Claude Desktop session: `tools/call` never answered. Reproduced over
  stdio against demo100, whose front end was answering **504 Gateway Timeout
  after ~18 s** on every request. The SDK's retry policy -- 5 retries, backoff
  2/4/8/16/32 s, 504 in the forcelist, 30 s per attempt, `Retry-After`
  honoured without a cap -- turned that into ~3 minutes per request, and
  `check-pce-connection` makes two: six minutes of nothing.
  - Every client the server builds now carries a bounded policy:
    `MCP_PCE_RETRIES` (1), `MCP_PCE_REQUEST_TIMEOUT` (30 s),
    `MCP_PCE_RETRY_AFTER_CAP` (15 s). Worst case for one request with the
    defaults is 61 s; measured against demo100's 18 s 504s, every tool now
    answers in 40-60 s with the status named, and a 504 carrying
    `Retry-After: 600` fails in about a second.
  - The dispatcher abandons a tool call after `MCP_TOOL_TIMEOUT_SECONDS`
    (300) and answers `{"error": "tool_timeout", "tool": ..., "after_seconds":
    ...}` pointing at `check-pce-connection`. The handler thread runs on; only
    the caller's wait is bounded.
  - `check-pce-connection` probes `GET /health` first and reports the HTTP
    status, round-trip time and how long it waited, as JSON; a failure says
    `PCE did not answer GET /health on host:port after N seconds: ... 504`.
  - Tool starts are logged at INFO. The server log recorded completions only,
    so a hung tool left no trace of which tool it was.
  - The test session's PCE probe is bounded too (one attempt, 10 s), so a down
    PCE skips the integration tests instead of stalling the suite for minutes.

### Unlearn

- **`check-pce-connection` returns JSON now** (`status`, `health_http_status`,
  `health_round_trip_ms`, `total_seconds`), not the string
  `PCE connection successful: True`.
- **A `tool_timeout` error is not a PCE error.** It means the server stopped
  waiting; the PCE may still be processing. Check it, then narrow the query.

---

## [0.11.0] — 2026-10-14

### Added

- **`MCP_PCE_MODE=hybrid`** (#17, Phase 3f). Per-user keystore first; users
  who have not registered -- or whose stored key cannot build a client --
  fall through to the shared service account. The dispatcher's
  `no_pce_credentials` gate never fires. `/setup`, `register-pce-credentials`
  and `delete-pce-credentials` work as in per-user mode, so a team can roll
  out on the shared key and let individuals opt into named attribution.

  The mode's real risk is the confused deputy -- "I thought that ran as me"
  -- so it is made visible in two places. The MCP audit log gains an
  `effective_pce_mode` column (`per_user` | `shared`, added in place to an
  existing database), and `check-pce-credentials-status` reports the mode
  that applied to **this request**: `shared` with an opt-in hint when
  unregistered, `per_user` with the host when registered, and `shared` with
  a warning when a row exists but could not be used. Startup refuses without
  both `MCP_KEK` and the `PCE_*` env.

### Unlearn

- **PCE-side audit in hybrid mode is mixed by design.** Some calls show the
  human, some the service account; neither is a bug. The MCP audit log is the
  record of which.
- **`check-pce-credentials-status` now always carries `mode`** (`per_user`,
  `shared`, `stdio`), in every PCE mode.

---

## [0.10.0] — 2026-10-13

What the `illumio-app-profile` skill (illumio-mcp-skills#1) needs to answer
"tell me everything about app X" in a handful of calls. Issues #43, #44, #45.

### Added

- **`get-traffic-timeline`** (#43) -- time-bucketed flow counts from ONE
  Explorer query. `bucket` is `15m` | `1h` | `6h` | `1d`, every bucket is
  present (zeros included), `split_by` adds a per-bucket breakdown by
  `policy_decision` or `direction`, and `spikes: true` applies the rule the
  skill and illumio-tui share: a bucket >= 3x the median of the non-zero
  buckets, with `worst` named by its multiple. The skill was issuing one
  summary query per bucket -- 24 for a day at 1h -- and asking permission first.

  Measured live, and disclosed: Explorer aggregates older flows per day, so a
  1h timeline of last week is mostly rows whose `first_detected` is the day's
  start -- 54 of 69 blocked rows in the 00:00 bucket, a "27x spike" that was
  the aggregation. The response reports `rows_spanning_buckets`, the data's
  `effective_bucket` from the median row span, and caveats `spikes` when the
  requested bucket is finer than that.

- **`get-workloads` compact carries VEN health** (#44): `ven_status`,
  `last_heartbeat_on`, `agent_version`, `policy_sync_state`, `health_errors`,
  `health_error_types`. The list call populates `agent.status` (verified
  live), so "stale VEN?" no longer needs `detail_level: full`.

- **`get-rulesets`** (#45): `pversion: draft | active`, echoed as
  `policy_version`; `labels` accepts `key=value` and HREFs like
  `get-workloads` (a pre-encoded JSON string still passes through);
  `actor_labels` + `actor_side` return only the rules that NAME those labels
  as consumer or provider, in any ruleset; and scopes, actors and services
  are rendered as data -- `{key, value, href}`, `{all_workloads: true}`,
  `{ip_list: {name, href}}`, `{port, proto: "tcp"}`, `{service: {name,
  href}}` -- instead of `Actor(actors=None, label=Reference(href=...))`.
  Allow, deny and override-deny rules share one shape.

### Unlearn

- **`get-rulesets` output changed shape.** `scopes`, `consumers`, `providers`
  and `ingress_services` are structured objects, not dataclass strings; rules
  carry `href`; `policy_version` is always present. A session that regexed
  hrefs out of `Reference(href=...)` can stop.
- **`get-rulesets` `labels` is a list now**, like every other label filter. The
  old JSON-string form still works but is no longer the documented one.
- **A timeline spike at a bucket start is not a spike until `effective_bucket`
  agrees.** Read `resolution_note` before quoting a multiple.

---

## [0.9.2] — 2026-10-09

Follow-up to 0.9.1 from the same live session. Splitting the `nan (nan)`
bucket into real addresses moved the problem rather than solving it.

### Fixed

- **"Wide for a single user" fired for 10 of 11 interactive users.** Each
  internet address counted as a destination, so `distinct_destinations` went
  from 8-12 per user to 113-126 against a threshold of 10. Apps and external
  destinations are now counted apart: `distinct_apps` (app+env, reach into the
  estate) drives the finding; `external_destinations` is reported beside it.
  External addresses group by provider when attributable, CDN edges included
  (`anthropic (internet)`, `aws-cloudfront (internet)`) -- seven Anthropic
  addresses are one destination, eighteen CloudFront edges are one CDN. Live:
  the finding now fires for 1 of 11, the one user on 11 apps.

- **A narrow window is no longer labelled as if the data fit it.** Explorer
  stores older flows as multi-day aggregates and returns any that overlap the
  window: a one-day query for 27 Sep came back with rows from 22 Sep and 1.67M
  connections, labelled 27 Sep. `window.data_span` now reports the earliest
  and latest timestamps actually returned and whether they extend outside the
  window, with a note that connection counts on such rows cover the whole
  aggregate. `active_days` and `window_days` are clipped to the window.

### Added

- **`days_with_new_flows`** per identity: distinct days on which flow rows
  began. `active_days` counts every day a row covers, so one row of 2
  connections spanning 30 days reads 30 of 30 -- an upper bound. This is the
  lower bound, and `metrics_note` on the response says which is which.

### Unlearn

- **The wide-reach finding reads "reaches N distinct apps"**, keyed on
  `distinct_apps`, not `distinct_destinations`. The latter is still present and
  still the union, but it is no longer a threshold input.
- **External destinations are named by provider when known.** A session that
  learned to read `160.79.105.10 (internet)` will now see `anthropic
  (internet)`; the address is still in `get-traffic-flows`.
- **`activity_density` of 1.0 across an estate is not a defect** when every
  account is a steady daily user. Read `days_with_new_flows` alongside it.
- **An identity-graph response may now carry `window.data_span`.** If
  `extends_before_window` is true, `connections` includes traffic from before
  the window you asked for.

---

## [0.9.1] — 2026-10-09

Four defects reported by a Claude session driving the server against a live
PCE. All four reproduce without one; each has a regression test.

### Fixed

- **Unlabelled destinations no longer render as `nan (nan)` in the identity
  graph.** `raw_flows_to_dataframe` leaves `dst_app`/`dst_env` as a float NaN
  for an unmanaged destination, NaN is truthy and != the `-` sentinel, so the
  formatter printed it -- and every external or unmanaged address collapsed
  into one bucket. For one user that bucket was the fourth-largest destination:
  538,992 connections on 22, 3389, 443 and 445. Each address is now its own
  destination, named by FQDN, hostname or IP with the IP-list name in
  parentheses (`203.0.113.5 (internet)`) -- ranking the list name first only
  moved the whole bucket from `nan (nan)` to `internet`.

- **`active_days` counts every day a flow covers, not the day it began.**
  Explorer aggregates a persistent connection into one row spanning
  `first_detected..last_detected`, so a daemon live for 26 days was one row and
  counted as one active day: nagios, 11M connections, 14 Sep to 9 Oct, "active
  on only 1 of 26 days". The intermittent finding fired for syslog, ntp,
  krb5kdc, openldap and modbus for the same reason. `window_days` is now
  calendar days too, so the two are comparable.

- **`discover-process-egress` rollups cover everything found, not just the
  findings returned.** `processes`, `providers` and `distinct_processes` were
  computed inside the `limit` loop. With `limit: 40` it reported 11 processes
  and `anthropic: [Claude.exe]` while a filtered query showed the Mac Claude
  process hitting the same seven Anthropic IPs, just below the cut. `limit`
  now trims only `findings`.

- **Window dates are validated.** The PCE does not reject a malformed
  timestamp: `start_date: "not-a-date"` went out as `not-a-dateT00:00:00Z` and
  came back with 3,723 rows and no error, so a typo silently became a different
  query. Both dates must now be `YYYY-MM-DD`, an ISO-8601 timestamp, or an
  epoch number, and a window whose start is after its end is refused with
  "swap them" instead of being reported as "no flows in window".

### Unlearn

- **`active_days` is no longer a count of rows with distinct start dates.** A
  low `activity_density` on a long-lived service account before 0.9.1 was an
  artefact; re-run the graph before acting on an "intermittent" finding.
- **`discover-process-egress` `distinct_processes` and `providers` before
  0.9.1 were lower bounds capped by `limit`.** They are now complete for the
  flows examined; only `flows_truncated` still bounds them.
- **A reversed window now errors instead of returning empty.** A session that
  learned to read "no flows in window" as "quiet estate" should treat it as
  such again -- the swapped-dates case is no longer hidden in it.

---

## [0.9.0] — 2026-10-01

### Added

- **`build-identity-graph`** — identity-centric view of traffic. Illumio records
  the account each communicating process ran as, which answers a least-privilege
  question workload labels cannot: what can this account reach, from how many
  places, over what period.
  - **Identity resolution first.** `DOMAIN\user` and `user@realm` resolve to one
    identity, with the qualifier kept as `seen_as`. On a live estate
    `CRYSTAL\agarcia` and `agarcia` were one human on a Windows and a Mac
    endpoint — unresolved, every interactive user was double-counted.
  - **Service vs interactive**, by construction rather than behaviour, with
    `classified_because` on every identity so the call can be disputed.
  - **Time axis** from `first_detected`/`last_detected`: activity window, active
    days, and `activity_density` — 15 of 17 days is steady use, 2 of 30 is not.
  - **Findings ranked by how unexpected they are.** Raw thresholds put
    `root on 235 workloads` first, which is a daemon doing its job; an
    interactive account on two workloads now outranks it.
  - Rows with no account are counted, not dropped: a low ratio is a visibility
    gap, not an absence of activity.
  - The output deliberately never says "lateral movement" -- flow data cannot
    distinguish that from a service account working normally. A test asserts it.

- **Error messages can no longer be empty, and now name the real cause.** Every
  handler interpolated `str(e)`, which is the empty string for an exception
  carrying no message -- and the Illumio SDK raises exactly that, so a failure
  read `Failed to create ringfence:` with nothing after the colon. 55 call sites
  now use `describe_error`, with a source guard against reintroducing `str(e)`.

  It also follows the cause chain, because the SDK does `raise
  IllumioApiException(message) from e` and leaves the real HTTP error in
  `__cause__`:

      before   Failed to create ringfence:
      then     Failed to create ringfence: IllumioApiException (no detail provided)
      now      ... IllumioApiException (no detail provided) <- HTTPError: 502 Bad Gateway

  Found by diagnosing two transient PCE failures whose output said nothing at
  all.

### Fixed

- **Async traffic queries no longer fail on the SDK's poll race.** The SDK's
  `_async_poll` raises `KeyError: 'result'` when the PCE reports
  `status: completed` a moment before `result` is populated -- measured live,
  and previously reaching the caller with no explanation at all. The poll now
  treats completed-without-result as "not ready yet" for a bounded grace period
  (30s), and a PCE-reported `status: failed` is terminal rather than retried.

  Installed on the PCE instance, so every caller benefits -- our
  `fetch_flows_raw` and the SDK's own `get_traffic_flows_async`, which the
  ringfence and infrastructure-services tools use. Otherwise faithful to the
  SDK: it still sleeps before the first poll and has no overall deadline. A
  first version of this fix polled immediately and capped the query at 30s; it
  failed tests that unmodified `main` passes, which is now covered by two
  regression tests.

  A submission retry on **502** was tried during this work and deliberately
  **not** shipped: a 502 on a POST can mean the request succeeded and only the
  response was lost, so retrying a mutation could write policy twice.

- **Ringfence integration tests no longer leave policy behind.** Both
  create-ringfence tests target pos/Staging and so produced the same
  `RF-pos-Staging`, which they deliberately did not delete. Creating a ringfence
  changes the PCE's computed `policy_decision`, and the dry-run tests assert on
  exactly that, so a leftover ruleset silently changed what later tests
  observed. Cleaned up at both ends; `ILLUMIO_KEEP_TEST_RULESETS=1` preserves it
  for inspection.

### Security

- **Dependency floors raised for 18 advisories** found by the weekly OSV check,
  all published since the last audit: **pyjwt 2.13.0 -> 2.15.0** (13 advisories
  including CRITICAL; one describes `PyJWKClient` amplifying unauthenticated
  JWKS fetches on an unknown `kid`, which is code this server runs),
  **urllib3 2.7.0 -> 2.8.0** (3, HIGH), and **anyio -> 4.14.2** (2, including
  CRITICAL). anyio had no floor at all -- it arrives transitively via
  mcp/starlette, so nothing pinned it. OSV: 18 advisories -> 0.

---

## [0.8.0] — 2026-09-18

### Added

- **Destination attribution covers common SaaS**: Salesforce, Workday, Zoom,
  Google services (Gmail/Workspace), Microsoft 365 by service area, GitHub,
  Atlassian, Dropbox and Box — 21 providers, 3,412 ranges, up from 13/2,869.
  Every range comes from the vendor's own published list or from RDAP.

### Changed

- `google-hosted` (three hand-written guesses) replaced by Google's published
  `goog.json`, split as **`google-services`** (Gmail, Workspace, Search) versus
  **`google-cloud`** (GCP customer ranges) — Google's own documented subtraction.
- GitHub is one provider, not one per endpoint key: web, git and api are served
  from the same ranges, so splitting them implied a separation that does not
  exist.

### Unlearn

- **`8.8.8.8` now reports `google-services`**, not unknown. Google publishes
  `8.8.8.0/24`; the address was never anonymous, the table was just smaller.
- **`google-hosted` no longer exists** — use `google-services` or `google-cloud`.
- **An empty attribution means "not attributable", never "no traffic".** Slack,
  Zendesk, DocuSign and ServiceNow do not own the addresses they answer on —
  they resolve into AWS, Cloudflare, Microsoft and Akamai respectively. No range
  file can fix that; it needs TLS SNI or DNS logs, which flow data lacks.

---

## [0.7.0] — 2026-09-18

### Fixed

- **The public-bind guard was inverted, and it disabled the security stack.**
  The server refused any non-loopback bind unless `MCP_DEV_INSECURE=1` — the flag
  that turns authentication *off*. Serving a network interface therefore meant
  serving it unauthenticated, making the entire OAuth, keystore, RBAC and confirm
  stack unreachable in the deployment it exists for. Now: `0.0.0.0` **with** auth
  is allowed; `0.0.0.0` with `MCP_DEV_INSECURE=1` is refused.
- **`used_jti` really did grow forever.** `purge_expired` existed with no callers,
  so it deleted nothing for the life of the process — one row per consumed
  confirm token, indefinitely. Now runs opportunistically on write, rate-limited
  to once every 5 minutes, and failure is non-fatal.

### Documentation

- `docs/security-model.md` "Known gaps" rewritten from **verification against the
  code**, not carried forward. Three entries were stale (closed in 0.6.0), two
  were genuinely open and are now fixed, and the remaining open items say why
  they stay open.
- README: the feature list now reflects the last week's work, and the
  prerequisites said **Python 3.8+** where `pyproject.toml` requires `>=3.12`.
- Tool counts corrected from 46 to 50 across the docs site.
- First git tags and GitHub release: v0.2.0 … v0.6.0 tagged at the commits where
  each version was actually current; v0.6.0 published as a release.

### Unlearn

- **`MCP_DEV_INSECURE=1` no longer permits a public bind.** If you were relying
  on it to serve `0.0.0.0`, that combination is now refused — configure auth, or
  bind loopback.

---

## [0.6.0] — 2026-09-18

### Security

Closes the four findings left open by the 2026-05-13 review.

- **Security headers on every response** — `Content-Security-Policy:
  default-src 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options`,
  `Referrer-Policy: no-referrer`.
- **`Cache-Control: no-store` on `/setup` and `/confirm`.** `/confirm` returns a
  single-use token with a 120s TTL; a shared browser profile or proxy that
  cached it could replay it inside that window.
- **Per-subject rate limiting** — `/confirm` 10/min, `/mcp` 60/min, tunable via
  `MCP_RATE_LIMIT_CONFIRM` / `MCP_RATE_LIMIT_MCP`. Keyed by JWT `sub`, not IP:
  a whole office behind one NAT shares an IP. *Per-process, so N workers means
  N× the ceiling — exact for the single-process Docker image.*
- **SSRF guard on `pce_host`**, plus `register-pce-credentials` restricted from
  ALL_ROLES to operator/admin. Blocks loopback, link-local (cloud metadata at
  `169.254.169.254` is the real target), unspecified, multicast and reserved.
  **Deliberately allows RFC1918**: an on-prem PCE lives there by design, and the
  review's "block private ranges" advice would break most real deployments.
  `MCP_ALLOWED_PCE_HOSTS` gives a strict allowlist where that is wanted.
- Also **`X-Request-Id` sanitised** — the last MEDIUM. Hostile values are
  discarded for a fresh UUID; clean ones survive for correlation.

Not closed: DNS rebinding. Addresses are validated at registration; a name that
resolves differently later is not caught. Fixing it needs pinning the resolved
address, which the Illumio SDK does not expose. Use the allowlist where it
matters.

### Changed

- **Destination attribution: 4 providers / 30 ranges → 13 / 2,869.** Microsoft
  365 split by service area (Exchange, SharePoint, Skype), selected AWS services
  (S3, CloudFront, API Gateway), and Google Cloud. All `ambiguous`: shared
  infrastructure identifies a platform, never a tenant.
- **Lookup is now longest-prefix over prefix-length buckets, not a linear scan.**
  Measured: the scan cost 36 ms per 8,000-row summary at 30 ranges and projected
  to ~6 seconds at 5,000. The matcher does 2,869 ranges in 22 ms — faster than
  the old table 95× smaller.

### Unlearn

- **Overlapping ranges are now correct, not a bug.** `20.20.32.0/19` (Microsoft
  365) beats `20.0.0.0/8` (Azure), so a destination inside both reports the more
  specific claim. The old "no overlaps" rule was only valid while lookup was a
  linear scan; three tests asserting it were replaced.
- **`register-pce-credentials` now needs operator or admin.** A reader account
  can no longer make the server connect to a host it chooses.
- **Stored `pce_host` is normalised** — `https://pce.example:8443` is stored as
  `pce.example`, matching what the Illumio SDK actually dials, so status now
  reports the host the server will really connect to.
- **`/confirm` and `/mcp` can return 429** with `Retry-After`. Honour it rather
  than retrying immediately.

---

## [0.5.0] — 2026-09-17

### Changed

- **Traffic tools that aggregate now query the PCE wide.** `MCP_QUERY_MAX_RESULTS`
  (200,000) is separate from `MCP_BUG_MAX_RESULTS` (500). The 500 was always a
  *response*-size limit; using it as a *query* limit meant every summary was
  computed from the first 500 rows the PCE returned. Measured on demo100: a
  30-day whole-estate window is ~8,000 Explorer rows, so summaries described 6%
  of the window — and not a representative 6%.
- The summary now spends its response budget on aggregated tuples, widest first,
  instead of cutting every section to 5. The same 30-day estate returns complete
  at ~340 KB of the 800 KB budget.
- `app_to_app` groups on **app+env identity**, not workload hostname. It was
  documented as "the coarse app-to-app view" but grouped on a label that prefers
  hostname, so it returned 1,394 host pairs where the app view is 351.

### Added

- `identity_labels` on `get-traffic-flows-summary`: the label dimensions that
  define an endpoint in `app_to_app`. Defaults to `["app","env"]`, but any
  dimension the PCE defines works — `["bu"]`, `["compliance","env"]`,
  `["role","loc"]`. demo100 alone has 15 dimensions in use.
- `group_by` reaches every label dimension as `source_<label>` /
  `destination_<label>`, case-insensitively. Eight dimensions present in the
  flow data were previously unreachable by name.
- `available_dimensions` in the summary response lists what this PCE actually
  has, so callers need not guess.
- `detail_level` on `get-traffic-flows-summary`: `"standard"` (default, top 100
  per section) or `"full"`. Fitting inside the response limit is not the same as
  being worth sending, so the default trims the display, never the arithmetic.
- `section_totals` on the summary: the full count of every section, regardless of
  how many are shown.
- `truncated_sections` + `truncation_note` naming exactly what was trimmed.

### Unlearn

- **`truncated: true` on a summary no longer means "we only looked at 500 rows".**
  It now means the whole window was analysed and the *display* was trimmed.
  Counts from earlier sessions are not comparable — they were computed from a
  fraction of the window.
- **`app_to_app` entries are apps, not hosts.** `{"from": "laptop (Users)"}`, not
  `{"from": "pay-web01-prd"}`. Anything matching hostnames there will stop.
  External endpoints appear as `external:<fqdn>`.
- **Read `section_totals`, not the array length**, to know how much exists. A
  section array is a display slice; its length never meant "this is all there is".
- Summaries take longer now (~10s for 30 days on a mid-size estate) because they
  read the whole window. That is the query doing its job, not a hang.
- **Responses are larger**: ~28k tokens at the default `detail_level="standard"`,
  up from ~8k. `detail_level="full"` is ~87k. Both analyse the whole window --
  only the displayed rows differ, and `totals`/`section_totals` are identical
  between them.
- **`get-traffic-flows` is unchanged.** If you want raw flow rows it is still the
  tool, still capped at 500. Narrow the query rather than asking for more rows.

### Fixed

- **Standard (non-selective) ringfences were broken on main.** 0.4.0 scoped the
  All Services lookup to selective runs, but the intra-scope and extra-scope
  ALLOW rules are built from it too, so a standard ringfence fell through to the
  port -1 fallback and the PCE answered `Invalid value -1 - must be integer
  between 0 and 65535`. The lookup now happens for every ringfence; only the
  `deny_service` override remains selective-only.

---

## [0.4.0] — 2026-09-16

### Added

- `create-service` / `update-service` accept `windows_services` and
  `windows_egress_services`, so a service can be qualified by process.
  `service_ports` is no longer required.
- `get-services` returns `windows_egress_services` and filters on
  `egress_process_name`.
- Rule tools take service references: `{"href": ...}` or
  `{"service": "All Services"}` alongside inline `{"port", "proto"}`.
- `update-sec-rule` and `delete-sec-rule` — allow rules can be changed in place
  instead of rebuilding the ruleset.
- `egress_services` on `create-ruleset` rules and `update-sec-rule`: the
  consumer-side process qualifier.
- `create-ringfence` takes `deny_service` (default `All Services`).

### Fixed

- Rule tools rebuilt every `ingress_services` entry as `{port, proto}`, silently
  DISCARDING an `href`. The call succeeded and the PCE stored `0/tcp` — a rule
  that looked like policy and was not. Unknown and conflicting keys are now hard
  errors and nothing is sent until every entry resolves.
- Service names resolve exactly. The PCE matches `?name=` as a substring, so
  `S-HTTP` also returns `S-HTTPS` and `S-HTTPS-UDP`.

### Unlearn

- **`ingress_services` no longer silently accepts a mixed entry.**
  `{"port": 0, "proto": "tcp", "href": "..."}` is now rejected naming both
  fields. Anything that relied on the href being ignored will stop.
- **`{"port": 0}` never meant "all ports".** For any service use
  `{"service": "All Services"}`; an empty list is rejected by the PCE.
- **A service object carries an OS type, and the three qualifier lists are
  mutually exclusive.** Supplying `service_ports` with `windows_*` made the PCE
  keep one, null the others, and still return 201. That combination is now
  refused up front — so "chrome.exe on 443" is NOT one service object.
- **`windows_egress_services` takes `process_name`/`service_name` only.** The
  PCE rejects `port`/`proto` there. The port belongs on the rule.
- **A Windows egress service cannot go in `ingress_services`.** It belongs in
  the rule's `egress_services`, which qualifies the consumer's process while
  `ingress_services` stays the provider-side port. The two together express
  "this binary, to that port".
- Deny rules cannot use process-qualified services at all; write a qualified
  allow above a broad deny.

---

## [0.3.0] — 2026-09-15

### Changed

- **Destination attribution is now derived from RDAP**, not hand-written.
  `scripts/refresh_ip_ranges.py` regenerates `src/illumio_mcp/data/ip_ranges.json`
  weekly in CI. The server performs no network I/O for attribution — it reads
  the shipped table and does offline CIDR containment.
- Attribution ranges gained IPv6 coverage and now compile once at import.

### Fixed

- `anthropic` was `160.79.104.0/23`; ARIN allocates `160.79.104.0/21`. Claude
  traffic outside the narrower block was reported as unattributed.
- Three ranges shipped as `openai` with `likely` confidence are registered to
  **Microsoft Corporation** — Azure-hosted OpenAI endpoints, shared with other
  tenants. Now reported as `azure-hosted` / `ambiguous`.

### Unlearn

- `classify_destination` no longer returns `openai`. Traffic to
  `23.102.140.112/28`, `13.66.11.96/28` and `104.210.133.240/28` now reports
  `azure-hosted` / `ambiguous`. **Do not tell a user "OpenAI" for those** — the
  registry does not support that claim.
- Only `provider_confidence: "likely"` identifies a vendor. `ambiguous` means
  shared infrastructure (Cloudflare fronts both Anthropic and OpenAI;
  `20.0.0.0/8` is all of Azure). Reporting an `ambiguous` hit as a vendor
  produces false positives.

---

## [0.2.0] — 2026-09-15

### Added

- `discover-process-egress` reports `likely_provider` and `provider_confidence`
  per finding, plus a `providers` rollup.
- Traffic summary reports `raw_observations` from the PCE async query status.
- `get-workloads`, `create-ringfence` and the traffic tools accept any label
  reference form via the shared `label_refs` module.

### Changed

- **Every mutating tool's description now warns that the client will pause for
  approval.** Derived from `TOOL_REGISTRY`, so it cannot drift.
- Ringfence discovery pulls up to 100000 flows instead of 500, and reports
  `flows_analysed` plus a warning when discovery saturates.

### Fixed

- `get-workloads` returned HTTP 406 `invalid_uri` for any label filter. The
  `labels` parameter needs a JSON string of nested lists; the raw list was
  passed through.
- The egress flow cap applied **before** the process filter, so requested
  processes could fall outside the window entirely. Now filtered server-side.
- Egress grouped on the full process path, so one binary under eight user
  profiles counted as eight processes.

### Unlearn

- **A stalled write tool is probably an approval prompt, not a hung server.**
  Do not retry — that queues a second approval for a PCE write.
- `truncated` no longer exists on egress results. It conflated two different
  problems and is replaced by:
  - `findings_truncated` — report trimmed for size; the rest is one call away.
  - `flows_truncated` — the PCE never returned the whole picture, so **the
    counts shown are lower bounds**. Only this one means distrust the answer.
- Label arguments no longer require HREFs. `app=ordering`,
  `/orgs/1/labels/42`, `{"key": "app", "value": "ordering"}` and
  `{"href": "..."}` are all accepted everywhere. An unrecognised label now
  **fails with `unresolved_label_filter`** rather than being dropped — a
  dropped label silently widened the filter and answered a different question.
- Egress findings key `process` on the basename now (`Claude.exe`), with no
  per-user path. Counts of "distinct processes" from earlier sessions are not
  comparable.

---

## [0.1.0] — earlier

Initial tool surface: workloads, labels, services, IP lists, rulesets, deny
rules, ringfencing, traffic analysis, container profiles, and the HTTP transport
with OAuth, RBAC and audit logging.
