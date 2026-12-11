---
title: Home
layout: default
nav_order: 1
description: "Manage Illumio PCE segmentation from any MCP client."
permalink: /
---

# Illumio MCP Server
{: .fs-9 }

Drive Illumio PCE segmentation from Claude, or any MCP client — workloads, labels,
rulesets, traffic analysis, ringfencing and policy provisioning.
{: .fs-6 .fw-300 }

[Get started](getting-started){: .btn .btn-primary .fs-5 .mb-4 .mb-md-0 .mr-2 }
[View on GitHub](https://github.com/alexgoller/illumio-mcp-server){: .btn .fs-5 .mb-4 .mb-md-0 }

---

## What it is

An [MCP](https://modelcontextprotocol.io) server that exposes the Illumio Policy Compute
Engine as tools an AI assistant can call. Ask for "the traffic between the POS app and its
database last week" or "ringfence the payments app in production", and the model works
through the PCE API on your behalf.

| | |
|---|---|
| **56 tools** (80 with the optional Console and cloud integrations) | Full CRUD on workloads, labels, IP lists, services, rulesets and deny rules, plus traffic analysis, ringfencing, compliance checks and policy provisioning. [Reference →](tools) |
| **3 guided workflows** | Multi-step prompts for ringfencing, traffic analysis and emergency isolation. [Workflows →](workflows) |
| **22 knowledge resources** | An embedded segmentation knowledge base — rule processing order, enforcement modes, PCI-DSS/HIPAA/DORA/NIST mappings, ringfencing patterns. [Resources →](resources) |
| **2 transports** | `stdio` for a laptop, or HTTP with OAuth for a team. [Deployment →](deployment/central) |

## Two ways to run it

**On your laptop (stdio).** Each user installs the server locally and supplies their own
PCE key. Fastest path, nothing to operate. [Getting started →](getting-started)

**Centrally (HTTP + OAuth).** One server for the whole team. Users authenticate through
your IdP, roles come from group membership, and each person's PCE credentials are stored
encrypted so the PCE's own audit log attributes actions to the human who took them.
[Central deployment →](deployment/central)

{: .warning }
> This server can change firewall policy. `provision-policy` and `ringfence-batch` mutate
> production segmentation. Read [Security](security-model) before pointing it at a
> production PCE, and start against a test PCE.

## Quick taste

```
You: Which applications talk to the payments app in production?
     → get-traffic-flows-summary

You: Show me what would change if I provisioned right now.
     → compare-draft-active

You: Is the payments app ready for enforcement?
     → enforcement-readiness

You: What changed in payments/prod since last month?
     → get-traffic-fingerprint
```

## What's new

**0.17.2** (11 Dec 2026) — Traffic filters that mean what you typed, from David
Killian: several IPs in one include list are *any of them* (they were ANDed into a
condition no endpoint could meet), CIDR blocks work as filters, and
`get-traffic-flows` pulls 10,000 flows before grouping instead of 500 — on a live
estate, 7,097 flows where there used to be 500 — and says `pce_cap_hit` when the
window was not fully covered. FQDN IP lists accept nested wildcards
(`*.*.cdp.microsoft.com`). 0.17.1: `cloud-get-resources` answers with the shape of
the inventory (4 KB) instead of 500 rows, and pages from there.
[Traffic analysis →](traffic-analysis) · [Cloud platform →](operations/cloud-platform)

**0.17.0** (8 Dec 2026) — Two optional integrations, on when configured and
invisible otherwise. **Illumio Console:** 18 `console-*` tools for users, roles,
service accounts, API keys, external groups, access restrictions, settings and an
access review, on `CONSOLE_HOST` with the PCE key. **Unified traffic:** the three
cloud traffic tools work — they wanted a Console *service account* on the Console
host, not the CloudSecure key on `cloud.illum.io`; a user key is refused by name.
With everything on, 80 tools.
[Configuration →](operations/configuration#optional-integrations-console-unified-traffic-cloud-inventory)
· [Console →](operations/console) · [Cloud platform →](operations/cloud-platform)

**0.16.0** (6 Dec 2026) — EC2 and the rest of AWS are attributed (`aws-ec2`,
`aws`), plus Oracle Cloud, DigitalOcean, Linode, Zscaler, Okta, Datadog, Stripe,
Apple and Meta: 40 providers, 11,184 collapsed prefixes, 335 KB. On a live estate
one user's 109 external destinations became 36. The identity graph counts apps
apart from external reach, discloses when a narrow window returns multi-day
aggregates, and reports both bounds of activity.
[Destination attribution →](operations/destination-attribution)
· [Identity graph →](identity-graph)

**0.15.0** (10 Nov 2026) — `get-traffic-fingerprint`: a snapshot of who talks to
whom on which service for the org, an environment or an app, and the drift against
an earlier snapshot or the window before. Keys are matched on identity, never on
counts; a compare across another PCE, scope or identity axis is refused; truncation
and unequal windows are warned because they inflate *new* or *gone*.
[Traffic analysis →](traffic-analysis#fingerprints-a-snapshot-of-an-apps-an-environments-or-the-orgs-traffic-shape)

**0.14.0** (9 Nov 2026) — AI agents reaching your workloads are attributable:
OpenAI GPTBot, SearchBot and ChatGPT-User, Perplexity, Google user fetchers, from
vendor-published egress lists (28 providers, 4,331 ranges). Install and run with
`uvx --from`, nothing to clone.
[Destination attribution →](operations/destination-attribution)

**0.13.x** (30–31 Oct 2026) — `collect-compliance-evidence` for PCI DSS, DORA and
NIS2 evidence packs; `find-unknown-endpoints` for addresses the PCE does not know;
`get-events` with what an auditor needs; FQDN IP lists can be created and updated.

Every release lists what a running session must **unlearn**; the server serves its own
changelog through `get-server-changelog`.
[Changelog on GitHub →](https://github.com/alexgoller/illumio-mcp-server/blob/main/CHANGELOG.md)
· [How versions and the changelog work →](operations/changelog-and-versions)

---

Community project. Not an official Illumio product. Licensed under GPL-3.0.
