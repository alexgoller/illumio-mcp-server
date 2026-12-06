---
title: Destination attribution
layout: default
parent: Operations
---

# Destination Attribution

`discover-process-egress` reports which external destinations a process talks
to. Those destinations are usually bare IPs, so the tool attributes them to a
provider — this page explains how far that attribution can be trusted, and why
it stops where it does.

---

## Why not FQDNs

The obvious answer would be hostnames. The PCE only populates `dst.fqdn` when it
has DNS visibility for a flow, and for endpoint egress it usually does not. That
is a data-availability limit in the flow record, not something the server can
work around.

Two approaches were measured and rejected:

**Reverse DNS is actively wrong.** `160.79.104.100` — a real Anthropic address
that Claude Desktop connects to — has the PTR record `fatpipe.juilliard.edu`.
A report built on rDNS would state that Claude was talking to Juilliard.
Confidently wrong is worse than a bare IP.

**Live whois adds nothing for the ambiguous cases.** ChatGPT egress lands on
Cloudflare (`172.66.0.243`, `162.159.140.245`), and whois returns
`Cloudflare, Inc.` — exactly what the shipped table already says. The ambiguity
is structural, not a data gap: TLS SNI is what distinguishes one Cloudflare
tenant from another, and Illumio never sees it.

**IP-to-organisation is the honest ceiling from flow data alone.** For true
hostname resolution, correlate with DNS server or proxy logs.

---

## What it can identify

40 providers, 11,184 ranges (315 KB), all from each vendor's own
published list or from RDAP. Lookup is longest-prefix, so a specific service
range beats the broad cloud range containing it. Every bucket is **collapsed**
before it ships — adjacent and contained prefixes merged — which is why EC2 is
2,257 entries here and 4,500 in Amazon's feed; the address space is identical.

| Provider | Confidence | Ranges | Source |
|---|---|---|---|
| `anthropic` | likely | 1 | rdap |
| `apple` | likely | 1 | rdap |
| `atlassian` | likely | 89 | published |
| `box` | likely | 1 | rdap |
| `datadog` | likely | 148 | published |
| `dropbox` | likely | 1 | rdap |
| `github` | likely | 123 | published |
| `google-user-fetchers` | likely | 87 | published |
| `meta` | likely | 5 | rdap |
| `okta` | likely | 2278 | published |
| `openai-agents` | likely | 4 | published |
| `openai-chatgpt-user` | likely | 339 | published |
| `openai-gptbot` | likely | 11 | published |
| `openai-searchbot` | likely | 32 | published |
| `perplexity-bot` | likely | 7 | published |
| `perplexity-user` | likely | 3 | published |
| `salesforce` | likely | 44 | published |
| `stripe` | likely | 130 | published |
| `stripe-webhooks` | likely | 15 | published |
| `workday` | likely | 1 | rdap |
| `zoom` | likely | 50 | published |
| `zscaler` | likely | 307 | published |
| `aws` | ambiguous | 1933 | published |
| `aws-api_gateway` | ambiguous | 212 | published |
| `aws-cloudfront` | ambiguous | 217 | published |
| `aws-ec2` | ambiguous | 2257 | published |
| `aws-route53_healthchecks` | ambiguous | 50 | published |
| `aws-s3` | ambiguous | 745 | published |
| `azure-hosted` | ambiguous | 4 | curated:coarse-cloud |
| `cloudflare-fronted` | ambiguous | 22 | published |
| `digitalocean` | ambiguous | 243 | published |
| `fastly` | ambiguous | 24 | published |
| `google-cloud` | ambiguous | 495 | published |
| `google-services` | ambiguous | 124 | published |
| `linode` | ambiguous | 282 | published |
| `microsoft365` | ambiguous | 40 | published |
| `microsoft365-exchange` | ambiguous | 28 | published |
| `microsoft365-sharepoint` | ambiguous | 10 | published |
| `microsoft365-skype` | ambiguous | 9 | published |
| `oracle-cloud` | ambiguous | 812 | published |

**`aws-ec2` and `aws` are new in 0.16.0.** EC2 was excluded as "somewhere in
AWS, not worth the bytes" until a live estate showed 67 of one user's 109
external destinations were EC2 addresses — unattributed, each its own bucket.
Coarse is still better than 67 anonymous hosts. `aws-ec2` is Amazon's EC2 pool
minus any prefix a named service (S3, CloudFront, API Gateway, Route 53 health
checks) also claims — AWS lists `15.177.0.0/18` under both EC2 and Route 53, and
the named service is the better answer. `aws` is everything else in Amazon's
`AMAZON` superset: "AWS, but none of the services we name". Oracle Cloud,
DigitalOcean and Linode join on the same terms. Azure stays the coarse
`20.0.0.0/8`: Microsoft publishes service tags only behind an HTML download
page, and RDAP for Microsoft's other blocks is rate-limited into uselessness.

Verified by resolving each vendor's well-known hostname and classifying the
result:

| Destination | Reports as |
|---|---|
| `gmail.com`, `drive.google.com` | `google-services` |
| `outlook.office365.com` | `microsoft365-exchange` |
| `login.salesforce.com` | `salesforce` |
| `zoom.us` | `zoom` |
| `github.com` | `github` |
| `www.myworkday.com` | `workday` |

---

## AI agents reaching your workloads

The egress question ("did this process talk to OpenAI?") is mostly unanswerable
by address: `api.openai.com`, `api.mistral.ai`, `api.perplexity.ai`, `api.x.ai`,
`api.groq.com`, Together, Replicate, Stability and OpenRouter all resolve into
Cloudflare; DeepSeek and Hugging Face into CloudFront; Cohere, ElevenLabs,
Fireworks and Ollama into Google Cloud; Cursor into EC2 (surveyed 4 Nov 2026).
Only Anthropic (its own 160.79.104.0/21) and GitHub Copilot (GitHub's
140.82.112.0/20) own their endpoints, and the table says so and nothing more.

The *inbound* question is answerable, because the vendors publish the exact
addresses their agents fetch from:

| Provider | What a hit as a **source** means | Source |
|---|---|---|
| `openai-gptbot` | OpenAI's training crawler fetched from this workload | openai.com/gptbot.json |
| `openai-searchbot` | ChatGPT search indexed it | openai.com/searchbot.json |
| `openai-chatgpt-user` | a ChatGPT user had the model fetch it on their behalf | openai.com/chatgpt-user.json |
| `openai-agents` | an address OpenAI lists under more than one of the above | both lists |
| `perplexity-bot` / `perplexity-user` | Perplexity's crawler, or a user-triggered fetch | perplexity.com |
| `google-user-fetchers` | a Google user-triggered fetcher (Gemini and similar) | developers.google.com |

All `likely`: each is the vendor's own declaration, published for this purpose.
`find-unknown-endpoints` attributes unknown sources through the same table, so
"an AI agent reached an enforced workload" falls out of it without a flag.

## Which direction a hit means

Most entries are destinations your workloads reach. Some vendors publish the
addresses they connect **from**, and a hit on those is the vendor reaching you:

| Provider | A hit means | Direction |
|---|---|---|
| `okta` | Okta's agents and hooks reached a workload; users' egress to `<org>.okta.com` is CDN-fronted and not claimed | inbound |
| `stripe-webhooks` | Stripe delivered a webhook | inbound |
| `stripe` | a process called `api.stripe.com` | outbound |
| `datadog` | agents sending telemetry, or Datadog synthetics/webhooks reaching you | both |
| `zscaler` | egress through the Zscaler cloud (ZIA/ZPA PoPs) | outbound |
| `apple`, `meta` | Apple's `17.0.0.0/8`; Meta's ARIN blocks (its RIPE blocks `31.13.0.0/16` and `185.60.216.0/22` hide the registrant, so they are a known gap, not a false claim) | outbound |

## What it cannot identify, and why

Some SaaS cannot be attributed by IP **at all**, because they do not own the
addresses they answer on. Checked by RDAP:

| SaaS | Resolves into | So it reports as |
|---|---|---|
| Slack | Amazon | `aws-ec2` or `aws` |
| Zendesk | Cloudflare | `cloudflare-fronted` |
| DocuSign | Microsoft | `azure-hosted` |
| ServiceNow | Akamai | nothing |

This is a property of their hosting, not a gap in the table. No range file can
fix it: the address belongs to the CDN, and thousands of unrelated tenants
answer on the same one. Distinguishing them needs TLS SNI or DNS logs, which
Illumio flow data does not carry.

**So an empty result means "not attributable", never "no traffic".**

---

## Confidence tiers
## Where the data comes from

The server performs **no network I/O for attribution**. It reads
`src/illumio_mcp/data/ip_ranges.json` and does offline CIDR containment.

That matters for three reasons: the server stays deterministic and testable; it
deploys into restricted-egress environments; and customer destination IPs are
never sent to a third-party enrichment service — that is the customer's egress
topology, which is the sensitive thing the tool exists to analyse.

The table is regenerated by `scripts/refresh_ip_ranges.py`, which runs **in CI
only** (`.github/workflows/refresh-ip-ranges.yml`, weekly). Sources:

- **RDAP** for vendor-owned space — the registry's own netblock and registrant.
  If a range changes hands, the refresh fails loudly rather than continuing to
  attribute an unrelated company's traffic to an AI vendor.
- **Vendor-published lists** — JSON from AWS, Google, Microsoft 365, Oracle,
  Salesforce, Atlassian, GitHub, Fastly, Zscaler, Okta, Datadog and Stripe,
  Cloudflare's and Zoom's text lists, DigitalOcean's and Linode's RFC 8805
  geofeeds. Each is collapsed before it ships.
- **Curated coarse ranges** for Azure only, kept deliberately imprecise
  because the claim they support is only "hosted on this cloud".

Changes arrive as a pull request, never a direct push: a range change alters
what the tool reports about customer traffic, so it is reviewed like any other
behaviour change.

### Running it manually

```bash
python scripts/refresh_ip_ranges.py           # regenerate
python scripts/refresh_ip_ranges.py --check   # verify currency, write nothing
```

Exit `1` means it wrote a valid table but hit something worth a look — a fetch
failure, or a range that changed registrant.

---

## Known limitation

A static table rots. Providers re-allocate ranges with no announcement, and
nothing at runtime detects it. The weekly refresh is what bounds that drift; the
`generated_at` field in the data file records when the shipped table was last
confirmed.

Tests assert that every CIDR parses (a typo silently disables a provider), that
no two providers claim the *identical* range (overlap is fine — longest-prefix
decides — but an identical range has no winner and would depend on table
order), and that every bucket is collapsed. None of that can verify the ranges
are still **current** — only the refresh does that.

The first refresh run caught two errors in the hand-written table it replaced:
the Anthropic entry was `/23` where ARIN says `/21` — missing real Claude
traffic — and the `openai` mislabel described above.
