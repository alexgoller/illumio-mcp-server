#!/usr/bin/env python3
"""Refresh the destination-attribution IP ranges from authoritative sources.

Runs in CI, never at runtime. The MCP server itself performs no network I/O for
attribution: it reads the generated JSON and does offline CIDR containment. That
keeps the server deterministic, keeps customer destination IPs from being sent
to a third party, and keeps it deployable in restricted-egress environments.

What this actually solves is ROT. A hand-written range table is correct the day
it is written and silently wrong later, with nothing to detect the drift. Here
every claim is re-derived from a registry or a vendor-published file, and a
change arrives as a reviewable diff.

Two source kinds:

  RDAP   For vendor-owned space. Look up a seed IP, take the registry's own
         netblock and registrant org. This is ground truth, not a guess. On its
         first run it caught two errors in the hand-written table it replaced:
         the Anthropic entry was /23 where ARIN says /21 (missing real Claude
         traffic), and three ranges labelled "openai" with high confidence are
         registered to Microsoft -- Azure-hosted OpenAI endpoints, shared with
         other tenants.

  Published lists  For shared infrastructure that publishes machine-readable
         ranges (Cloudflare). Fetched wholesale.

Deliberately NOT collected: reverse DNS. Measured against a live Anthropic IP,
160.79.104.100 has PTR fatpipe.juilliard.edu -- stale third-party data that
would have reported Claude traffic as going to Juilliard. Confidently wrong is
worse than a bare IP.

Usage:  python scripts/refresh_ip_ranges.py [--check]
        --check verifies the committed file is current without writing (CI).
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import pathlib
import sys
import time
import urllib.error
import urllib.request

OUTPUT = pathlib.Path(__file__).resolve().parents[1] / "src" / "illumio_mcp" / "data" / "ip_ranges.json"

USER_AGENT = "illumio-mcp-server ip-range refresh (+https://github.com/alexgoller/illumio-mcp-server)"
TIMEOUT = 30

# Vendor-owned space, resolved via RDAP from a seed IP.
#
# `expect_org` is asserted, not assumed: if a range is reassigned to someone
# else, we must fail loudly rather than keep attributing another company's
# traffic to an AI vendor. Seeds are addresses observed in real flow data.
RDAP_SEEDS = [
    {"provider": "anthropic", "confidence": "likely",
     "expect_org": "Anthropic", "seeds": ["160.79.104.100"]},

    # SaaS that own their address space but publish no range file. RDAP is the
    # authority here, and `expect_org` means a reassigned block fails loudly
    # rather than quietly attributing someone else's traffic to them.
    #
    # Seeds are addresses their well-known hostnames resolve to. Vendors NOT
    # listed here were checked and are CDN-fronted -- ServiceNow resolves into
    # Akamai, Slack and Atlassian into AWS, Zendesk into Cloudflare, DocuSign
    # into Microsoft -- so no IP range can attribute them. That is a property of
    # their hosting, not a gap in this list.
    {"provider": "workday", "confidence": "likely",
     "expect_org": "Workday", "seeds": ["209.177.165.18"]},
    {"provider": "dropbox", "confidence": "likely",
     "expect_org": "Dropbox", "seeds": ["162.125.66.18"]},
    {"provider": "box", "confidence": "likely",
     "expect_org": "Box", "seeds": ["74.112.186.157"]},

    # Consumer platforms that own their space outright. Apple is one /8.
    # Meta's ARIN blocks name "Meta Platforms, Inc."; its RIPE blocks
    # (31.13.0.0/16, 185.60.216.0/22) come back with the RIPE maintainer as
    # registrant, which `expect_org` would rightly refuse, so only ARIN seeds
    # are listed and those blocks are a known gap rather than a false claim.
    {"provider": "apple", "confidence": "likely",
     "expect_org": "Apple", "seeds": ["17.253.144.10"]},
    {"provider": "meta", "confidence": "likely",
     "expect_org": "Meta", "seeds": ["157.240.1.35", "66.220.144.1", "69.171.224.1",
                                     "173.252.64.1", "129.134.0.1"]},
]

# Shared infrastructure that publishes its own ranges. A hit here narrows the
# field but does NOT name a vendor -- Anthropic and OpenAI both front on
# Cloudflare -- so these stay `ambiguous` no matter how authoritative the source.
PUBLISHED_LISTS = [
    {"provider": "cloudflare-fronted", "confidence": "ambiguous",
     "urls": ["https://www.cloudflare.com/ips-v4",
              "https://www.cloudflare.com/ips-v6"],
     "format": "lines"},
]

# Coarse cloud ranges kept by hand, on purpose. 20.0.0.0/8 is the whole of
# Azure; the precise service-tag list is tens of megabytes and would not make
# the answer any more useful, because the claim these support is only "hosted
# on this cloud", never "is an AI service". Marked ambiguous for that reason.
STATIC_ENTRIES = [
    # The three /28s below shipped as provider "openai" with confidence
    # "likely". RDAP says otherwise: 23.102.140.113 is registered to Microsoft
    # Corporation, not OpenAI. They are OpenAI's Azure-hosted endpoints, which
    # means other Azure tenants can share that space -- so naming OpenAI was a
    # false-positive generator of exactly the kind this table is supposed to
    # avoid. Kept, because dropping them would lose real signal, but demoted to
    # what the registry actually supports: hosted on Azure, vendor unproven.
    {"provider": "azure-hosted", "confidence": "ambiguous",
     "cidrs": ["20.0.0.0/8", "23.102.140.112/28", "13.66.11.96/28",
               "104.210.133.240/28"],
     "source": "curated:coarse-cloud"},
    # google-hosted was three hand-written guesses. Google publishes goog.json,
    # so the curated entry is now strictly worse data and has been dropped.
]



# SaaS and cloud providers that publish machine-readable ranges.
#
# Chosen for what they let a segmentation question be ANSWERED with, and sized
# deliberately. Microsoft 365 is 93 prefixes and already split by service area,
# so "this workload talks to Exchange Online" is one lookup.
#
# Every bucket is collapsed (adjacent and contained prefixes merged) before it
# is written: AWS's raw feed is 2.8 MB and 17,500 prefixes, but EC2's 1,918 v4
# prefixes are 721 once merged, and the whole table stays in the hundreds of
# kilobytes. Collapsing changes no answer -- a merged supernet is still shorter
# than any more-specific range another provider holds inside it.
#
# Everything here is `ambiguous`: shared infrastructure identifies a PLATFORM,
# never a tenant. "This went to CloudFront" does not name whose CloudFront.
JSON_SOURCES = [
    {
        "provider_prefix": "microsoft365",
        "confidence": "ambiguous",
        "url": "https://endpoints.office.com/endpoints/worldwide?clientrequestid=b10c5ed1-bad1-445f-b386-b919946339a7",
        "format": "o365",
        # Service areas are kept separate: Exchange vs SharePoint vs Teams is
        # exactly the distinction that makes an egress report actionable.
        "split_key": "serviceArea",
    },
    {
        "provider_prefix": "aws",
        "confidence": "ambiguous",
        "url": "https://ip-ranges.amazonaws.com/ip-ranges.json",
        "format": "aws",
        # EC2 was excluded until 0.16.0 as "somewhere in AWS, not worth the
        # bytes". Measured on a live estate, 67 of one user's 109 external
        # destinations were EC2 addresses -- unattributed, every one its own
        # bucket. "aws-ec2" is a coarse answer, but it is the honest one and
        # it turns 67 destinations into one. Collapsed it is ~58 KB.
        "services": ["EC2", "CLOUDFRONT", "S3", "API_GATEWAY", "ROUTE53_HEALTHCHECKS"],
        # EC2 is the generic compute pool: AWS lists 15.177.0.0/18 under both
        # EC2 and ROUTE53_HEALTHCHECKS, because the health checkers run on
        # EC2. The named service is the better answer, so EC2 yields any
        # prefix another named service claims, and the remainder yields to all.
        "generic_services": ["EC2"],
        # AMAZON is the superset of every service. Its remainder -- minus every
        # prefix a named service above already claims -- becomes plain "aws",
        # so nothing is published twice and the validator has nothing to
        # arbitrate. A hit means "AWS, but none of the services we name".
        "remainder": "AMAZON",
    },
    # Other clouds, same claim: hosted there, tenant unknown. Oracle publishes
    # per-region JSON; DigitalOcean and Linode publish RFC 8805 geofeeds.
    {
        "provider_prefix": "oracle-cloud",
        "confidence": "ambiguous",
        "url": "https://docs.oracle.com/iaas/tools/public_ip_ranges.json",
        "format": "oracle",
    },
    {
        "provider_prefix": "digitalocean",
        "confidence": "ambiguous",
        "url": "https://digitalocean.com/geo/google.csv",
        "format": "geofeed",
    },
    {
        "provider_prefix": "linode",
        "confidence": "ambiguous",
        "url": "https://geoip.linode.com/",
        "format": "geofeed",
    },
    {
        "provider_prefix": "google-cloud",
        "confidence": "ambiguous",
        "url": "https://www.gstatic.com/ipranges/cloud.json",
        "format": "gcp",
    },

    # --- AI agents reaching YOUR workloads --------------------------------
    #
    # Surveyed 2026-11-04 before adding anything: api.openai.com,
    # api.mistral.ai, api.perplexity.ai, api.x.ai, api.groq.com, Together,
    # Replicate, Stability, OpenRouter resolve into Cloudflare; DeepSeek and
    # Hugging Face into CloudFront; Cohere, ElevenLabs, Fireworks, Ollama into
    # Google Cloud; Cursor into EC2. None of those is attributable by address,
    # and no entry here claims it. Anthropic (own /21) and GitHub Copilot
    # (GitHub's /20) already are, above.
    #
    # What vendors DO publish, exactly, is the other direction: the egress
    # addresses their crawlers and user-triggered agents fetch from. A hit on
    # one of these as a SOURCE means an AI agent reached a workload --
    # find-unknown-endpoints attributes unknown sources through the same
    # table. `likely` because each is the vendor's own declaration of its own
    # addresses, published for exactly this purpose.
    {
        "provider_prefix": "openai-gptbot",
        "confidence": "likely",
        "url": "https://openai.com/gptbot.json",
        "format": "gcp",                      # same {"prefixes":[{"ipv4Prefix"}]} shape
    },
    {
        "provider_prefix": "openai-searchbot",
        "confidence": "likely",
        "url": "https://openai.com/searchbot.json",
        "format": "gcp",
    },
    {
        "provider_prefix": "openai-chatgpt-user",
        "confidence": "likely",
        "url": "https://openai.com/chatgpt-user.json",   # served as octet-stream; still JSON
        "format": "gcp",
    },
    {
        "provider_prefix": "perplexity-bot",
        "confidence": "likely",
        "url": "https://www.perplexity.com/perplexitybot.json",
        "format": "gcp",
    },
    {
        "provider_prefix": "perplexity-user",
        "confidence": "likely",
        "url": "https://www.perplexity.com/perplexity-user.json",
        "format": "gcp",
    },
    {
        "provider_prefix": "google-user-fetchers",
        "confidence": "likely",
        # Google's user-triggered fetchers (Gemini and other on-behalf-of-a-user
        # fetches). Subsets of goog.json, so the specific name wins by prefix
        # length over the coarse google-services bucket.
        "url": "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers-google.json",
        "format": "gcp",
    },

    # --- SaaS, from each vendor's own published list -----------------------
    #
    # Surveyed before choosing: resolving each vendor's well-known hostname and
    # RDAP-ing the result shows which of them actually own IP space. Zoom
    # (170.114.0.0/16), Dropbox, Box and Salesforce do. Slack and Atlassian
    # resolve into Amazon, Zendesk into Cloudflare, DocuSign into Microsoft --
    # those are NOT attributable by address, and nothing here pretends
    # otherwise. See docs/operations/destination-attribution.md.
    {
        "provider_prefix": "salesforce",
        "confidence": "likely",          # vendor-published, vendor-owned space
        "url": "https://ip-ranges.salesforce.com/ip-ranges.json",
        "format": "aws",                 # Salesforce serves the AWS schema
        "services": None,                # take everything; it is only ~44
    },
    {
        "provider_prefix": "google",
        "confidence": "ambiguous",       # all of Google, not a named service
        "url": "https://www.gstatic.com/ipranges/goog.json",
        "format": "gcp",
    },
    {
        "provider_prefix": "zoom",
        "confidence": "likely",
        "url": "https://assets.zoom.us/docs/ipranges/Zoom.txt",
        "format": "lines",
    },
    {
        "provider_prefix": "atlassian",
        "confidence": "likely",          # published BY Atlassian, even though
        "url": "https://ip-ranges.atlassian.com/",   # much of it sits in AWS
        "format": "atlassian",
    },
    {
        "provider_prefix": "github",
        "confidence": "likely",
        "url": "https://api.github.com/meta",
        "format": "github",
        # web/api/git only. `actions` alone is ~6,500 runner-egress prefixes
        # that answer "a CI runner phoned home", not "someone used GitHub".
        "keys": ["web", "api", "git", "packages"],
    },
    {
        "provider_prefix": "fastly",
        "confidence": "ambiguous",       # a CDN: identifies the edge, not the site
        "url": "https://api.fastly.com/public-ip-list",
        "format": "fastly",
    },

    # --- Security and ops SaaS, from each vendor's own list -----------------
    #
    # `likely` on the same footing as Atlassian: the addresses may sit in AWS,
    # but the vendor publishes exactly which ones are theirs, for this purpose.
    # Checked against the AWS feed on 2026-12-06: none of these is an identical
    # prefix to an EC2 or AMAZON entry, so longest-prefix decides every case.
    {
        "provider_prefix": "zscaler",
        "confidence": "likely",          # Zscaler's own PoP space (ZIA/ZPA)
        "url": "https://config.zscaler.com/api/zscaler.net/cenr/json",
        "format": "zscaler",
    },
    {
        "provider_prefix": "okta",
        "confidence": "likely",
        # The addresses Okta connects FROM (agents, inline hooks, event hooks).
        # A hit as a source is Okta reaching a workload; your users' egress to
        # <org>.okta.com is CDN-fronted and not claimed here.
        "url": "https://s3.amazonaws.com/okta-ip-ranges/ip_ranges.json",
        "format": "okta",
    },
    {
        "provider_prefix": "datadog",
        "confidence": "likely",
        # One bucket: agents/apm/logs are where your agents send telemetry,
        # webhooks/synthetics are Datadog reaching you. Either way it is Datadog.
        "url": "https://ip-ranges.datadoghq.com/",
        "format": "datadog",
    },
    {
        "provider_prefix": "stripe",
        "confidence": "likely",          # api.stripe.com's published addresses
        "url": "https://stripe.com/files/ips/ips_api.json",
        "format": "ip-list",
    },
    {
        "provider_prefix": "stripe-webhooks",
        "confidence": "likely",          # Stripe reaching you: a source hit
        "url": "https://stripe.com/files/ips/ips_webhooks.json",
        "format": "ip-list",
    },
]

# Per-bucket guard against a source ballooning. Collapsed EC2 is ~2,700 and
# Okta ~2,300 today, so the ceiling sits above both with room to grow; a
# bucket that exceeds it is truncated and reported, never silently taken.
MAX_PREFIXES_PER_SOURCE = 4000


def _collapse(cidrs) -> list[str]:
    """Merge adjacent and contained prefixes, v4 and v6 separately.

    The address space is identical before and after; only the count changes.
    Longest-prefix lookup is unaffected: a merged supernet is shorter than any
    more-specific range another provider holds inside it, so that provider
    still wins exactly as it did against the unmerged pieces.
    """
    v4, v6 = [], []
    for c in cidrs:
        net = ipaddress.ip_network(c)
        (v4 if net.version == 4 else v6).append(net)
    merged = list(ipaddress.collapse_addresses(v4)) + list(ipaddress.collapse_addresses(v6))
    return [str(n) for n in sorted(merged, key=lambda n: (n.version, int(n.network_address), n.prefixlen))]


def collect_json_source(spec: dict, problems: list) -> list[dict]:
    """Fetch one published JSON range file and split it into entries."""
    try:
        raw = _fetch(spec["url"])
        body = raw if spec["format"] in TEXT_FORMATS else json.loads(raw)
    except (urllib.error.URLError, OSError, json.JSONDecodeError, TimeoutError) as e:
        problems.append(f"{spec['provider_prefix']}: fetch failed: {e}")
        return []

    groups: dict[str, set] = {}
    fmt = spec["format"]

    if fmt == "o365":
        for entry in body:
            area = (entry.get(spec["split_key"]) or "common").lower()
            for cidr in entry.get("ips") or []:
                groups.setdefault(area, set()).add(cidr)
    elif fmt == "aws":
        wanted = spec.get("services")
        wanted = set(wanted) if wanted else None     # None == take everything
        remainder = spec.get("remainder")            # e.g. AMAZON: the superset
        superset: set = set()
        for key, field in (("prefixes", "ip_prefix"), ("ipv6_prefixes", "ipv6_prefix")):
            for item in body.get(key) or []:
                service = item.get("service") or "all"
                value = item.get(field)
                if not value:
                    continue
                # AWS gives one CIDR per entry; Salesforce reuses the same key
                # name for a LIST of them. Same schema on the surface, different
                # shape underneath.
                values = [value] if isinstance(value, str) else value
                if remainder and service == remainder:
                    superset.update(values)
                if wanted is not None and service not in wanted:
                    continue
                bucket = "all" if wanted is None else service.lower()
                groups.setdefault(bucket, set()).update(values)
        if remainder:
            # Minus every prefix a named service already claims, so the same
            # range is never published under two providers.
            named = set().union(*groups.values()) if groups else set()
            rest = superset - named
            if rest:
                groups["all"] = rest
    elif fmt == "gcp":
        for item in body.get("prefixes") or []:
            cidr = item.get("ipv4Prefix") or item.get("ipv6Prefix")
            if cidr:
                groups.setdefault("all", set()).add(cidr)
    elif fmt == "lines":
        for line in body.splitlines() if isinstance(body, str) else []:
            line = line.strip()
            if line and not line.startswith("#"):
                groups.setdefault("all", set()).add(line)
    elif fmt == "atlassian":
        for item in body.get("items") or []:
            cidr = item.get("cidr")
            if cidr:
                groups.setdefault("all", set()).add(cidr)
    elif fmt == "github":
        # One bucket, not one per key. GitHub serves web, git and api from the
        # SAME ranges -- 140.82.112.0/20 appears under all three -- so splitting
        # them implies a separation that does not exist and puts the identical
        # range in three providers. Microsoft 365's areas genuinely differ;
        # GitHub's do not.
        for key in spec.get("keys") or []:
            for cidr in body.get(key) or []:
                groups.setdefault("all", set()).add(cidr)
    elif fmt == "fastly":
        for cidr in (body.get("addresses") or []) + (body.get("ipv6_addresses") or []):
            groups.setdefault("all", set()).add(cidr)
    elif fmt == "oracle":
        for region in body.get("regions") or []:
            for item in region.get("cidrs") or []:
                if item.get("cidr"):
                    groups.setdefault("all", set()).add(item["cidr"])
    elif fmt == "geofeed":
        # RFC 8805: "prefix,country,region,city,postal", '#' comments.
        for line in body.splitlines() if isinstance(body, str) else []:
            line = line.strip()
            if line and not line.startswith("#"):
                groups.setdefault("all", set()).add(line.split(",", 1)[0].strip())
    elif fmt == "okta":
        for cell in body.values() if isinstance(body, dict) else []:
            for cidr in (cell.get("ip_ranges") or []) if isinstance(cell, dict) else []:
                groups.setdefault("all", set()).add(cidr)
    elif fmt == "zscaler":
        # {"zscaler.net": {"continent : X": {"city : Y": [{"range": ...}]}}}
        def _ranges(node):
            if isinstance(node, dict):
                if "range" in node:
                    yield node["range"]
                else:
                    for v in node.values():
                        yield from _ranges(v)
            elif isinstance(node, list):
                for v in node:
                    yield from _ranges(v)
        for cidr in _ranges(body):
            groups.setdefault("all", set()).add(cidr)
    elif fmt == "datadog":
        for section in body.values() if isinstance(body, dict) else []:
            if not isinstance(section, dict):
                continue
            for key in ("prefixes_ipv4", "prefixes_ipv6"):
                for cidr in section.get(key) or []:
                    groups.setdefault("all", set()).add(cidr)
    elif fmt == "ip-list":
        # {"API": ["1.2.3.4", "198.137.150.22/31", ...]}: mostly bare
        # addresses (one host each), with the odd CIDR mixed in.
        for values in body.values() if isinstance(body, dict) else []:
            for ip in values if isinstance(values, list) else []:
                if "/" in str(ip):
                    groups.setdefault("all", set()).add(str(ip))
                else:
                    addr = ipaddress.ip_address(ip)
                    groups.setdefault("all", set()).add(f"{addr}/{addr.max_prefixlen}")
    else:
        problems.append(f"{spec['provider_prefix']}: unknown format {fmt!r}")
        return []

    entries = []
    for name, cidrs in sorted(groups.items()):
        provider = (spec["provider_prefix"] if name in ("all", "common")
                    else f"{spec['provider_prefix']}-{name}")
        valid = []
        for cidr in sorted(cidrs, key=_cidr_sort_key_safe):
            try:
                ipaddress.ip_network(cidr)
                valid.append(cidr)
            except ValueError:
                problems.append(f"{provider}: unparseable {cidr!r}")
        if not valid:
            continue
        valid = _collapse(valid)
        if len(valid) > MAX_PREFIXES_PER_SOURCE:
            problems.append(
                f"{provider}: {len(valid)} prefixes exceeds the "
                f"{MAX_PREFIXES_PER_SOURCE} cap; truncated"
            )
            valid = valid[:MAX_PREFIXES_PER_SOURCE]
        entries.append({
            "provider": provider,
            "confidence": spec["confidence"],
            "cidrs": valid,
            "source": "published",
            "source_urls": [spec["url"].split("?")[0]],
        })
    return _yield_identical_to_more_specific_service(entries, spec)


def _yield_identical_to_more_specific_service(entries: list[dict], spec: dict) -> list[dict]:
    """Within one source, drop a prefix from a generic bucket when a named
    bucket publishes the identical prefix.

    Overlap is fine (longest-prefix decides); an IDENTICAL prefix under two
    providers is the one case it cannot decide, and AWS produces them: EC2 is
    the pool everything else runs in, so 15.177.0.0/18 appears under both EC2
    and ROUTE53_HEALTHCHECKS. Named service beats generic, generic beats the
    remainder. Done after collapsing, because merging can create an identical
    block out of pieces that were not.
    """
    generic = {g.lower() for g in spec.get("generic_services") or []}
    prefix = spec["provider_prefix"]
    def rank(entry):           # 0 = named service, 1 = generic, 2 = remainder
        if entry["provider"] == prefix:
            return 2
        return 1 if entry["provider"][len(prefix) + 1:] in generic else 0
    if not generic and not spec.get("remainder"):
        return entries
    claimed: set[str] = set()
    for entry in sorted(entries, key=rank):
        kept = [c for c in entry["cidrs"] if c not in claimed]
        entry["cidrs"] = kept
        claimed.update(kept)
    return [e for e in entries if e["cidrs"]]



def _split_google_services(entries: list[dict]) -> list[dict]:
    """Turn "all of Google" into "Google's own services".

    goog.json is every Google netblock; cloud.json is the GCP customer subset.
    Google documents the difference as goog minus cloud, and that difference is
    the useful one here: Gmail, Workspace and Search, as opposed to "someone's
    VM in GCP". Leaving both in produced identical ranges in two providers,
    which is the one overlap longest-prefix cannot arbitrate.
    """
    google = next((e for e in entries if e["provider"] == "google"), None)
    cloud = next((e for e in entries if e["provider"] == "google-cloud"), None)
    if google is None or cloud is None:
        return entries
    cloud_set = set(cloud["cidrs"])
    remaining = [c for c in google["cidrs"] if c not in cloud_set]
    if not remaining:
        return [e for e in entries if e is not google]
    google["cidrs"] = remaining
    google["provider"] = "google-services"
    google["note"] = "goog.json minus cloud.json: Google's own services, not GCP"
    return entries

def _cidr_sort_key_safe(cidr: str):
    try:
        return _cidr_sort_key(cidr)
    except ValueError:
        return (9, 0, 0)


TEXT_FORMATS = {"lines", "geofeed"}
RATE_LIMIT_RETRIES = 4


def _fetch(url: str) -> str:
    """GET with a backoff on 429 and on transient connection errors.

    rdap.org starts answering 429 after roughly ten quick lookups, and the
    table now has ten RDAP seeds; it also resets connections under load (two of
    Meta's five seeds failed that way on the first run). Unretried, either
    reads as "RDAP fetch failed" and the vendor ships with part of its space or
    none of it. A 4xx other than 429 is a real answer and is not retried.
    """
    req = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept": "application/rdap+json, application/json, text/plain",
    })
    for attempt in range(RATE_LIMIT_RETRIES + 1):
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                return resp.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            if e.code != 429 or attempt == RATE_LIMIT_RETRIES:
                raise
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            if attempt == RATE_LIMIT_RETRIES:
                raise
        time.sleep(2.0 * (attempt + 1))


def _rdap_org(body: dict) -> str | None:
    """Registrant organisation name from an RDAP response."""
    for entity in body.get("entities") or []:
        roles = entity.get("roles") or []
        if "registrant" not in roles and "administrative" not in roles:
            continue
        vcard = entity.get("vcardArray")
        if not (isinstance(vcard, list) and len(vcard) > 1):
            continue
        for field in vcard[1]:
            if isinstance(field, list) and len(field) > 3 and field[0] == "fn":
                return str(field[3])
    return None


def _rdap_cidrs(body: dict) -> list[str]:
    out = []
    for c in body.get("cidr0_cidrs") or []:
        prefix = c.get("v4prefix") or c.get("v6prefix")
        length = c.get("length")
        if prefix and length is not None:
            out.append(f"{prefix}/{length}")
    return out


def collect_rdap(spec: dict, problems: list) -> dict | None:
    cidrs: set[str] = set()
    sources: set[str] = set()
    for seed in spec["seeds"]:
        url = f"https://rdap.org/ip/{seed}"
        try:
            body = json.loads(_fetch(url))
        except (urllib.error.URLError, OSError, json.JSONDecodeError, TimeoutError) as e:
            problems.append(f"{spec['provider']}: RDAP fetch failed for {seed}: {e}")
            continue

        org = _rdap_org(body) or ""
        if spec["expect_org"].lower() not in org.lower():
            # Loud, not silent: a reassigned range means we would otherwise keep
            # attributing an unrelated company's traffic to an AI vendor.
            problems.append(
                f"{spec['provider']}: seed {seed} now registered to {org!r}, "
                f"expected {spec['expect_org']!r} -- range reassigned?"
            )
            continue

        found = _rdap_cidrs(body)
        if not found:
            problems.append(f"{spec['provider']}: RDAP returned no CIDR for {seed}")
            continue
        cidrs.update(found)
        sources.add(url)

    if not cidrs:
        return None
    return {
        "provider": spec["provider"],
        "confidence": spec["confidence"],
        "cidrs": sorted(cidrs, key=_cidr_sort_key),
        "source": "rdap",
        "source_urls": sorted(sources),
        "registrant": spec["expect_org"],
    }


def collect_published(spec: dict, problems: list) -> dict | None:
    cidrs: set[str] = set()
    ok_urls: list[str] = []
    for url in spec["urls"]:
        try:
            text = _fetch(url)
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            problems.append(f"{spec['provider']}: fetch failed for {url}: {e}")
            continue
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                ipaddress.ip_network(line)
            except ValueError:
                problems.append(f"{spec['provider']}: unparseable entry {line!r} from {url}")
                continue
            cidrs.add(line)
        ok_urls.append(url)

    if not cidrs:
        return None
    return {
        "provider": spec["provider"],
        "confidence": spec["confidence"],
        "cidrs": _collapse(cidrs),
        "source": "published",
        "source_urls": ok_urls,
    }


def _cidr_sort_key(cidr: str):
    net = ipaddress.ip_network(cidr)
    return (net.version, int(net.network_address), net.prefixlen)



# One vendor, several agent lists, the same addresses in more than one of
# them: OpenAI publishes six /25s under both gptbot.json and searchbot.json.
# Two providers claiming the identical CIDR would make the lookup depend on
# load order, and the validator rightly refuses it. The address is still
# unambiguously the vendor's, so it moves to a combined entry that says so.
SHARED_AGENT_PROVIDERS = {"openai": "openai-agents"}


def _merge_shared_agent_ranges(entries: list[dict], problems: list) -> list[dict]:
    by_cidr: dict[str, list[dict]] = {}
    for e in entries:
        for c in e["cidrs"]:
            by_cidr.setdefault(c, []).append(e)
    moved: dict[str, set] = {}
    urls: dict[str, set] = {}
    for cidr, owners in by_cidr.items():
        if len(owners) < 2:
            continue
        vendors = {o["provider"].split("-", 1)[0] for o in owners}
        if len(vendors) != 1 or next(iter(vendors)) not in SHARED_AGENT_PROVIDERS:
            continue                                   # cross-vendor: leave for _validate
        merged = SHARED_AGENT_PROVIDERS[next(iter(vendors))]
        for o in owners:
            o["cidrs"] = [c for c in o["cidrs"] if c != cidr]
            urls.setdefault(merged, set()).update(o.get("source_urls") or [])
        moved.setdefault(merged, set()).add(cidr)
    out = [e for e in entries if e["cidrs"]]
    for merged, cidrs in moved.items():
        out.append({"provider": merged, "confidence": "likely", "cidrs": sorted(cidrs),
                    "source": "published", "source_urls": sorted(urls[merged]),
                    "note": "listed under several of the vendor's agent lists"})
    return out

def _validate(entries: list[dict], previous: dict | None, problems: list) -> None:
    """Refuse to ship a table that is worse than the one already committed.

    A partial outage must not quietly delete a provider: attribution would drop
    to "unknown" for that vendor and the report would look clean rather than
    broken.
    """
    for entry in entries:
        for cidr in entry["cidrs"]:
            ipaddress.ip_network(cidr)  # raises on malformed

    # Overlap between providers is EXPECTED now and is not a problem: lookup is
    # longest-prefix-match, so Microsoft 365's 20.20.32.0/19 correctly beats the
    # coarse azure-hosted 20.0.0.0/8 containing it. That is the desired answer --
    # the more specific claim wins.
    #
    # What is genuinely ambiguous is two providers claiming the IDENTICAL range,
    # where there is no "more specific" to prefer and the result depends on
    # insertion order.
    seen: dict = {}
    for entry in entries:
        for cidr in entry["cidrs"]:
            net = ipaddress.ip_network(cidr)
            owner = seen.get(net)
            # Same vendor, different facet: GitHub lists one IPv6 range under
            # both `api` and `web`. Either answer names GitHub, so there is
            # nothing to arbitrate -- only a cross-VENDOR collision matters.
            same_vendor = (owner or "").split("-")[0] == entry["provider"].split("-")[0]
            if owner is not None and owner != entry["provider"] and not same_vendor:
                problems.append(
                    f"{net} is claimed by both {owner} and {entry['provider']} -- "
                    f"identical ranges have no longest-prefix winner"
                )
            seen.setdefault(net, entry["provider"])

    if previous:
        had = {e["provider"] for e in previous.get("entries", [])}
        now = {e["provider"] for e in entries}
        for gone in sorted(had - now):
            problems.append(f"provider {gone} disappeared from the refreshed table")


def build(problems: list, previous: dict | None) -> dict:
    entries: list[dict] = []
    for spec in RDAP_SEEDS:
        entry = collect_rdap(spec, problems)
        if entry:
            entries.append(entry)
    for spec in PUBLISHED_LISTS:
        entry = collect_published(spec, problems)
        if entry:
            entries.append(entry)
    for spec in JSON_SOURCES:
        entries.extend(collect_json_source(spec, problems))
    for spec in STATIC_ENTRIES:
        entries.append({**spec, "cidrs": sorted(spec["cidrs"], key=_cidr_sort_key)})

    entries = _split_google_services(entries)
    entries.sort(key=lambda e: e["provider"])
    entries = _merge_shared_agent_ranges(entries, problems)
    _validate(entries, previous, problems)
    return {
        "_comment": (
            "GENERATED by scripts/refresh_ip_ranges.py -- do not edit by hand. "
            "Read at runtime for offline CIDR attribution; the server performs "
            "no network I/O for this."
        ),
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "entries": entries,
    }


def _comparable(doc: dict) -> str:
    """Everything except the timestamp, so an unchanged refresh is a no-op."""
    return json.dumps({k: v for k, v in doc.items() if k != "generated_at"},
                      sort_keys=True, indent=2)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true",
                    help="verify the committed file is current; do not write")
    args = ap.parse_args()

    previous = None
    if OUTPUT.exists():
        try:
            previous = json.loads(OUTPUT.read_text())
        except json.JSONDecodeError:
            pass

    problems: list[str] = []
    doc = build(problems, previous)

    for p in problems:
        print(f"WARNING: {p}", file=sys.stderr)

    total = sum(len(e["cidrs"]) for e in doc["entries"])
    print(f"{len(doc['entries'])} providers, {total} CIDRs")
    for e in doc["entries"]:
        print(f"  {e['provider']:20} {e['confidence']:10} {len(e['cidrs']):4} cidr  ({e['source']})")

    if previous and _comparable(previous) == _comparable(doc):
        print("unchanged")
        return 1 if problems else 0

    if args.check:
        print("STALE: committed ip_ranges.json differs from upstream", file=sys.stderr)
        return 2

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    print(f"wrote {OUTPUT}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
