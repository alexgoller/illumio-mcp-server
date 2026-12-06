"""The generated attribution table and the guards on its refresh.

No network: these read the committed file and exercise the script's validation
in isolation. The refresh itself runs in CI, never at runtime -- the server
performs no network I/O for attribution, which keeps it deterministic and keeps
customer destination IPs off third-party services.
"""
import importlib.util
import ipaddress
import json
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
DATA = REPO / "src" / "illumio_mcp" / "data" / "ip_ranges.json"


@pytest.fixture(scope="module")
def refresh():
    """Import the script by path; scripts/ is not a package."""
    spec = importlib.util.spec_from_file_location(
        "refresh_ip_ranges", REPO / "scripts" / "refresh_ip_ranges.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def table():
    return json.loads(DATA.read_text())


# ----- the shipped table -----

def test_data_file_is_committed():
    """Runtime falls back to a minimal built-in table when this is absent, so a
    missing file degrades quietly -- worth failing loudly in CI instead."""
    assert DATA.exists(), f"{DATA} missing; run scripts/refresh_ip_ranges.py"


def test_every_cidr_parses(table):
    for entry in table["entries"]:
        assert entry["cidrs"], f"{entry['provider']} has no ranges"
        for cidr in entry["cidrs"]:
            ipaddress.ip_network(cidr)


def test_confidence_is_constrained(table):
    for entry in table["entries"]:
        assert entry["confidence"] in ("likely", "ambiguous")


# Address space that identifies a PLATFORM rather than a tenant. None of these
# may ever claim `likely`, whoever publishes the list.
SHARED_INFRASTRUCTURE = {
    "cloudflare-fronted", "fastly", "azure-hosted", "google-cloud",
    "google-services", "microsoft365", "microsoft365-exchange",
    "microsoft365-sharepoint", "microsoft365-skype",
    "aws", "oracle-cloud", "digitalocean", "linode",
}


def test_likely_entries_have_real_provenance(table):
    """`likely` asserts vendor ownership, so it needs a source -- RDAP, or the
    vendor's own published range file. It must never rest on someone's memory:
    the original hand-written table claimed `likely` for three ranges RDAP shows
    registered to Microsoft."""
    for entry in table["entries"]:
        if entry["confidence"] != "likely":
            continue
        if entry["source"] == "rdap":
            assert entry.get("registrant"), f"{entry['provider']}: no registrant"
        else:
            assert entry["source"] == "published", entry["provider"]
            assert entry.get("source_urls"), (
                f"{entry['provider']} claims vendor ownership with no source URL"
            )


def test_shared_infrastructure_never_claims_a_vendor(table):
    """A CDN or cloud range identifies the platform, never whose tenant it is."""
    for entry in table["entries"]:
        if entry["provider"] in SHARED_INFRASTRUCTURE or entry["provider"].startswith("aws-"):
            assert entry["confidence"] == "ambiguous", (
                f"{entry['provider']} must stay ambiguous: the address belongs to "
                f"the platform, and thousands of unrelated tenants share it"
            )


def test_provenance_is_recorded(table):
    assert table.get("generated_at")
    for entry in table["entries"]:
        assert entry.get("source")


def test_identical_ranges_are_not_claimed_twice(table):
    """Overlap is fine and expected -- lookup is longest-prefix, so Microsoft
    365's /19 correctly beats the coarse Azure /8 containing it. What has no
    winner is two providers claiming the SAME range."""
    seen = {}
    for entry in table["entries"]:
        for cidr in entry["cidrs"]:
            net = ipaddress.ip_network(cidr)
            owner = seen.setdefault(net, entry["provider"])
            assert owner == entry["provider"], (
                f"{net} claimed by both {owner} and {entry['provider']}"
            )


def test_overlaps_resolve_to_the_more_specific_provider(table):
    """The behaviour that replaced the no-overlap rule."""
    from illumio_mcp.ip_match import PrefixMatcher
    m = PrefixMatcher([("20.0.0.0/8", "broad"), ("20.20.32.0/19", "specific")])
    assert m.lookup("20.20.32.5") == "specific"
    assert m.lookup("20.99.1.1") == "broad"


# ----- refresh guards -----

def test_validate_rejects_a_disappearing_provider(refresh):
    """A partial source outage must not silently delete a provider: attribution
    would drop to unknown and the report would look clean rather than broken."""
    problems = []
    refresh._validate(
        [{"provider": "anthropic", "cidrs": ["160.79.104.0/21"]}],
        {"entries": [{"provider": "anthropic"}, {"provider": "cloudflare-fronted"}]},
        problems,
    )
    assert any("cloudflare-fronted" in p and "disappeared" in p for p in problems)


def test_validate_allows_nested_ranges_from_different_providers(refresh):
    """Nesting is how Microsoft 365's /19 lives inside the coarse Azure /8.
    Longest-prefix picks the specific one, which is the desired answer, so this
    must NOT be reported as a problem."""
    problems = []
    refresh._validate(
        [{"provider": "a", "cidrs": ["10.0.0.0/8"]},
         {"provider": "b", "cidrs": ["10.1.0.0/16"]}],
        None, problems,
    )
    assert problems == []


def test_validate_rejects_identical_ranges_from_two_providers(refresh):
    """No 'more specific' exists here, so the answer depends on insertion
    order -- the one overlap case that really is ambiguous."""
    problems = []
    refresh._validate(
        [{"provider": "a", "cidrs": ["10.0.0.0/8"]},
         {"provider": "b", "cidrs": ["10.0.0.0/8"]}],
        None, problems,
    )
    assert any("claimed by both" in p for p in problems)


def test_validate_raises_on_malformed_cidr(refresh):
    with pytest.raises(ValueError):
        refresh._validate([{"provider": "a", "cidrs": ["not-a-cidr"]}], None, [])


def test_rdap_org_mismatch_is_reported_not_silently_accepted(refresh, monkeypatch):
    """If a range is reassigned, we must fail loudly rather than keep
    attributing an unrelated company's traffic to an AI vendor."""
    body = {
        "cidr0_cidrs": [{"v4prefix": "23.102.140.112", "length": 28}],
        "entities": [{"roles": ["registrant"],
                      "vcardArray": ["vcard", [["fn", {}, "text", "Microsoft Corporation"]]]}],
    }
    monkeypatch.setattr(refresh, "_fetch", lambda url: json.dumps(body))
    problems = []
    result = refresh.collect_rdap(
        {"provider": "openai", "confidence": "likely",
         "expect_org": "OpenAI", "seeds": ["23.102.140.113"]}, problems)
    assert result is None, "a reassigned range must not be published"
    assert any("Microsoft" in p and "reassigned" in p for p in problems)


def test_rdap_fetch_failure_does_not_emit_a_partial_entry(refresh, monkeypatch):
    def boom(url):
        raise OSError("network down")
    monkeypatch.setattr(refresh, "_fetch", boom)
    problems = []
    assert refresh.collect_rdap(
        {"provider": "anthropic", "confidence": "likely",
         "expect_org": "Anthropic", "seeds": ["160.79.104.100"]}, problems) is None
    assert any("failed" in p for p in problems)


def test_comparable_ignores_only_the_timestamp(refresh):
    """An unchanged refresh must be a no-op, or CI opens an empty PR weekly."""
    a = {"generated_at": "2026-01-01T00:00:00Z", "entries": [{"provider": "x"}]}
    b = {"generated_at": "2026-06-01T00:00:00Z", "entries": [{"provider": "x"}]}
    c = {"generated_at": "2026-01-01T00:00:00Z", "entries": [{"provider": "y"}]}
    assert refresh._comparable(a) == refresh._comparable(b)
    assert refresh._comparable(a) != refresh._comparable(c)


# ----- SaaS coverage: what is attributable, and what provably is not -----

def test_saas_providers_are_present(table):
    """The vendors people actually ask about, each from its own published list
    or from RDAP."""
    providers = {e["provider"] for e in table["entries"]}
    for expected in ("salesforce", "workday", "zoom", "google-services",
                     "microsoft365-exchange", "github", "atlassian",
                     "dropbox", "box",
                     # 0.16.0
                     "apple", "meta", "okta", "zscaler", "datadog", "stripe",
                     "stripe-webhooks", "aws-ec2", "aws", "oracle-cloud",
                     "digitalocean", "linode"):
        assert expected in providers, f"{expected} missing from the table"


def test_vendor_owned_space_is_likely_and_shared_infra_is_not():
    """Confidence must track who owns the address, not who is popular."""
    from illumio_mcp.tools.traffic import classify_destination
    assert classify_destination("209.177.165.18")[1] == "likely"      # Workday's own
    assert classify_destination("170.114.52.2")[1] == "likely"        # Zoom's own
    for shared in ("172.66.0.243",):                                  # Cloudflare edge
        assert classify_destination(shared)[1] == "ambiguous"


def test_google_services_is_not_the_same_as_google_cloud(table):
    """goog.json minus cloud.json: Gmail and Workspace, as opposed to someone's
    VM in GCP. Keeping both unsubtracted put identical ranges in two providers,
    the one overlap longest-prefix cannot arbitrate."""
    by = {e["provider"]: set(e["cidrs"]) for e in table["entries"]}
    assert "google-services" in by and "google-cloud" in by
    assert not (by["google-services"] & by["google-cloud"])


def test_cdn_fronted_saas_are_not_falsely_claimed(table):
    """Slack, Zendesk, DocuSign and ServiceNow do not own the addresses they
    answer on. Claiming them would attribute a CDN's whole tenant base to one
    vendor."""
    providers = {e["provider"] for e in table["entries"]}
    for impossible in ("slack", "zendesk", "docusign", "servicenow"):
        assert impossible not in providers, (
            f"{impossible} is CDN-fronted; no IP range can attribute it"
        )


def test_github_actions_bulk_is_excluded(table):
    """`actions` alone is ~6,500 runner-egress prefixes meaning 'a CI runner
    phoned home', not 'someone used GitHub'. GitHub is also ONE provider, not
    one per key: web, git and api are served from the same ranges, so splitting
    them would imply a separation that does not exist."""
    providers = {e["provider"] for e in table["entries"]}
    assert "github-actions" not in providers
    assert not any(p.startswith("github-") for p in providers)
    gh = sum(len(e["cidrs"]) for e in table["entries"] if e["provider"].startswith("github"))
    assert gh < 500, f"github ranges ballooned to {gh}"


def test_table_stays_within_a_sane_size(table):
    """Attribution is bundled package data. With EC2, the AWS remainder, four
    clouds and six more vendors it is ~11,600 collapsed prefixes and ~340 KB
    (0.16.0); the raw feeds behind it are over 40,000. The ceiling is there so
    a source that balloons shows up as a failed test, not a 2 MB wheel."""
    total = sum(len(e["cidrs"]) for e in table["entries"])
    assert total < 16000, f"{total} ranges is more than this should carry"
    assert DATA.stat().st_size < 600_000, f"{DATA.stat().st_size} bytes of package data"


def test_every_bucket_is_collapsed(table):
    """A bucket with two prefixes that merge was written uncollapsed, which
    means a parser bypassed _collapse."""
    for entry in table["entries"]:
        nets = [ipaddress.ip_network(c) for c in entry["cidrs"]]
        for version in (4, 6):
            same = [n for n in nets if n.version == version]
            assert len(list(ipaddress.collapse_addresses(same))) == len(same), (
                f"{entry['provider']}: v{version} prefixes are not collapsed"
            )


def test_ec2_addresses_observed_in_the_field_are_attributed(table):
    """67 of one user's 109 external destinations on a live estate were these
    EC2 ranges, each its own unattributed bucket. Coarse, but "aws-ec2" is the
    honest answer and it is one destination, not 67."""
    from illumio_mcp.tools.traffic import classify_destination
    for ip in ("54.176.188.10", "52.202.184.227", "34.203.104.95", "44.214.113.64"):
        assert classify_destination(ip) == ("aws-ec2", "ambiguous"), ip


def test_aws_remainder_never_duplicates_a_named_service(table):
    by = {e["provider"]: {ipaddress.ip_network(c) for c in e["cidrs"]} for e in table["entries"]}
    named = set().union(*(v for k, v in by.items() if k.startswith("aws-")))
    assert not (by["aws"] & named), "AMAZON remainder republishes a named-service prefix"


def test_consumer_platforms_are_attributed_from_rdap(table):
    from illumio_mcp.tools.traffic import classify_destination
    assert classify_destination("17.253.144.10") == ("apple", "likely")
    assert classify_destination("157.240.1.35") == ("meta", "likely")
    by = {e["provider"]: e for e in table["entries"]}
    assert by["apple"]["registrant"] == "Apple" and by["meta"]["registrant"] == "Meta"
    assert len(by["meta"]["cidrs"]) >= 5, "Meta's five ARIN seeds should all resolve"


def test_stripe_lists_stay_host_sized(table):
    """Stripe publishes bare addresses, each a host route, with the odd /31
    mixed in. _collapse then merges adjacent hosts into exact-cover blocks
    (four consecutive /32s become one /30) -- the same addresses, not a wider
    claim. What must never appear is a block that covers addresses Stripe did
    not list, so a vendor that publishes hosts has nothing near a /24."""
    for e in table["entries"]:
        if e["provider"].startswith("stripe"):
            for c in e["cidrs"]:
                n = ipaddress.ip_network(c)
                assert n.prefixlen >= (24 if n.version == 4 else 120), f"{e['provider']}: {c}"


def test_vendor_lists_inside_aws_still_win_by_prefix_length(table):
    """Okta, Datadog and Stripe sit in AWS address space. Their published
    prefixes are more specific than EC2's, so the vendor wins; the one case
    that could not be arbitrated -- an identical prefix -- is checked above by
    test_identical_ranges_are_not_claimed_twice."""
    from illumio_mcp.tools.traffic import classify_destination
    by = {e["provider"]: e["cidrs"] for e in table["entries"]}
    for vendor in ("okta", "datadog", "stripe"):
        probe = ipaddress.ip_network(by[vendor][0]).network_address
        assert classify_destination(str(probe))[0] == vendor, (vendor, probe)


# ----- 0.16.0: EC2, the AWS remainder, collapsing, and six more vendors -----

def test_collapse_merges_adjacent_and_contained_prefixes(refresh):
    """AWS publishes 1,918 EC2 v4 prefixes that collapse to 721 -- the same
    address space, a third of the bytes. Lookup is unaffected: a merged
    supernet is still shorter than any more-specific range another provider
    may hold inside it, so longest-prefix still prefers the other provider."""
    out = refresh._collapse(["10.0.0.128/25", "10.0.0.0/25", "10.0.0.0/26",
                             "2001:db8:8000::/33", "2001:db8::/33", "192.0.2.0/24"])
    assert out == ["10.0.0.0/24", "192.0.2.0/24", "2001:db8::/32"]


AWS_BODY = {
    "prefixes": [
        {"ip_prefix": "3.0.0.0/15", "service": "AMAZON"},
        {"ip_prefix": "3.0.0.0/15", "service": "EC2"},
        {"ip_prefix": "13.32.0.0/15", "service": "AMAZON"},
        {"ip_prefix": "13.32.0.0/15", "service": "CLOUDFRONT"},
        {"ip_prefix": "52.94.0.0/22", "service": "AMAZON"},       # neither: the remainder
        {"ip_prefix": "52.94.4.0/22", "service": "AMAZON"},       # adjacent: collapses with the above
        {"ip_prefix": "99.0.0.0/8", "service": "ROUTE53_RESOLVER"},  # not asked for
        # Real case: AWS lists the same /18 under EC2 and a named service.
        {"ip_prefix": "15.177.0.0/18", "service": "EC2"},
        {"ip_prefix": "15.177.0.0/18", "service": "ROUTE53_HEALTHCHECKS"},
        {"ip_prefix": "15.177.0.0/18", "service": "AMAZON"},
    ],
    "ipv6_prefixes": [
        {"ipv6_prefix": "2600:1f00::/40", "service": "AMAZON"},
        {"ipv6_prefix": "2600:1f00::/40", "service": "EC2"},
    ],
}


def test_aws_remainder_is_amazon_minus_every_named_service(refresh, monkeypatch):
    """EC2 and AMAZON publish the same prefixes; the validator rightly refuses
    identical ranges under two providers. The remainder bucket is therefore
    AMAZON minus everything a named service already claims, so "aws" means
    "somewhere in AWS that is not EC2, S3 or CloudFront" and nothing collides."""
    monkeypatch.setattr(refresh, "_fetch", lambda url: json.dumps(AWS_BODY))
    problems = []
    entries = refresh.collect_json_source({
        "provider_prefix": "aws", "confidence": "ambiguous", "url": "https://x/aws.json",
        "format": "aws", "services": ["EC2", "CLOUDFRONT", "ROUTE53_HEALTHCHECKS"],
        "generic_services": ["EC2"], "remainder": "AMAZON",
    }, problems)
    by = {e["provider"]: e["cidrs"] for e in entries}
    assert problems == []
    assert by["aws-ec2"] == ["3.0.0.0/15", "2600:1f00::/40"], "EC2 yields the /18 to the named service"
    assert by["aws-route53_healthchecks"] == ["15.177.0.0/18"]
    assert by["aws-cloudfront"] == ["13.32.0.0/15"]
    assert by["aws"] == ["52.94.0.0/21"], "remainder = AMAZON minus named, collapsed"
    assert "aws-route53_resolver" not in by
    refresh._validate(entries, None, problems)
    assert problems == []


@pytest.mark.parametrize("fmt, body, expected", [
    ("oracle",
     {"regions": [{"region": "us-ashburn-1", "cidrs": [{"cidr": "129.213.0.0/16", "tags": ["OCI"]}]},
                  {"region": "eu-frankfurt-1", "cidrs": [{"cidr": "130.61.0.0/16", "tags": []}]}]},
     ["129.213.0.0/16", "130.61.0.0/16"]),
    ("geofeed",
     "# RFC 8805 geofeed\n5.101.96.0/21,NL,NL-NH,Amsterdam,\n\n24.144.64.0/22,US,US-NJ,North Bergen,\n",
     ["5.101.96.0/21", "24.144.64.0/22"]),
    ("okta",
     {"us_cell_1": {"ip_ranges": ["3.33.180.75/32", "54.66.255.252/32"]},
      "emea_cell_2": {"ip_ranges": ["18.99.192.52/31"]}},
     ["3.33.180.75/32", "18.99.192.52/31", "54.66.255.252/32"]),
    ("zscaler",
     {"zscaler.net": {"continent : EMEA": {"city : Abu Dhabi II": [{"range": "159.254.250.0/23", "vpn": ""}],
                                            "city : Amsterdam II": [{"range": "147.161.173.0/24"}]}}},
     ["147.161.173.0/24", "159.254.250.0/23"]),
    ("datadog",
     {"version": 63, "agents": {"prefixes_ipv4": ["3.233.144.0/20"], "prefixes_ipv6": ["2600:1f18:24e6:b900::/56"]},
      "logs": {"prefixes_ipv4": ["3.233.144.0/20", "35.168.8.0/24"], "prefixes_ipv6": []}},
     ["3.233.144.0/20", "35.168.8.0/24", "2600:1f18:24e6:b900::/56"]),
    ("ip-list",
     {"API": ["13.112.224.240", "13.115.13.148", "198.137.150.22/31", "2600:1f18::1"]},
     ["13.112.224.240/32", "13.115.13.148/32", "198.137.150.22/31", "2600:1f18::1/128"]),
])
def test_new_source_formats_parse(refresh, monkeypatch, fmt, body, expected):
    payload = body if isinstance(body, str) else json.dumps(body)
    monkeypatch.setattr(refresh, "_fetch", lambda url: payload)
    problems = []
    entries = refresh.collect_json_source({
        "provider_prefix": "vendor", "confidence": "likely",
        "url": "https://x/ranges", "format": fmt,
    }, problems)
    assert problems == []
    assert [e["provider"] for e in entries] == ["vendor"]
    assert entries[0]["cidrs"] == expected


def test_fetch_backs_off_on_rate_limit(refresh, monkeypatch):
    """rdap.org answers 429 after roughly ten quick lookups. With ten seeds in
    the table that is every weekly refresh, and a 429 that is not retried
    reads as 'RDAP fetch failed', which the table then ships as a warning
    while silently dropping the vendor."""
    import io, urllib.error
    calls = {"n": 0}
    def fake_urlopen(req, timeout=None):
        calls["n"] += 1
        if calls["n"] < 3:
            raise urllib.error.HTTPError(req.full_url, 429, "Too Many Requests", {}, io.BytesIO(b""))
        class R:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return b'{"ok": true}'
        return R()
    slept = []
    monkeypatch.setattr(refresh.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(refresh.time, "sleep", slept.append)
    assert json.loads(refresh._fetch("https://rdap.org/ip/17.253.144.10")) == {"ok": True}
    assert calls["n"] == 3 and len(slept) == 2 and slept[1] > slept[0]


def test_fetch_gives_up_on_persistent_rate_limit(refresh, monkeypatch):
    import io, urllib.error
    def always_429(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 429, "Too Many Requests", {}, io.BytesIO(b""))
    monkeypatch.setattr(refresh.urllib.request, "urlopen", always_429)
    monkeypatch.setattr(refresh.time, "sleep", lambda s: None)
    with pytest.raises(urllib.error.HTTPError):
        refresh._fetch("https://rdap.org/ip/1.1.1.1")
