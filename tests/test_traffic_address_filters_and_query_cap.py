"""IP / CIDR include filters, and get-traffic-flows pulling wider than it returns.

Found against a live POC tenant:

* Several IPs in one include list were ANDed into a single block. One endpoint
  has one address, so ["9.46.172.20", "9.46.168.13"] could never match and the
  query silently returned nothing. A list of addresses now means "any of these".
* CIDR blocks ("9.46.168.0/24") fell through every resolver branch and reached
  the SDK raw, where its inet_aton-based parser rejected them. Explorer takes
  them in the same `ip_address` field as single addresses.
* get-traffic-flows clamped the PCE QUERY to MCP_BUG_MAX_RESULTS (500) even
  though it groups before responding, so group_by ran over whatever 500 flows
  Explorer returned first -- under a day of a 30-day window on a busy estate.
  The query now pulls wide; the RESPONSE stays bounded at 500 grouped rows.
* get-traffic-flows-summary's truncation note quoted the response cap (500) as
  the "server ceiling" for max_results; the ceiling is MCP_QUERY_MAX_RESULTS.

No PCE required.
"""
import json

import pandas as pd
import pytest
from illumio import TrafficQuery

from illumio_mcp.context import ToolContext
from illumio_mcp.tools import traffic
from illumio_mcp.tools.constants import MCP_BUG_MAX_RESULTS, MCP_QUERY_MAX_RESULTS
from illumio_mcp.tools.traffic import (
    NA,
    _build_split_response,
    _normalise_filter,
    _resolve_filter_block,
    _resolve_label_filters,
    handle_get_traffic_flows,
)

LABEL = "/orgs/1/labels/48"


def _resolve(arguments):
    class _NoPCE:
        labels = None
    return _resolve_label_filters(_NoPCE(), arguments)


def _build(**kwargs):
    args = dict(start_date="2026-10-01", end_date="2026-10-02",
                include_sources=[[]], include_destinations=[[]],
                exclude_sources=[], exclude_destinations=[],
                include_services=[], exclude_services=[], policy_decisions=[],
                max_results=10, query_name="contract-test")
    args.update(kwargs)
    return TrafficQuery.build(**args)


# --- CIDR -------------------------------------------------------------------

@pytest.mark.parametrize("cidr", ["9.46.168.0/24", "10.0.0.0/8", "2001:db8::/32",
                                  "9.46.168.13/32"])
def test_cidr_resolves_to_an_ip_address_filter(cidr):
    assert _resolve_filter_block([cidr], {}, []) == [{"ip_address": cidr}]


def test_cidr_survives_the_sdk():
    args = {"include_sources": ["9.46.168.0/24"]}
    _resolve(args)
    query = _build(include_sources=_normalise_filter(args["include_sources"]))
    assert query.sources.include == [[{"ip_address": "9.46.168.0/24"}]]


def test_cidr_is_valid_on_exclude_too():
    args = {"exclude_sources": ["9.46.168.0/24"]}
    _resolve(args)
    query = _build(exclude_sources=args["exclude_sources"])
    assert query.sources.exclude == [{"ip_address": "9.46.168.0/24"}]


@pytest.mark.parametrize("not_a_cidr", ["9.46.168.0/33", "/orgs/1/workloads/x",
                                        "app=web", "a/b"])
def test_things_with_slashes_that_are_not_cidrs_are_left_alone(not_a_cidr):
    assert not traffic._is_ip_network(not_a_cidr)


# --- several addresses are ORed ---------------------------------------------

def test_several_ips_become_one_block_each():
    args = {"include_sources": ["9.46.172.20", "9.46.168.13", "9.46.168.0/24"]}
    _resolve(args)
    assert _normalise_filter(args["include_sources"]) == [
        [{"ip_address": "9.46.172.20"}],
        [{"ip_address": "9.46.168.13"}],
        [{"ip_address": "9.46.168.0/24"}],
    ]


def test_ored_ips_survive_the_sdk():
    args = {"include_destinations": ["9.214.80.135", "9.214.81.84"]}
    _resolve(args)
    query = _build(include_destinations=_normalise_filter(args["include_destinations"]))
    assert query.destinations.include == [[{"ip_address": "9.214.80.135"}],
                                          [{"ip_address": "9.214.81.84"}]]


def test_unresolved_ip_strings_are_ored_too():
    assert _normalise_filter(["10.0.0.5", "10.0.0.6"]) == [["10.0.0.5"], ["10.0.0.6"]]


def test_a_single_ip_is_still_one_block():
    assert _normalise_filter([{"ip_address": "10.0.0.5"}]) == [[{"ip_address": "10.0.0.5"}]]


def test_an_ip_with_a_label_is_still_anded():
    """Upstream's AND semantics are unchanged for anything but pure address lists."""
    mixed = [{"label": {"href": LABEL}}, {"ip_address": "10.0.0.5"}]
    assert _normalise_filter(mixed) == [mixed]


def test_labels_alone_are_still_anded():
    labels = [{"label": {"href": LABEL}}, {"label": {"href": "/orgs/1/labels/49"}}]
    assert _normalise_filter(labels) == [labels]


def test_caller_chosen_blocks_are_untouched():
    blocks = [[{"ip_address": "10.0.0.5"}, {"label": {"href": LABEL}}]]
    assert _normalise_filter(blocks) == blocks


# --- get-traffic-flows: query wide, respond bounded --------------------------

def _frame(n):
    rows = []
    for i in range(n):
        rows.append({
            'src_app': NA, 'src_env': NA, 'dst_app': NA, 'dst_env': NA,
            'src_hostname': f"src-{i}", 'dst_hostname': f"dst-{i}",
            'src_fqdn': NA, 'dst_fqdn': NA, 'src_ip_lists': NA, 'dst_ip_lists': NA,
            'src_ip': f"10.0.{i // 250}.{i % 250}", 'dst_ip': f"10.1.{i // 250}.{i % 250}",
            'port': 443, 'proto': 6, 'policy_decision': "potentially_blocked",
            'num_connections': n - i, 'process_name': NA, 'flow_direction': "outbound",
            'user_name': NA, 'matched_rules': NA, 'windows_service_name': NA,
        })
    return pd.DataFrame(rows)


class _Recorder:
    def __init__(self, n_flows):
        self.n_flows = n_flows
        self.max_results = None

    def install(self, monkeypatch):
        def fake_fetch(pce, traffic_query, query_name, meta=None):
            self.max_results = traffic_query.max_results
            return [object()] * min(self.n_flows, traffic_query.max_results)

        def fake_frame(pce, raw):
            return _frame(len(raw))

        monkeypatch.setattr(traffic, "fetch_flows_raw", fake_fetch)
        monkeypatch.setattr(traffic, "raw_flows_to_dataframe", fake_frame)


def _call(args):
    base = {"start_date": "2026-10-01", "end_date": "2026-10-26"}
    base.update(args)
    out = handle_get_traffic_flows(ToolContext(pce=object(), is_stdio=True), base)
    return json.loads(out[0].text)


def test_query_is_not_clamped_to_the_response_cap(monkeypatch):
    rec = _Recorder(n_flows=3000)
    rec.install(monkeypatch)
    out = _call({"max_results": 20000})
    assert rec.max_results == 20000
    assert out["total_pce_flows"] == 3000
    assert out["pce_cap_hit"] is False


def test_default_query_is_wider_than_500(monkeypatch):
    rec = _Recorder(n_flows=50)
    rec.install(monkeypatch)
    _call({})
    assert rec.max_results == traffic.GET_TRAFFIC_FLOWS_DEFAULT_MAX > MCP_BUG_MAX_RESULTS


def test_query_cannot_exceed_the_query_ceiling(monkeypatch):
    rec = _Recorder(n_flows=10)
    rec.install(monkeypatch)
    _call({"max_results": MCP_QUERY_MAX_RESULTS * 10})
    assert rec.max_results == MCP_QUERY_MAX_RESULTS


def test_response_is_still_bounded_at_the_response_cap(monkeypatch):
    rec = _Recorder(n_flows=3000)
    rec.install(monkeypatch)
    out = _call({"max_results": 20000})
    assert out["returned_rows"] == MCP_BUG_MAX_RESULTS
    assert out["total_rows"] == 3000
    assert out["truncated"] is True
    # busiest first
    counts = [row[out["columns"].index("num_connections")] for row in out["data"]]
    assert counts == sorted(counts, reverse=True)


def test_hitting_the_pce_cap_is_reported(monkeypatch):
    rec = _Recorder(n_flows=5000)
    rec.install(monkeypatch)
    out = _call({"max_results": 1000})
    assert out["total_pce_flows"] == 1000
    assert out["pce_cap_hit"] is True


def test_split_response_without_new_arguments_is_unchanged():
    out = json.loads(_build_split_response(_frame(3), 3, 3))
    assert "pce_cap_hit" not in out and out["returned_rows"] == 3


# --- summary note names the real ceiling -------------------------------------

def test_summary_truncation_note_names_the_query_ceiling():
    import inspect
    src = inspect.getsource(traffic.handle_get_traffic_flows_summary)
    assert "server ceiling {MCP_BUG_MAX_RESULTS}" not in src
    assert "MCP_QUERY_MAX_RESULTS" in src
