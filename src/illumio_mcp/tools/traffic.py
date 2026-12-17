import ipaddress
import json
import logging
import pathlib
import time
from datetime import date, datetime, timedelta, timezone

import pandas as pd
import mcp.types as types
from illumio import TrafficQuery
from illumio.util import FQDN_REGEX, Transmission

from ..pce import run_sync
from ..log_scrub import ScrubbedArgs
from ..errors import describe_error
from .. import deadline as tool_deadline
from ..ip_match import PrefixMatcher
from .constants import (
    MCP_BUG_MAX_RESULTS, MCP_QUERY_MAX_RESULTS, MCP_MAX_RESPONSE_BYTES,
)

logger = logging.getLogger('illumio_mcp')


# Flows get-traffic-flows asks the PCE for when the caller names no limit.
# Grouping happens afterwards and the response is bounded separately.
GET_TRAFFIC_FLOWS_DEFAULT_MAX = 10_000


def _build_split_response(df, total_pce_flows, total_grouped_rows, *,
                          max_rows: int | None = None,
                          pce_max_results: int | None = None):
    """Build a compact MCP response using split format (columns + data arrays).

    Split format avoids repeating column names per row — ~60-70% smaller than
    orient='records' for typical traffic data.  Includes metadata so the LLM
    knows whether results were truncated and how much data exists.

    `max_rows` bounds the rows handed back (busiest first), independently of
    how many flows were pulled from the PCE. `pce_max_results` is the query
    cap that was sent; when the PCE returned exactly that many flows the
    window was not fully covered, which `pce_cap_hit` says explicitly.
    """
    df = df.sort_values('num_connections', ascending=False).reset_index(drop=True)
    if max_rows is not None:
        df = df.head(max_rows)
    extra = {}
    if pce_max_results is not None:
        extra = {"pce_max_results": pce_max_results,
                 "pce_cap_hit": total_pce_flows >= pce_max_results}

    def _serialize(frame):
        # NaN → null: astype(object) prevents pandas from coercing None back to NaN
        clean = frame.astype(object).where(frame.notna(), None)
        return json.dumps({
            "total_pce_flows": total_pce_flows,
            "total_rows": total_grouped_rows,
            "returned_rows": len(frame),
            "truncated": len(frame) < total_grouped_rows,
            **extra,
            "columns": frame.columns.tolist(),
            "data": clean.values.tolist(),
        }, default=str)

    payload = _serialize(df)
    if len(payload) <= MCP_MAX_RESPONSE_BYTES:
        return payload

    # Binary search for the largest row count that fits
    lo, hi = 1, len(df)
    best = df.head(1)
    while lo <= hi:
        mid = (lo + hi) // 2
        candidate = df.head(mid)
        size = len(_serialize(candidate))
        if size <= MCP_MAX_RESPONSE_BYTES:
            best = candidate
            lo = mid + 1
        else:
            hi = mid - 1

    logger.warning(f"Truncated response from {len(df)} to {len(best)} rows to fit MCP limit ({MCP_MAX_RESPONSE_BYTES} bytes)")
    return _serialize(best)



# ---------------------------------------------------------------------------
# Filter resolution
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Query window
# ---------------------------------------------------------------------------

def to_query_start(value) -> str:
    """Normalise a window start to full ISO-8601 with an explicit UTC zone."""
    return _iso(value, "T00:00:00Z", "start_date")


def to_query_end(value) -> str:
    """Normalise a window end, defaulting to the end of the given day."""
    return _iso(value, "T23:59:59Z", "end_date")


def _iso(value, suffix: str, label: str) -> str:
    """Expand a bare YYYY-MM-DD into a full timestamp.

    Not cosmetic. Some PCEs accept a date-only string and return an empty flow
    list -- no error, no warning -- while the same window with explicit times
    returns data. Verified on two PCEs with an identical query:

        demo100   "2026-08-15"            ->   0 flows
        demo100   "2026-08-15T00:00:00Z"  -> 500 flows
        ag-demo   either form             -> 500 flows

    Every tool that built its own window with strftime('%Y-%m-%d') therefore
    read empty against the stricter PCE while get-traffic-flows-summary worked,
    because callers passed explicit timestamps to that one by hand.

    This is also the only validation the window gets, and the PCE does none:
    "not-a-dateT00:00:00Z" came back with 3,723 rows and no error, so a typo
    silently became a different query. Accepted: YYYY-MM-DD, an ISO-8601
    timestamp, or an epoch number (the SDK converts those).
    """
    if value is None:
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    text = str(value).strip()
    if text.isdigit():
        return text
    if len(text) == 10 and text.count("-") == 2:
        try:
            date.fromisoformat(text)
        except ValueError:
            raise ValueError(_not_a_date(label, value)) from None
        return text + suffix
    try:
        datetime.fromisoformat(text)
    except ValueError:
        raise ValueError(_not_a_date(label, value)) from None
    return text


def _not_a_date(label: str, value) -> str:
    return (f"{label} {value!r} is not a date: use YYYY-MM-DD "
            f"(e.g. 2026-09-14) or an ISO-8601 timestamp")


def check_window(start, end) -> None:
    """Reject a window that runs backwards.

    The PCE answers one with an empty result, which every tool then reported
    as "no flows in window" -- indistinguishable from a quiet estate.
    """
    try:
        s, e = datetime.fromisoformat(str(start)), datetime.fromisoformat(str(end))
    except (TypeError, ValueError):
        return      # epoch or something else the SDK will normalise; not ours to judge
    s = s if s.tzinfo else s.replace(tzinfo=timezone.utc)
    e = e if e.tzinfo else e.replace(tzinfo=timezone.utc)
    if s > e:
        raise ValueError(f"start_date {start} is after end_date {end}: "
                         f"the window runs backwards, swap them")



# ---------------------------------------------------------------------------
# Destination attribution
# ---------------------------------------------------------------------------

# Published ranges for the AI providers people actually care about finding.
# The PCE only resolves an FQDN when it has DNS visibility for the flow, and
# for endpoint egress it usually does not -- so without this a shadow-AI report
# is a list of IPs, which answers nothing. Ranges are coarse on purpose:
# "this went to Anthropic" is the useful claim, not which edge node.
# Fallback table, used only when the generated data file is missing (e.g. an
# editable checkout with no refresh run). The real table lives in
# src/illumio_mcp/data/ip_ranges.json, produced by scripts/refresh_ip_ranges.py
# from RDAP and vendor-published lists. Kept deliberately minimal: a stale
# hand-written fallback that silently disagrees with the registry is the exact
# failure this was built to remove.
_FALLBACK_PROVIDER_RANGES = [
    ("anthropic", "likely", ["160.79.104.0/21"]),
    ("cloudflare-fronted", "ambiguous", ["172.64.0.0/13", "162.158.0.0/15",
                                         "162.159.0.0/16", "104.16.0.0/13",
                                         "104.24.0.0/14"]),
    ("azure-hosted", "ambiguous", ["20.0.0.0/8"]),
    ("google-hosted", "ambiguous", ["142.250.0.0/15", "172.217.0.0/16",
                                    "216.58.192.0/19"]),
]

_IP_RANGES_FILE = (pathlib.Path(__file__).resolve().parent.parent
                   / "data" / "ip_ranges.json")


def _load_provider_ranges():
    """Load the generated attribution table, compiled to network objects once.

    No network I/O: the file is generated in CI and shipped. Parsing every CIDR
    per flow row would be the obvious way to make attribution the slowest part
    of a 500-row report, so networks are compiled here and reused.
    """
    raw = None
    try:
        raw = json.loads(_IP_RANGES_FILE.read_text())
    except FileNotFoundError:
        logger.debug("ip_ranges.json not found, using built-in fallback table")
    except (OSError, json.JSONDecodeError) as e:
        logger.warning("could not read %s (%s); using built-in fallback table",
                       _IP_RANGES_FILE, e)

    if raw:
        entries = [(e["provider"], e.get("confidence", "ambiguous"), e.get("cidrs", []))
                   for e in raw.get("entries", [])]
        generated_at = raw.get("generated_at")
    else:
        entries = _FALLBACK_PROVIDER_RANGES
        generated_at = None

    # Longest-prefix matcher rather than a linear scan. With ~30 ranges the scan
    # cost 36ms per 8,000-row summary; measured against real published sources
    # the range count reaches a few thousand, where the same scan projects to
    # about SIX SECONDS. The matcher is ~8ms at 5,000 ranges.
    matcher = PrefixMatcher()
    compiled = []
    for provider, confidence, cidrs in entries:
        nets = []
        for cidr in cidrs:
            try:
                nets.append(ipaddress.ip_network(cidr))
                matcher.add(cidr, (provider, confidence))
            except ValueError:
                logger.warning("skipping unparseable range %r for %s", cidr, provider)
        if nets:
            compiled.append((provider, confidence, nets))
    matcher.finalise()
    return compiled, generated_at, matcher


AI_PROVIDER_RANGES, IP_RANGES_GENERATED_AT, _PROVIDER_MATCHER = _load_provider_ranges()


def classify_destination(ip):
    """Best-effort provider for a destination IP -> (provider, confidence).

    Confidence is carried per range, not inferred: 'likely' means the range is
    vendor-owned, 'ambiguous' means it is shared infrastructure that merely
    narrows the field. Callers should treat only 'likely' as attribution.
    """
    if not ip or ip in (NA, ""):
        return None, None
    hit = _PROVIDER_MATCHER.lookup(ip)
    return hit if hit is not None else (None, None)


def process_basename(name):
    """Last path component of a process name.

    The PCE reports the full path, so the same binary under eight user
    profiles looks like eight distinct processes -- 20 where the answer is
    'Claude.exe and ChatGPT.exe'.
    """
    if not name or name in (NA, ""):
        return name
    text = str(name)
    for sep in ("\\", "/"):
        if sep in text:
            text = text.rsplit(sep, 1)[-1]
    return text


def _label_lookup(pce) -> dict:
    """Map "key=value" -> label href, for resolving human-readable filters."""
    return {
        f"{l.key}={l.value}": l.href
        for l in pce.labels.get(params={'max_results': 10000})
    }


_TRANSMISSIONS = frozenset(t.value for t in Transmission)


def _is_ip_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _is_ip_network(text: str) -> bool:
    """A CIDR block such as 10.0.0.0/24. Explorer takes these in the same
    `ip_address` field as single addresses (the UI's "IP Address/CIDR Block"
    filter); the SDK's own parser rejects them because it uses inet_aton."""
    if "/" not in text:
        return False
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        return False
    return True


def _is_address_condition(item) -> bool:
    """An IP or CIDR filter, as a raw string or already resolved."""
    if isinstance(item, dict):
        return set(item) == {"ip_address"}
    if isinstance(item, str):
        text = item.strip()
        return _is_ip_address(text) or _is_ip_network(text)
    return False


def _resolve_filter_block(block, lookup: dict, unresolved: list,
                          *, source: bool = False, rejected: list | None = None):
    """Turn every string filter form into the dict the Explorer API wants.

    Explorer accepts label, IP-list and workload HREFs, IPs, FQDNs and
    transmission types. The SDK parses those strings itself, but only at the
    TOP level of the include list; _normalise_filter nests every entry inside
    an AND-block, where the SDK appends the raw string untouched and then
    fails validation with "Invalid value for include: [['10.0.0.5']]". Label
    shorthand was converted here for the same reason; every other form fell
    through "untouched" and therefore broke (#47). So resolve all of them.

    "key=value" label shorthand goes through `lookup`; anything that matches
    nothing is appended to `unresolved`. FQDN and transmission filters are
    destination-only -- the PCE rejects them on the consumer side -- so when
    `source` is set they are appended to `rejected` instead of converted.
    Dicts and unknown strings pass through untouched.
    """
    if isinstance(block, list):
        return [_resolve_filter_block(item, lookup, unresolved,
                                      source=source, rejected=rejected)
                for item in block]
    if not isinstance(block, str):
        return block
    text = block.strip()
    if text.startswith("/"):
        # Bare HREFs. Left as raw strings they reach TrafficQuery.build nested
        # inside a list, where the SDK's _parse_traffic_filters skips them.
        if "/labels/" in text:
            return {"label": {"href": text}}
        if "/ip_lists/" in text:
            return {"ip_list": {"href": text}}
        if "/workloads/" in text:
            return {"workload": {"href": text}}
        return block
    if "=" in text:
        href = lookup.get(text)
        if href:
            return {"label": {"href": href}}
        unresolved.append(block)
        return block
    if _is_ip_address(text) or _is_ip_network(text):
        return {"ip_address": text}
    if text.lower() in _TRANSMISSIONS:
        form = {"transmission": text.lower()}
    elif FQDN_REGEX.match(text):
        form = {"fqdn": text}
    else:
        return block
    if source:
        if rejected is not None:
            rejected.append(block)
        return block
    return form


class FilterProblems:
    """What stopped a traffic query from being sent, found while resolving.

    `unresolved`: "key=value" shorthand that matched no label.
    `source_only`: FQDN or transmission filters given on the source side,
    which the PCE rejects. Truthy when there is anything to report.
    """

    def __init__(self):
        self.unresolved: list = []
        self.source_only: list = []

    def __bool__(self):
        return bool(self.unresolved or self.source_only)


def _resolve_label_filters(pce, arguments: dict) -> FilterProblems:
    """Resolve every string form in every filter argument, in place.

    Returns the problems that mean the query must not be sent; pass them to
    _unresolved_error for the structured response.
    """
    problems = FilterProblems()
    filter_args = ("include_sources", "exclude_sources",
                   "include_destinations", "exclude_destinations")
    if not any(arguments.get(a) for a in filter_args):
        return problems

    # Bare HREFs and IPs need converting too, and they contain no "=", so this
    # cannot short-circuit on shorthand alone -- that is why
    # /orgs/.../labels/... kept reaching TrafficQuery.build as a raw string.
    needs_lookup = any(
        "=" in str(arguments.get(a, "")) for a in filter_args
    )

    lookup = {}
    if needs_lookup:
        try:
            lookup = _label_lookup(pce)
        except Exception:
            logger.exception("Could not load labels to resolve filter shorthand")
            return problems
    for arg in filter_args:
        if arguments.get(arg):
            arguments[arg] = _resolve_filter_block(
                arguments[arg], lookup, problems.unresolved,
                source=arg.endswith("_sources"), rejected=problems.source_only)
    return problems


def _unresolved_error(problems: FilterProblems, pce) -> dict | None:
    """Fail fast on a filter the PCE would reject or that matched nothing.

    Forwarding an unresolved "key=value" to the Explorer API makes the PCE
    reject the whole query with "Invalid traffic filter type", which tells the
    caller nothing about which filter was wrong. Naming it here, with the valid
    values for that key, turns a dead end into a correctable mistake. The same
    goes for an FQDN or transmission filter on the source side: the PCE only
    accepts those on destinations, so say which filter and where it belongs.
    """
    if not problems:
        return None
    if problems.source_only:
        return {
            "error": "unsupported_source_filter",
            "message": ("Explorer cannot filter SOURCES by FQDN or transmission "
                        "type (broadcast/multicast/unicast); the PCE rejects a "
                        "consumer-side filter of that kind, so the query was not "
                        "sent. Move these to include_destinations / "
                        "exclude_destinations, or filter sources by IP, IP-list "
                        "HREF, workload HREF or label."),
            "unsupported": problems.source_only,
        }
    hints = {}
    for item in problems.unresolved:
        key = str(item).split("=", 1)[0].strip()
        try:
            values = sorted({l.value for l in pce.labels.get(
                params={'key': key, 'max_results': 100}) if l.value})
        except Exception:
            values = []
        hints[item] = values[:25] or f"no labels exist with key {key!r}"
    return {
        "error": "unresolved_label_filter",
        "message": ("These filters matched no label in the PCE, so the query was "
                    "not sent. Use key=value with an existing value."),
        "unresolved": problems.unresolved,
        "valid_values": hints,
    }


def _normalise_filter(value):
    """Shape a filter argument for TrafficQuery.build.

    Explorer takes a list of AND-blocks. Conditions inside ONE block are ANDed;
    separate blocks are ORed. Verified on a live PCE with app=ordering and
    env=Production:

        [[app, env]]    -> 233 flows, every one ordering/Production   (AND)
        [[app], [env]]  -> 500 flows, mixed apps and envs             (OR)

    So a caller passing ["app=ordering", "env=Production"] means AND, and the
    conditions go into a single block. An omitted filter is [[]] -- matches
    anything -- because [] returns no flows at all.

    The exception is a list made only of IPs / CIDR blocks. One endpoint has
    one address, so ANDing ["10.0.0.5", "10.0.0.6"] can never match and
    silently returns nothing; a caller listing addresses means "any of these".
    Those become one block each (OR).
    """
    if not value:
        return [[]]
    if isinstance(value, (str, dict)):
        return [[value]]
    items = list(value)
    if items and all(isinstance(v, list) for v in items):
        return items          # caller already chose the block structure
    if len(items) > 1 and all(_is_address_condition(v) for v in items):
        return [[v] for v in items]
    return [items]



# How long to keep polling a query the PCE calls "completed" but has not yet
# given a result href for, and how long between attempts.
ASYNC_RESULT_GRACE_SECONDS = 30
ASYNC_POLL_INTERVAL_SECONDS = 1.0



def poll_async_query(pce, query_href: str, *, grace: float = ASYNC_RESULT_GRACE_SECONDS) -> str:
    """Wait for an async query and return its collection href.

    Behaves like the SDK's `_async_poll` in every respect but one. That matters:
    an earlier version of this function differed in two ways and broke tests
    that pass on the SDK's version.

      It polled IMMEDIATELY instead of sleeping first. The PCE can report a
      transient state in the moment after submission -- including
      `status: failed` -- which the SDK's one-second wait never observes. That
      produced "PCE reported the async query failed" on queries that were fine,
      and I spent a while blaming the PCE for it.

      It imposed a 30s deadline on the WHOLE query. The SDK has none, on
      purpose: a wide traffic query legitimately takes minutes, and a deadline
      turns a slow answer into no answer.

    The one deliberate difference: when the PCE reports `completed` but has not
    yet written `result`, the SDK raises `KeyError: 'result'`. That is a real
    race and the reason this function exists -- it is treated as "not ready
    yet" and polled through for a bounded grace period.
    """
    retry_time = 1.0
    completed_without_result_since = None

    while True:
        # The dispatcher's budget for this call. Without it an abandoned call
        # kept polling for as long as the query stayed non-terminal.
        tool_deadline.check("polling the async query")
        # Sleep FIRST, as the SDK does. See the docstring.
        left = tool_deadline.remaining()
        time.sleep(retry_time if left is None else max(0.0, min(retry_time, left)))
        retry_time = min(retry_time * 1.5, 10.0)

        response = pce.get(query_href)
        response.raise_for_status()
        body = response.json()
        status = body.get("status")

        if status == "failed":
            detail = body.get("result") if isinstance(body.get("result"), dict) else {}
            raise RuntimeError(
                f"PCE reported the async query failed: "
                f"{detail.get('message') or 'no message given'}"
            )

        if status in ("completed", "done"):
            result = body.get("result")
            if isinstance(result, str) and result:
                return result
            if isinstance(result, dict) and result.get("href"):
                return result["href"]

            # Completed with no href yet: the race this function exists for.
            now = time.monotonic()
            if completed_without_result_since is None:
                completed_without_result_since = now
                logger.debug("async query %s is %s with no result yet; waiting",
                             query_href, status)
            elif now - completed_without_result_since >= grace:
                raise RuntimeError(
                    f"PCE reported the async query {status!r} but produced no "
                    f"result href within {grace:.0f}s of doing so. This is a "
                    f"PCE-side race; retrying the call usually succeeds."
                )
        # No overall deadline, deliberately -- the SDK has none and a wide
        # traffic query can legitimately run for minutes.


def fetch_flows_raw(pce, traffic_query, query_name: str, meta: dict | None = None) -> list:
    """Run an async Explorer query and return the raw JSON flow dicts.

    Mirrors PolicyComputeEngine.get_traffic_flows_async, but stops before
    `TrafficFlow.from_json`. The SDK's TrafficNode dataclass only keeps
    ip/label/workload/ip_lists/virtual_server/virtual_service, so fields the
    Explorer API does return -- notably `dst.fqdn` -- are discarded during
    typing and are unrecoverable afterwards. Process and FQDN detail is the
    whole point of this tool, so we keep the raw payload.
    """
    check_window(traffic_query.start_date, traffic_query.end_date)
    traffic_query.query_name = query_name
    response = pce.post(
        '/traffic_flows/async_queries',
        json=traffic_query,
        headers={'Content-Type': 'application/json',
                 'Prefer': 'respond-async',
                 'Accept': 'application/json'},
        include_org=True,
    )
    response.raise_for_status()
    query_href = response.json()['href']
    collection_href = poll_async_query(pce, query_href)
    collection = pce.get(collection_href)
    collection.raise_for_status()
    flows = collection.json()

    # Record what the PCE says about the query so callers can tell a complete
    # answer from a truncated sample -- "500 flows" otherwise reads the same
    # whether the real answer is 501 or 4,000,000.
    #
    # NOTE on units, measured against a live PCE: matches_count counts raw
    # observations BEFORE Explorer aggregates identical src/dst/port/proto
    # tuples into the rows it returns, so it is consistently larger than the
    # row count and the ratio is not fixed (5525 rows <- 9021 matches in one
    # 30-day window). It is therefore NOT the number of rows a bigger
    # max_results would yield, and must not be presented as one.
    if meta is not None:
        meta['returned'] = len(flows)
        try:
            status = pce.get(query_href)
            status.raise_for_status()
            body = status.json()
            if isinstance(body.get('matches_count'), int):
                meta['raw_observations'] = body['matches_count']
        except Exception as e:  # status is a nicety; never fail the query for it
            logger.debug("could not read async query status: %s", e)
    return flows

def to_dataframe(pce, flows):

    label_href_map = {}
    value_href_map = {}
    for l in pce.labels.get(params={'max_results': 10000}):
        label_href_map[l.href] = {"key": l.key, "value": l.value}
        value_href_map["{}={}".format(l.key, l.value)] = l.href

    if not flows:
        logger.warning("Warning: Empty flows list received.")
        return pd.DataFrame()

    series_array = []
    for flow in flows:
        try:
            f = {
                'src_ip': flow.src.ip,
                'src_hostname': flow.src.workload.name if flow.src.workload is not None else None,
                'dst_ip': flow.dst.ip,
                'dst_hostname': flow.dst.workload.name if flow.dst.workload is not None else None,
                'proto': flow.service.proto,
                'port': flow.service.port,
                'process_name': flow.service.process_name,
                'service_name': flow.service.service_name,
                'policy_decision': flow.policy_decision,
                'flow_direction': flow.flow_direction,
                'num_connections': flow.num_connections,
                'first_detected': flow.timestamp_range.first_detected,
                'last_detected': flow.timestamp_range.last_detected,
            }

            # Add IP list names for src and dst
            if flow.src.ip_lists:
                ip_list_names = [ipl.name for ipl in flow.src.ip_lists if hasattr(ipl, 'name') and ipl.name]
                f['src_ip_lists'] = ', '.join(ip_list_names) if ip_list_names else None
            else:
                f['src_ip_lists'] = None

            if flow.dst.ip_lists:
                ip_list_names = [ipl.name for ipl in flow.dst.ip_lists if hasattr(ipl, 'name') and ipl.name]
                f['dst_ip_lists'] = ', '.join(ip_list_names) if ip_list_names else None
            else:
                f['dst_ip_lists'] = None

            # Add src and dst labels from workloads
            if flow.src.workload:
                for l in flow.src.workload.labels:
                    if l.href in label_href_map:
                        key = label_href_map[l.href]['key']
                        value = label_href_map[l.href]['value']
                        f[f'src_{key}'] = value

            if flow.dst.workload:
                for l in flow.dst.workload.labels:
                    if l.href in label_href_map:
                        key = label_href_map[l.href]['key']
                        value = label_href_map[l.href]['value']
                        f[f'dst_{key}'] = value

            series_array.append(f)
        except AttributeError as e:
            logger.debug(f"Error processing flow: {e}")
            logger.debug(f"Flow object: {flow}")

    df = pd.DataFrame(series_array)
    return df



# Sentinel used in place of NaN in group keys. pandas' groupby drops any row
# with a NaN in a grouping column, which silently deleted every flow whose
# destination had no workload -- i.e. exactly the outbound/endpoint traffic
# these tools exist to surface.
NA = "-"


def raw_flows_to_dataframe(pce, raw_flows: list, label_map: dict | None = None) -> pd.DataFrame:
    """Build a DataFrame from raw Explorer JSON, keeping process and FQDN.

    Unlike the typed path this preserves service.process_name,
    service.windows_service_name, service.user_name and dst.fqdn.

    `label_map` ({href: {key, value}}) skips the label read for callers that
    already hold one -- a tool issuing several queries per call would
    otherwise re-read the label list once per query.
    """
    if not raw_flows:
        logger.warning("Empty flows list received")
        return pd.DataFrame()

    label_href_map = dict(label_map) if label_map is not None else {}
    if label_map is None:
        try:
            for l in pce.labels.get(params={'max_results': 10000}):
                label_href_map[l.href] = {"key": l.key, "value": l.value}
        except Exception:
            logger.exception("Could not load labels; flows will lack label columns")

    def node(side: dict, prefix: str, row: dict) -> None:
        row[f'{prefix}_ip'] = side.get('ip')
        row[f'{prefix}_fqdn'] = side.get('fqdn')
        workload = side.get('workload') or {}
        row[f'{prefix}_hostname'] = workload.get('hostname') or workload.get('name')
        names = [i.get('name') for i in (side.get('ip_lists') or []) if i.get('name')]
        row[f'{prefix}_ip_lists'] = ', '.join(names) if names else None
        for label in (workload.get('labels') or []):
            meta = label_href_map.get(label.get('href'))
            if meta:
                row[f"{prefix}_{meta['key']}"] = meta['value']

    rows = []
    skipped = 0
    for flow in raw_flows:
        try:
            service = flow.get('service') or {}

            def clean(value):
                # The PCE sends "" for an unknown process/user as often as it
                # omits the field. Treating those differently splits one group
                # in two and puts a nameless entry at the top of the ranking.
                if value is None:
                    return None
                text = str(value).strip()
                return text or None

            row = {
                'proto': service.get('proto'),
                'port': service.get('port'),
                'process_name': clean(service.get('process_name')),
                'windows_service_name': clean(service.get('windows_service_name')),
                'user_name': clean(service.get('user_name')),
                'policy_decision': flow.get('policy_decision'),
                'flow_direction': flow.get('flow_direction'),
                'num_connections': flow.get('num_connections') or 0,
                'bytes_in': flow.get('dst_bi'),
                'bytes_out': flow.get('dst_bo'),
                'state': flow.get('state'),
            }

            # Timestamps. The Explorer payload nests these under
            # timestamp_range; FQS uses flat start_time/end_time. Restored
            # after the switch to raw parsing dropped them -- "when did this
            # happen" is unanswerable without them.
            window = flow.get('timestamp_range') or {}
            row['first_detected'] = window.get('first_detected') or flow.get('start_time')
            row['last_detected'] = window.get('last_detected') or flow.get('end_time')

            # Which rule allowed it, and what draft policy would decide.
            # Absent from the Explorer API (verified 0/50 on a live PCE) but
            # present in FQS, so collect defensively rather than assume.
            row['draft_policy_decision'] = flow.get('draft_policy_decision')
            rules = flow.get('rules') or []
            if isinstance(rules, list) and rules:
                hrefs = [r.get('href') for r in rules if isinstance(r, dict) and r.get('href')]
                row['matched_rules'] = ', '.join(hrefs) if hrefs else None
            else:
                row['matched_rules'] = None
            node(flow.get('src') or {}, 'src', row)
            node(flow.get('dst') or {}, 'dst', row)
            rows.append(row)
        except Exception:
            skipped += 1
    if skipped:
        # Never silent: a parse failure used to be a DEBUG line, invisible at
        # the INFO default, so "0 rows from 500 flows" looked like empty data.
        logger.warning("Skipped %d of %d flows that could not be parsed",
                       skipped, len(raw_flows))
    return pd.DataFrame(rows)



# ---------------------------------------------------------------------------
# Grouping dimensions
# ---------------------------------------------------------------------------

# Named dimensions a caller can group by, mapped to the columns that implement
# them. Names are stable and human-meaningful; the columns behind them are an
# implementation detail that can change without breaking the tool contract.
GROUP_DIMENSIONS = {
    "process":     ["process_name"],
    "service_name": ["windows_service_name"],
    "user":        ["user_name"],
    "source":      ["src_ip", "src_hostname"],
    "source_app":  ["src_app", "src_env"],
    "destination": ["dst_ip", "dst_hostname", "dst_fqdn"],
    "dest_app":    ["dst_app", "dst_env"],
    "fqdn":        ["dst_fqdn"],
    "ip_list":     ["src_ip_lists", "dst_ip_lists"],
    "port":        ["port"],
    "proto":       ["proto"],
    "policy":      ["policy_decision"],
    "rule":        ["matched_rules"],
    "direction":   ["flow_direction"],
}

DEFAULT_GROUP_BY = ["source", "destination", "port", "proto", "policy",
                    "process", "service_name", "user", "ip_list"]

# Numeric columns that are summed rather than grouped.
AGGREGATES = {"num_connections": "sum", "bytes_in": "sum", "bytes_out": "sum"}

# Columns carried through grouping by range rather than sum. Without these the
# window collapses and "when did this happen" becomes unanswerable -- the same
# way process_name used to vanish: collected by the parser, dropped by the
# groupby because it was neither a key nor an aggregate. ISO-8601 sorts
# lexicographically, so min/max on the raw strings is correct.
TIME_AGGREGATES = {"first_detected": "min", "last_detected": "max"}


def resolve_group_by(df, group_by=None):
    """Turn dimension names into concrete, present columns.

    Returns (columns, unknown_dimensions). Unknown names are reported rather
    than ignored: silently grouping by something other than what was asked for
    produces a plausible-looking answer to a different question.
    """
    names = group_by or DEFAULT_GROUP_BY
    if isinstance(names, str):
        names = [names]

    # Label keys are per-PCE, not a fixed set. demo100 alone defines 15
    # dimensions -- bu, compliance, risk, os, type and more alongside the
    # familiar app/env/loc/role -- and the flow parser already emits a column
    # per key, so the data was always there. Only the NAMES were hardcoded.
    # Resolve case-insensitively because label keys preserve case (DFIRBubble)
    # while dimension names are written however the caller feels.
    by_lower = {c.lower(): c for c in df.columns}

    columns, unknown = [], []
    for name in names:
        raw = str(name).strip()
        key = raw.lower()

        if key in GROUP_DIMENSIONS:
            for col in GROUP_DIMENSIONS[key]:
                if col in df.columns and col not in columns:
                    columns.append(col)
            continue

        # source_<label> / destination_<label> for any label this PCE defines.
        matched = None
        for prefix, side in (("source_", "src"), ("src_", "src"),
                             ("destination_", "dst"), ("dest_", "dst"),
                             ("dst_", "dst")):
            if key.startswith(prefix):
                matched = by_lower.get(f"{side}_{key[len(prefix):]}")
                if matched:
                    break
        if matched is None:
            matched = by_lower.get(key)   # raw column name escape hatch

        if matched:
            if matched not in columns:
                columns.append(matched)
        else:
            unknown.append(name)
    return columns, unknown


def available_dimensions(df) -> dict:
    """Dimension names this frame supports, so callers need not guess.

    Reported alongside an unknown-dimension error: a caller asking for `bu` on a
    PCE that has no such label should be told what it does have, not handed an
    empty result.
    """
    static = sorted(k for k in GROUP_DIMENSIONS
                    if any(c in df.columns for c in GROUP_DIMENSIONS[k]))
    fixed = {"ip", "hostname", "fqdn", "ip_lists"}
    labels = sorted({c.split("_", 1)[1] for c in df.columns
                     if c.startswith(("src_", "dst_"))
                     and c.split("_", 1)[1] not in fixed})
    return {
        "named": static,
        "labels": labels,
        "usage": ("Any label works as source_<label> or destination_<label>, "
                  "e.g. source_bu, destination_compliance."),
    }


def group_flows(df, group_by=None):
    """Group a flow frame by named dimensions, summing the numeric columns.

    Fills NaN with the sentinel first: pandas drops any row with a NaN group
    key, which is what silently deleted every outbound flow before.
    """
    columns, unknown = resolve_group_by(df, group_by)
    if not columns:
        return df, [], unknown
    frame = df.copy()
    for col in columns:
        frame[col] = frame[col].fillna(NA)
    aggs = {c: how for c, how in AGGREGATES.items() if c in frame.columns}
    for col in aggs:
        frame[col] = pd.to_numeric(frame[col], errors="coerce").fillna(0)
    for col, how in TIME_AGGREGATES.items():
        if col in frame.columns and col not in columns:
            aggs[col] = how
    grouped = frame.groupby(columns, dropna=False).agg(aggs).reset_index()
    return grouped, columns, unknown

def _endpoint_label(row, prefix: str) -> str:
    """Human-readable identity for one side of a flow.

    Preference order matters for the outbound case: an FQDN is the most useful
    thing to show, then a named IP list, then the workload hostname, then the
    bare IP.
    """
    for col in (f'{prefix}_fqdn', f'{prefix}_ip_lists', f'{prefix}_hostname', f'{prefix}_ip'):
        value = row.get(col)
        if value and value != NA:
            return str(value)
    app = row.get(f'{prefix}_app')
    if app and app != NA:
        env = row.get(f'{prefix}_env')
        return f"{app} ({env})" if env and env != NA else str(app)
    return "unknown"


DEFAULT_IDENTITY_LABELS = ("app", "env")


def _app_identity(row, prefix: str, identity_labels=DEFAULT_IDENTITY_LABELS) -> str:
    """App-level identity for one side of a flow, for the app_to_app view.

    Deliberately NOT _endpoint_label, which prefers hostname/FQDN because it is
    describing one endpoint. Grouping the "coarse app-to-app view" on hostnames
    made it a workload-to-workload view wearing the wrong name: on demo100 a
    30-day window gave 1,394 host pairs where the app+env view is 351. The noise
    was invisible while the summary only ever saw 500 rows.

    `identity_labels` defaults to app+env because that is how Illumio defines an
    application, but it is NOT fixed: a PCE can define any label dimensions, and
    demo100 alone has 15. Grouping by ("bu",) or ("compliance", "env") is the
    same operation on a different axis.

    Unmanaged and external endpoints have no such label, so they fall back to
    something still meaningful -- an FQDN or IP list name -- rather than
    collapsing into one "unknown" bucket that hides where traffic really went.
    """
    parts = []
    for key in identity_labels:
        value = row.get(f'{prefix}_{key}')
        if value and value != NA:
            parts.append(str(value))
    if parts:
        # First label is the subject, the rest qualify it: "ordering (Production)".
        return f"{parts[0]} ({', '.join(parts[1:])})" if len(parts) > 1 else parts[0]
    for col in (f'{prefix}_fqdn', f'{prefix}_ip_lists'):
        value = row.get(col)
        if value and value != NA:
            return f"external:{value}"
    return "unlabelled"


def _top(frame, by="num_connections", limit=25):
    return frame.sort_values(by, ascending=False).head(limit)


def summarize_traffic_structured(df: pd.DataFrame, *, limit: int = 25,
                                 identity_labels=DEFAULT_IDENTITY_LABELS) -> dict:
    """Process-aware structured summary of a traffic DataFrame.

    Answers the questions people actually ask of Explorer data, in priority
    order, instead of emitting one flat line per (src, dst, port) group:

      by_process            which binary is talking, to what, on which port
      external_destinations traffic leaving the managed estate
      blocked               what policy is already stopping
      app_to_app            the coarse app-to-app view

    `limit` trims each section for display only. `section_totals` always carries
    the FULL count, so a caller can tell "these are the 25 biggest of 351 app
    pairs" from "these are all of them" -- previously indistinguishable, which
    made a truncated answer read as a complete one.

    Every grouping fills NaN with a sentinel first. pandas' groupby drops rows
    with a NaN in any group key, which previously deleted every flow whose
    destination had no workload -- i.e. all outbound traffic.
    """
    if df is None or df.empty:
        return {"totals": {"rows": 0, "connections": 0}, "note": "no flows in window"}

    df = df.copy()
    if 'num_connections' not in df.columns:
        df['num_connections'] = 0
    df['num_connections'] = pd.to_numeric(df['num_connections'], errors='coerce').fillna(0)

    for col in df.columns:
        if col != 'num_connections':
            df[col] = df[col].fillna(NA)

    df['src_label'] = df.apply(lambda r: _endpoint_label(r, 'src'), axis=1)
    df['dst_label'] = df.apply(lambda r: _endpoint_label(r, 'dst'), axis=1)
    # Distinct names from the raw src_app/dst_app columns, which GROUP_DIMENSIONS
    # exposes as the `source_app`/`destination_app` group_by keys -- overwriting
    # those with a formatted "app (env)" string would silently change what
    # group_by returns.
    df['src_app_identity'] = df.apply(
        lambda r: _app_identity(r, 'src', identity_labels), axis=1)
    df['dst_app_identity'] = df.apply(
        lambda r: _app_identity(r, 'dst', identity_labels), axis=1)

    out: dict = {
        "totals": {
            "rows": int(len(df)),
            "connections": int(df['num_connections'].sum()),
            "distinct_processes": int(
                df.loc[df['process_name'] != NA, 'process_name'].nunique()
            ) if 'process_name' in df.columns else 0,
        }
    }

    # --- by process: the headline view -------------------------------------
    if 'process_name' in df.columns:
        procs = df[~df['process_name'].isin([NA, ''])]
        if not procs.empty:
            keys = ['process_name', 'dst_label', 'port', 'proto', 'policy_decision']
            if 'flow_direction' in procs.columns:
                keys.append('flow_direction')
            grouped = (procs.groupby(keys, dropna=False)['num_connections']
                       .sum().reset_index())
            by_process = []
            for name, chunk in grouped.groupby('process_name'):
                dests = [
                    {"to": r.dst_label, "port": _int(r.port), "proto": _proto(r.proto),
                     "policy": r.policy_decision, "connections": int(r.num_connections),
                     # Which host actually runs this binary. process_name comes
                     # from whichever VEN reported the flow, so an inbound flow
                     # names the listener on the destination -- httpd on a web
                     # server, not on the endpoint that called it.
                     "process_runs_on": ("destination"
                                         if getattr(r, 'flow_direction', None) == 'inbound'
                                         else "source")}
                    for r in _top(chunk, limit=10).itertuples()
                ]
                users = sorted({u for u in procs.loc[procs['process_name'] == name,
                                                     'user_name'].unique()
                                if u not in (NA, '')})
                by_process.append({
                    "process": name,
                    "connections": int(chunk['num_connections'].sum()),
                    "destination_count": int(chunk['dst_label'].nunique()),
                    "users": users[:5],
                    "destinations": dests,
                })
            by_process.sort(key=lambda p: p['connections'], reverse=True)
            out.setdefault('section_totals', {})['by_process'] = len(by_process)
            out['by_process'] = by_process[:limit]
        else:
            out['by_process'] = []
            out['note_process'] = (
                "No process names in this window. The PCE only reports them for "
                "flows observed by a VEN with process visibility enabled."
            )

    # --- traffic leaving the managed estate --------------------------------
    external = df[(df.get('dst_hostname', NA) == NA)]
    if not external.empty:
        cols = ['dst_label', 'port', 'proto', 'policy_decision']
        if 'process_name' in external.columns:
            cols.insert(0, 'process_name')
        ext = (external.groupby(cols, dropna=False)['num_connections']
               .sum().reset_index())
        out.setdefault('section_totals', {})['external_destinations'] = int(len(ext))
        out['external_destinations'] = [
            {k: (_int(getattr(r, k)) if k == 'port'
                 else _proto(getattr(r, k)) if k == 'proto'
                 else getattr(r, k)) for k in cols}
            | {"connections": int(r.num_connections)}
            for r in _top(ext, limit=limit).itertuples()
        ]

    # --- what policy is stopping -------------------------------------------
    if 'policy_decision' in df.columns:
        blocked = df[df['policy_decision'].isin(['blocked', 'potentially_blocked'])]
        if not blocked.empty:
            cols = ['src_label', 'dst_label', 'port', 'proto', 'policy_decision']
            if 'process_name' in blocked.columns:
                cols.insert(0, 'process_name')
            b = blocked.groupby(cols, dropna=False)['num_connections'].sum().reset_index()
            out.setdefault('section_totals', {})['blocked'] = int(len(b))
            out['blocked'] = [
                {k: (_int(getattr(r, k)) if k == 'port'
                     else _proto(getattr(r, k)) if k == 'proto'
                     else getattr(r, k)) for k in cols}
                | {"connections": int(r.num_connections)}
                for r in _top(b, limit=limit).itertuples()
            ]

    # --- coarse app-to-app --------------------------------------------------
    if 'src_app_identity' in df.columns:
        a2a = (df.groupby(['src_app_identity', 'dst_app_identity', 'policy_decision'], dropna=False)
               ['num_connections'].sum().reset_index())
        a2a = a2a[a2a['src_app_identity'] != a2a['dst_app_identity']]
        out.setdefault('section_totals', {})['app_to_app'] = int(len(a2a))
        out['app_to_app'] = [
            {"from": r.src_app_identity, "to": r.dst_app_identity,
             "policy": r.policy_decision, "connections": int(r.num_connections)}
            for r in _top(a2a, limit=limit).itertuples()
        ]

    return out


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return value


_PROTO_NAMES = {6: "tcp", 17: "udp", 1: "icmp"}


def _proto(value):
    """Explorer reports protocol numerically; 6/17 mean nothing to a reader."""
    try:
        return _PROTO_NAMES.get(int(value), int(value))
    except (TypeError, ValueError):
        return value


def summarize_traffic(df):
    logger.debug(f"Summarizing traffic with dataframe: {df}")

    # Define all possible group columns, including IP list columns and policy decision
    potential_columns = [
        'src_app', 'src_env', 'src_ip_lists',
        'dst_app', 'dst_env', 'dst_ip_lists',
        'proto', 'port', 'policy_decision'
    ]

    # Filter to only use columns that exist in the DataFrame
    group_columns = [col for col in potential_columns if col in df.columns]

    if not group_columns:
        logger.warning("No grouping columns found in DataFrame")
        return "No traffic data available for summarization"

    if df.empty:
        logger.warning("Empty DataFrame received")
        return "No traffic data available for summarization"

    # Fill NaN in IP list columns so groupby works properly
    for col in ['src_ip_lists', 'dst_ip_lists']:
        if col in df.columns:
            df[col] = df[col].fillna('')

    logger.debug(f"Using group columns: {group_columns}")
    logger.debug(f"DataFrame shape before grouping: {df.shape}")
    logger.debug(f"DataFrame columns: {df.columns.tolist()}")
    logger.debug(f"First few rows of DataFrame:\n{df.head()}")

    # Group by available columns
    summary = df.groupby(group_columns)['num_connections'].sum().reset_index()

    logger.debug(f"Summary shape after grouping: {summary.shape}")
    logger.debug(f"Summary columns: {summary.columns.tolist()}")
    logger.debug(f"First few rows of summary:\n{summary.head()}")

    # Sort by number of connections in descending order
    summary = summary.sort_values('num_connections', ascending=False)

    # Convert to a more readable format
    summary_list = []
    for _, row in summary.iterrows():
        # Build source info: prefer app/env labels, fall back to IP list name
        src_info = []
        if 'src_app' in row and row['src_app']:
            src_info.append(row['src_app'])
        if 'src_env' in row and row['src_env']:
            src_info.append(f"({row['src_env']})")
        if not src_info and 'src_ip_lists' in row and row['src_ip_lists']:
            src_info.append(f"[IPList: {row['src_ip_lists']}]")
        src_str = " ".join(src_info) if src_info else "Unknown Source"

        # Build destination info: prefer app/env labels, fall back to IP list name
        dst_info = []
        if 'dst_app' in row and row['dst_app']:
            dst_info.append(row['dst_app'])
        if 'dst_env' in row and row['dst_env']:
            dst_info.append(f"({row['dst_env']})")
        if not dst_info and 'dst_ip_lists' in row and row['dst_ip_lists']:
            dst_info.append(f"[IPList: {row['dst_ip_lists']}]")
        dst_str = " ".join(dst_info) if dst_info else "Unknown Destination"

        if src_str != dst_str:
            port_info = f"port {row['port']}" if 'port' in row else "unknown port"
            proto_info = f"proto {row['proto']}" if 'proto' in row else ""
            policy = row.get('policy_decision', '') if 'policy_decision' in row.index else ''
            policy_str = f" [{policy}]" if policy else ""
            summary_list.append(
                f"From {src_str} to {dst_str} on {port_info} {proto_info}: {row['num_connections']} connections{policy_str}"
            )

    if not summary_list:
        return "No traffic patterns to summarize"

    return "\n".join(summary_list)


def handle_get_traffic_flows(ctx, arguments: dict) -> list:
    logger.debug("=" * 80)
    logger.debug("GET TRAFFIC FLOWS CALLED")
    logger.debug("Arguments received: %s", ScrubbedArgs(arguments))

    # assume a default start date of 1 day ago and end date of now
    if 'start_date' not in arguments:
        arguments['start_date'] = to_query_start(
            (datetime.now() - timedelta(days=1)).strftime('%Y-%m-%d'))
    if 'end_date' not in arguments:
        arguments['end_date'] = to_query_end(datetime.now().strftime('%Y-%m-%d'))

    # A caller-supplied bare date is normalised too: some PCEs return an empty
    # flow list for date-only windows without erroring.
    if arguments.get('start_date'):
        arguments['start_date'] = to_query_start(arguments['start_date'])
    if arguments.get('end_date'):
        arguments['end_date'] = to_query_end(arguments['end_date'])

    if not arguments or 'start_date' not in arguments or 'end_date' not in arguments:
        error_msg = "Missing required arguments: 'start_date' and 'end_date' are required"
        logger.error(error_msg)
        return [types.TextContent(
            type="text",
            text=json.dumps({"error": error_msg})
        )]

    logger.debug(f"Start Date: {arguments.get('start_date')}")
    logger.debug(f"End Date: {arguments.get('end_date')}")
    logger.debug(f"Include Sources: {arguments.get('include_sources', [])}")
    logger.debug(f"Exclude Sources: {arguments.get('exclude_sources', [])}")
    logger.debug(f"Include Destinations: {arguments.get('include_destinations', [])}")
    logger.debug(f"Exclude Destinations: {arguments.get('exclude_destinations', [])}")
    logger.debug(f"Include Services: {arguments.get('include_services', [])}")
    logger.debug(f"Exclude Services: {arguments.get('exclude_services', [])}")
    logger.debug(f"Policy Decisions: {arguments.get('policy_decisions', [])}")
    logger.debug(f"Exclude Workloads from IP List: {arguments.get('exclude_workloads_from_ip_list_query', True)}")
    logger.debug(f"Max Results: {arguments.get('max_results', 900)}")
    logger.debug(f"Query Name: {arguments.get('query_name')}")
    logger.debug("=" * 80)

    try:
        pce = ctx.pce

        # Two different caps. The QUERY may pull wide: this handler groups
        # (group_by) before responding, so clamping the PCE query to the
        # response cap meant the grouping ran over whatever 500 flows Explorer
        # happened to return first -- on a busy estate under a day of a 30-day
        # window. The RESPONSE stays bounded at MCP_BUG_MAX_RESULTS rows
        # (busiest first), which is what protects the context window.
        max_results = min(int(arguments.get('max_results') or GET_TRAFFIC_FLOWS_DEFAULT_MAX),
                          MCP_QUERY_MAX_RESULTS)
        arguments['max_results'] = max_results

        unresolved = _resolve_label_filters(pce, arguments)
        problem = _unresolved_error(unresolved, pce)
        if problem:
            return [types.TextContent(type="text", text=json.dumps(problem))]

        traffic_query = TrafficQuery.build(
            start_date=arguments['start_date'],
            end_date=arguments['end_date'],
            include_sources=_normalise_filter(arguments.get('include_sources')),
            exclude_sources=arguments.get('exclude_sources', []),
            include_destinations=_normalise_filter(arguments.get('include_destinations')),
            exclude_destinations=arguments.get('exclude_destinations', []),
            include_services=arguments.get('include_services', []),
            exclude_services=arguments.get('exclude_services', []),
            policy_decisions=arguments.get('policy_decisions', []),
            exclude_workloads_from_ip_list_query=arguments.get('exclude_workloads_from_ip_list_query', True),
            max_results=arguments.get('max_results', 10000),
            query_name=arguments.get('query_name', 'mcp-traffic-query')
        )

        all_traffic = fetch_flows_raw(
            pce, traffic_query, arguments.get('query_name', 'mcp-traffic-query'))

        df = raw_flows_to_dataframe(pce, all_traffic)

        if df.empty:
            return [types.TextContent(
                type="text",
                text=json.dumps({"message": "No traffic flows found for the given query parameters",
                                 "start_date": arguments['start_date'],
                                 "end_date": arguments['end_date']})
            )]

        # Group by named dimensions. Defaults keep process / fqdn / user in the
        # key -- they are the whole reason to call this tool -- but a caller can
        # collapse to just what they need, e.g. ["process", "fqdn"].
        df, group_cols, unknown_dims = group_flows(df, arguments.get('group_by'))
        if unknown_dims:
            return [types.TextContent(type="text", text=json.dumps({
                "error": "unknown_group_by",
                "unknown": unknown_dims,
                "valid": sorted(GROUP_DIMENSIONS),
            }))]
        if 'proto' in df.columns:
            df['proto'] = df['proto'].map(_proto)

        total_grouped_rows = len(df)
        payload = _build_split_response(
            df, total_pce_flows=len(all_traffic), total_grouped_rows=total_grouped_rows,
            max_rows=MCP_BUG_MAX_RESULTS, pce_max_results=max_results)
        del df

        return [types.TextContent(
            type="text",
            text=payload
        )]
    except Exception as e:
        error_msg = f"Failed in PCE operation: {describe_error(e)}"
        logger.error(error_msg, exc_info=True)
        return [types.TextContent(
            type="text",
            text=json.dumps({"error": error_msg})
        )]



# Display limits tried in order, widest first. The summary is rebuilt at each
# until it fits, so a small estate gets everything and a large one degrades by
# dropping the long tail rather than by silently shrinking every section to 5.
# The display sections summarize_traffic_structured produces. Named explicitly
# rather than detected by type: `identity_labels` is also a list but is caller
# state, and inferring "section" from "is a list" dropped it from the response.
SUMMARY_SECTIONS = ('by_process', 'external_destinations', 'blocked', 'app_to_app')

_SUMMARY_LIMIT_LADDER = (2000, 1000, 500, 250, 100, 50, 25, 10, 5)

# Fitting inside MCP_MAX_RESPONSE_BYTES is not the same as being worth sending.
# Measured on demo100: showing every row of a complete 30-day estate summary is
# ~348 KB, roughly 87k tokens of context for one call, where the first hundred
# rows of each section answer the question at ~28k. Analysis still covers 100%
# of the window either way -- `totals` and `section_totals` are computed over
# every row -- so the default trims the DISPLAY, not the arithmetic.
_DETAIL_LEVELS = {
    "standard": 100,   # default
    "full": None,      # widest that fits the byte budget
}


def _fit_summary_to_budget(df, summary: dict, budget: int, detail_level: str = "standard",
                           identity_labels=DEFAULT_IDENTITY_LABELS):
    """Return (summary, payload) for the widest display limit that fits.

    `section_totals` is preserved regardless, so the caller can always see how
    much exists even when only part of it is shown. Reporting completeness is
    the point: a trimmed section that looks complete is worse than a smaller one
    that says so.
    """
    # Carry over everything the caller attached that is not a display section.
    # This was an allowlist of three known keys, which silently dropped every
    # field added afterwards -- identity_labels and available_dimensions both
    # vanished from the response the day they were introduced. A denylist of
    # "things the rebuild regenerates" cannot rot the same way.
    regenerated = set(SUMMARY_SECTIONS) | {
        'section_totals', 'truncated_sections', 'truncation_note', 'note'}
    extras = {k: v for k, v in summary.items() if k not in regenerated}

    ceiling = _DETAIL_LEVELS.get(detail_level, _DETAIL_LEVELS["standard"])
    ladder = (_SUMMARY_LIMIT_LADDER if ceiling is None
              else tuple(x for x in _SUMMARY_LIMIT_LADDER if x <= ceiling) or (5,))

    best, payload = summary, json.dumps(summary, default=str)
    for limit in ladder:
        candidate = summarize_traffic_structured(
            df, limit=limit, identity_labels=identity_labels)
        candidate.update(extras)
        candidate_payload = json.dumps(candidate, default=str)
        if len(candidate_payload) <= budget:
            best, payload = candidate, candidate_payload
            break
    else:
        best = summarize_traffic_structured(
            df, limit=5, identity_labels=identity_labels)
        best.update(extras)
        payload = json.dumps(best, default=str)
        logger.warning("Summary still %d bytes at the narrowest limit", len(payload))

    totals = best.get('section_totals', {})
    trimmed = sorted(k for k, total in totals.items() if len(best.get(k, [])) < total)
    if trimmed:
        best['truncated_sections'] = trimmed
        best['truncation_note'] = (
            "Display was trimmed, ranked by connections. The ANALYSIS still "
            "covers the whole window -- `totals` and `section_totals` are "
            "computed over every row. Pass detail_level='full' for every row, "
            "or narrow the window / add label filters."
        )
        payload = json.dumps(best, default=str)
    return best, payload

TIMELINE_BUCKETS = {"15m": 900, "1h": 3600, "6h": 21600, "1d": 86400}
TIMELINE_SPLITS = {"policy_decision": "policy_decision", "direction": "flow_direction"}
MAX_TIMELINE_BUCKETS = 2000
SPIKE_MULTIPLE = 3.0
_EPOCH = pd.Timestamp(0, tz="UTC")


def _bucket_series(df, first_bucket: int, step: int, count: int, split_col=None):
    """Count flows and connections per bucket, every bucket present.

    Rows land in the bucket their first_detected falls in. Explorer aggregates
    a persistent connection into one row, so a row can span several buckets;
    those are counted where they began and the caller is told how many did.
    """
    series = [{"bucket_start": datetime.fromtimestamp(first_bucket + i * step, tz=timezone.utc)
               .strftime("%Y-%m-%dT%H:%M:%SZ"), "flows": 0, "connections": 0}
              for i in range(count)]
    if split_col:
        for b in series:
            b[f"by_{split_col}"] = {}
    spanning = unbucketed = outside = 0
    median_span = 0.0
    if df.empty or "first_detected" not in df.columns:
        return series, spanning, unbucketed, outside, median_span

    ts = pd.to_datetime(df["first_detected"], errors="coerce", utc=True)
    te = pd.to_datetime(df.get("last_detected"), errors="coerce", utc=True) \
        if "last_detected" in df.columns else ts
    secs = (ts - _EPOCH).dt.total_seconds()
    idx = ((secs - first_bucket) // step)
    valid = ts.notna()
    unbucketed = int((~valid).sum())
    in_range = valid & (idx >= 0) & (idx < count)
    outside = int((valid & ~in_range).sum())
    end_idx = ((te - _EPOCH).dt.total_seconds() - first_bucket) // step
    spanning = int((in_range & te.notna() & (end_idx > idx)).sum())
    spans = (te - ts).dt.total_seconds()[in_range & te.notna()]
    median_span = float(spans.median()) if len(spans) else 0.0

    rows = df.loc[in_range].assign(_bucket=idx[in_range].astype(int))
    conns = pd.to_numeric(rows.get("num_connections", 0), errors="coerce").fillna(0)
    rows = rows.assign(_conns=conns)
    for b, grp in rows.groupby("_bucket"):
        series[b]["flows"] = int(len(grp))
        series[b]["connections"] = int(grp["_conns"].sum())
        if split_col and split_col in grp.columns:
            counts = grp[split_col].fillna("unknown").astype(str).value_counts()
            series[b][f"by_{split_col}"] = {k: int(v) for k, v in counts.items()}
    return series, spanning, unbucketed, outside, median_span


def _effective_bucket(median_span_seconds: float) -> str:
    """The finest bucket the data actually supports.

    Explorer aggregates older flows per day, so a 1h timeline of last week is
    mostly rows whose first_detected is the day's start: 54 of 69 blocked rows
    in the 00:00 bucket on a live estate, a "27x spike" that was the
    aggregation, not the traffic. The median row span says what the real
    resolution is.
    """
    for name, secs in TIMELINE_BUCKETS.items():
        if secs >= median_span_seconds:
            return name
    return "1d"


def _spikes(series: list, metric: str = "flows") -> dict:
    """Buckets at or above SPIKE_MULTIPLE x the median of the NON-ZERO buckets.

    The rule the app-profile skill and illumio-tui share, so both name the same
    spike for the same app. Non-zero median: a quiet estate with one busy hour
    should not read as a spike against a median of 0.
    """
    import statistics
    nonzero = [b[metric] for b in series if b[metric] > 0]
    median = statistics.median(nonzero) if nonzero else 0
    threshold = SPIKE_MULTIPLE * median
    hits = []
    if median:
        hits = [{"bucket_start": b["bucket_start"], metric: b[metric],
                 "multiple": round(b[metric] / median, 1)}
                for b in series if b[metric] >= threshold]
    worst = max(hits, key=lambda h: h[metric]) if hits else None
    return {"metric": metric, "rule": f">= {SPIKE_MULTIPLE:g}x the median of non-zero buckets",
            "median_nonzero": median, "threshold": threshold, "buckets": hits, "worst": worst}


def handle_get_traffic_timeline(ctx, arguments: dict) -> list:
    """Time-bucketed flow counts from ONE Explorer query.

    The app-profile skill needs blocked flows per hour to flag spikes. Without
    this it issued one summary query per bucket -- 24 for a day at 1h, 28 for
    a week at 6h, twice for both directions -- and had to ask permission first.
    """
    logger.debug("GET TRAFFIC TIMELINE CALLED: %s", ScrubbedArgs(arguments))
    arguments = dict(arguments or {})
    try:
        bucket = str(arguments.get('bucket') or '1h')
        if bucket not in TIMELINE_BUCKETS:
            return [types.TextContent(type="text", text=json.dumps({
                "error": f"bucket must be one of {', '.join(TIMELINE_BUCKETS)}, got {bucket!r}"}))]
        split_by = arguments.get('split_by') or None
        if split_by and split_by not in TIMELINE_SPLITS:
            return [types.TextContent(type="text", text=json.dumps({
                "error": f"split_by must be one of {', '.join(TIMELINE_SPLITS)}, got {split_by!r}"}))]

        lookback = int(arguments.get('lookback_days', 1))
        start = to_query_start(arguments.get('start_date') or
                               (datetime.now() - timedelta(days=lookback)).strftime('%Y-%m-%d'))
        end = to_query_end(arguments.get('end_date') or datetime.now().strftime('%Y-%m-%d'))
        check_window(start, end)

        step = TIMELINE_BUCKETS[bucket]
        s_dt, e_dt = datetime.fromisoformat(start), datetime.fromisoformat(end)
        s_dt = s_dt if s_dt.tzinfo else s_dt.replace(tzinfo=timezone.utc)
        e_dt = e_dt if e_dt.tzinfo else e_dt.replace(tzinfo=timezone.utc)
        # Wall-clock aligned: 1h buckets start on the hour, 1d at midnight UTC,
        # whatever the window start was. Matches how a person reads "14:00-15:00".
        first_bucket = int(s_dt.timestamp()) // step * step
        last_bucket = int(e_dt.timestamp()) // step * step
        count = (last_bucket - first_bucket) // step + 1
        if count > MAX_TIMELINE_BUCKETS:
            return [types.TextContent(type="text", text=json.dumps({
                "error": (f"{start} to {end} at {bucket} is {count} buckets "
                          f"(max {MAX_TIMELINE_BUCKETS}); choose a coarser bucket "
                          f"or a narrower window")}))]

        pce = ctx.pce
        unresolved = _resolve_label_filters(pce, arguments)
        problem = _unresolved_error(unresolved, pce)
        if problem:
            return [types.TextContent(type="text", text=json.dumps(problem))]

        max_results = min(int(arguments.get('max_results', MCP_QUERY_MAX_RESULTS)),
                          MCP_QUERY_MAX_RESULTS)
        name = arguments.get('query_name', 'mcp-traffic-timeline')
        query = TrafficQuery.build(
            start_date=start, end_date=end,
            include_sources=_normalise_filter(arguments.get('include_sources')),
            exclude_sources=arguments.get('exclude_sources', []),
            include_destinations=_normalise_filter(arguments.get('include_destinations')),
            exclude_destinations=arguments.get('exclude_destinations', []),
            include_services=arguments.get('include_services', []),
            exclude_services=arguments.get('exclude_services', []),
            policy_decisions=arguments.get('policy_decisions', []),
            exclude_workloads_from_ip_list_query=arguments.get('exclude_workloads_from_ip_list_query', True),
            max_results=max_results,
            query_name=name,
        )
        raw = fetch_flows_raw(pce, query, name)
        df = raw_flows_to_dataframe(pce, raw)

        series, spanning, unbucketed, outside, median_span = _bucket_series(
            df, first_bucket, step, count, TIMELINE_SPLITS.get(split_by))
        effective = _effective_bucket(median_span)
        too_fine = TIMELINE_BUCKETS[effective] > step
        payload = {
            "window": {"start": start, "end": end},
            "bucket": bucket,
            "series": series,
            "totals": {
                "flows": sum(b["flows"] for b in series),
                "connections": sum(b["connections"] for b in series),
                "pce_flows": len(raw),
                "flows_truncated": len(raw) >= max_results,
            },
            "rows_spanning_buckets": spanning,
            "effective_bucket": effective,
        }
        if spanning:
            payload["resolution_note"] = (
                f"{spanning} of {payload['totals']['flows']} row(s) span more than one "
                f"{bucket} bucket: Explorer aggregates a persistent connection -- and, "
                f"for older data, a whole day -- into one row, counted in the bucket it "
                f"began in. Median row span is {median_span / 3600:.1f}h, so the data "
                f"supports {effective} buckets"
                + (f"; {bucket} is finer than that and will pile aggregates onto bucket "
                   f"starts." if too_fine else "."))
        if unbucketed or outside:
            payload["rows_not_bucketed"] = {"no_timestamp": unbucketed, "outside_window": outside}
        if len(raw) >= max_results:
            payload["coverage_note"] = (
                f"Hit the {max_results}-flow cap; counts are lower bounds. Narrow "
                f"the window or add label filters.")
        if arguments.get('spikes'):
            payload["spikes"] = _spikes(series)
            worst = payload["spikes"]["worst"]
            if too_fine:
                payload["spikes"]["caveat"] = (
                    f"Unreliable at {bucket}: most rows are aggregates wider than the "
                    f"bucket, so their starts read as spikes. Re-run with "
                    f"bucket={effective}.")
            elif worst and spanning and worst["bucket_start"] == series[0]["bucket_start"]:
                # Live, 7 days at 1d: 1719 on the first day, then 590/589/466.
                # Aggregates that began before the window land in its first
                # bucket; a spike there is the window edge, not the traffic.
                payload["spikes"]["caveat"] = (
                    "The worst bucket is the first of the window, where aggregates "
                    "that began earlier pile up. Widen the window by one bucket "
                    "and re-check before calling it a spike.")
        return [types.TextContent(type="text", text=json.dumps(payload, default=str))]

    except Exception as e:
        error_msg = f"Failed to build traffic timeline: {describe_error(e)}"
        logger.error(error_msg, exc_info=True)
        return [types.TextContent(type="text", text=json.dumps({"error": error_msg}))]


def handle_get_traffic_flows_summary(ctx, arguments: dict) -> list:
    logger.debug("=" * 80)
    logger.debug("GET TRAFFIC FLOWS SUMMARY CALLED")
    logger.debug("Arguments received: %s", ScrubbedArgs(arguments))
    logger.debug(f"Start Date: {arguments.get('start_date')}")
    logger.debug(f"End Date: {arguments.get('end_date')}")
    logger.debug(f"Include Sources: {arguments.get('include_sources', [])}")
    logger.debug(f"Exclude Sources: {arguments.get('exclude_sources', [])}")
    logger.debug(f"Include Destinations: {arguments.get('include_destinations', [])}")
    logger.debug(f"Exclude Destinations: {arguments.get('exclude_destinations', [])}")
    logger.debug(f"Include Services: {arguments.get('include_services', [])}")
    logger.debug(f"Exclude Services: {arguments.get('exclude_services', [])}")
    logger.debug(f"Policy Decisions: {arguments.get('policy_decisions', [])}")
    logger.debug(f"Exclude Workloads from IP List: {arguments.get('exclude_workloads_from_ip_list_query', True)}")
    logger.debug(f"Max Results: {arguments.get('max_results', 10000)}")
    logger.debug(f"Query Name: {arguments.get('query_name')}")
    logger.debug("=" * 80)

    if arguments.get('start_date'):
        arguments['start_date'] = to_query_start(arguments['start_date'])
    if arguments.get('end_date'):
        arguments['end_date'] = to_query_end(arguments['end_date'])

    try:
        pce = ctx.pce

        # Pull wide. This tool AGGREGATES before responding, so the response
        # budget -- not the query -- is what has to be respected. Clamping the
        # query to 500 meant a 30-day estate summary was computed from 6% of the
        # window (7,995 rows measured on demo100), and not a representative 6%:
        # just whatever Explorer returned first.
        max_results = min(int(arguments.get('max_results', MCP_QUERY_MAX_RESULTS)),
                          MCP_QUERY_MAX_RESULTS)
        arguments['max_results'] = max_results

        unresolved = _resolve_label_filters(pce, arguments)
        problem = _unresolved_error(unresolved, pce)
        if problem:
            return [types.TextContent(type="text", text=json.dumps(problem))]

        query = TrafficQuery.build(
            start_date=arguments['start_date'],
            end_date=arguments['end_date'],
            include_sources=_normalise_filter(arguments.get('include_sources')),
            exclude_sources=arguments.get('exclude_sources', []),
            include_destinations=_normalise_filter(arguments.get('include_destinations')),
            exclude_destinations=arguments.get('exclude_destinations', []),
            include_services=arguments.get('include_services', []),
            exclude_services=arguments.get('exclude_services', []),
            policy_decisions=arguments.get('policy_decisions', []),
            exclude_workloads_from_ip_list_query=arguments.get('exclude_workloads_from_ip_list_query', True),
            max_results=arguments.get('max_results', 10000),
            query_name=arguments.get('query_name', 'mcp-traffic-summary')
        )

        fetch_meta: dict = {}
        all_traffic = fetch_flows_raw(
            pce, query, arguments.get('query_name', 'mcp-traffic-summary'),
            meta=fetch_meta)

        df = raw_flows_to_dataframe(pce, all_traffic)
        identity_labels = tuple(arguments.get('identity_labels')
                                or DEFAULT_IDENTITY_LABELS)
        summary = summarize_traffic_structured(df, identity_labels=identity_labels)
        summary['identity_labels'] = list(identity_labels)
        summary['available_dimensions'] = available_dimensions(df)
        summary['window'] = {'start': arguments['start_date'], 'end': arguments['end_date']}
        summary['totals']['pce_flows'] = len(all_traffic)
        summary['totals']['truncated_at'] = max_results
        # Saturation is the only reliable truncation signal: if the PCE returned
        # exactly the cap, there are almost certainly more rows behind it.
        truncated = len(all_traffic) >= max_results
        summary['totals']['truncated'] = truncated
        if isinstance(fetch_meta.get('raw_observations'), int):
            summary['totals']['raw_observations'] = fetch_meta['raw_observations']
        if truncated:
            summary['totals']['coverage_note'] = (
                f"Hit the {max_results}-row cap, so this is a partial view and "
                f"the counts below are lower bounds. Narrow the window or add "
                f"label filters for a complete answer, or raise max_results "
                f"(server ceiling {MCP_QUERY_MAX_RESULTS:,})."
            )
        if unresolved:
            summary['unresolved_filters'] = unresolved
            summary['unresolved_hint'] = (
                "These label filters matched no label and were sent verbatim. "
                "Use key=value, e.g. app=vdi, or call get-labels for the exact values."
            )

        # Spend the response budget on tuples, widest section first. An
        # aggregated tuple is ~89 bytes against ~2 KB for a raw row, so the
        # budget stretches far further than the old cut-to-5 assumed -- on
        # demo100 the whole 30-day estate fits at ~340 KB.
        summary, payload = _fit_summary_to_budget(
            df, summary, MCP_MAX_RESPONSE_BYTES,
            detail_level=arguments.get('detail_level', 'standard'),
            identity_labels=identity_labels)

        return [types.TextContent(type="text", text=payload)]
    except Exception as e:
        error_msg = f"Failed in PCE operation: {describe_error(e)}"
        logger.error(error_msg, exc_info=True)
        return [types.TextContent(
            type="text",
            text=json.dumps({"error": error_msg})
        )]


def handle_find_unmanaged_traffic(ctx, arguments: dict) -> list:
    logger.debug("=" * 80)
    logger.debug("FIND UNMANAGED TRAFFIC CALLED")
    logger.debug("Arguments received: %s", ScrubbedArgs(arguments))
    logger.debug("=" * 80)

    try:
        pce = ctx.pce

        lookback_days = arguments.get("lookback_days", 30)
        direction = arguments.get("direction", "both")
        min_connections = arguments.get("min_connections", 1)
        top_n = arguments.get("top_n", 50)

        start_date = to_query_start((datetime.now() - timedelta(days=lookback_days)).strftime('%Y-%m-%d'))
        end_date = to_query_end(datetime.now().strftime('%Y-%m-%d'))

        traffic_query = TrafficQuery.build(
            start_date=start_date,
            end_date=end_date,
            policy_decisions=["allowed", "potentially_blocked", "blocked"],
            max_results=MCP_QUERY_MAX_RESULTS,
            query_name='unmanaged-traffic'
        )

        flows = pce.get_traffic_flows_async(query_name='unmanaged-traffic', traffic_query=traffic_query)
        df = to_dataframe(pce, flows)

        if df.empty:
            return [types.TextContent(type="text", text=json.dumps({
                "message": "No traffic flows found", "lookback_days": lookback_days
            }, indent=2))]

        results = {"unmanaged_sources": [], "unmanaged_destinations": []}

        # Find traffic from unmanaged sources (no src_app label) to managed destinations
        if direction in ("inbound", "both"):
            if 'src_app' in df.columns and 'dst_app' in df.columns:
                unmanaged_src = df[df['src_app'].isna() & df['dst_app'].notna()].copy()
                if not unmanaged_src.empty:
                    group_cols = ['src_ip']
                    if 'dst_app' in unmanaged_src.columns:
                        group_cols.append('dst_app')
                    if 'dst_env' in unmanaged_src.columns:
                        group_cols.append('dst_env')
                    if 'port' in unmanaged_src.columns:
                        group_cols.append('port')
                    if 'proto' in unmanaged_src.columns:
                        group_cols.append('proto')

                    grouped = unmanaged_src.groupby(group_cols)['num_connections'].sum().reset_index()
                    grouped = grouped[grouped['num_connections'] >= min_connections]
                    grouped = grouped.sort_values('num_connections', ascending=False).head(top_n)

                    for _, row in grouped.iterrows():
                        entry = {
                            "src_ip": row.get('src_ip', ''),
                            "dst_app": row.get('dst_app', ''),
                            "dst_env": row.get('dst_env', ''),
                            "port": int(row['port']) if 'port' in row and pd.notna(row['port']) else None,
                            "proto": int(row['proto']) if 'proto' in row and pd.notna(row['proto']) else None,
                            "connections": int(row['num_connections'])
                        }
                        results["unmanaged_sources"].append(entry)

        # Find traffic to unmanaged destinations (no dst_app label) from managed sources
        if direction in ("outbound", "both"):
            if 'src_app' in df.columns and 'dst_app' in df.columns:
                unmanaged_dst = df[df['dst_app'].isna() & df['src_app'].notna()].copy()
                if not unmanaged_dst.empty:
                    group_cols = ['dst_ip']
                    if 'src_app' in unmanaged_dst.columns:
                        group_cols.append('src_app')
                    if 'src_env' in unmanaged_dst.columns:
                        group_cols.append('src_env')
                    if 'port' in unmanaged_dst.columns:
                        group_cols.append('port')
                    if 'proto' in unmanaged_dst.columns:
                        group_cols.append('proto')

                    grouped = unmanaged_dst.groupby(group_cols)['num_connections'].sum().reset_index()
                    grouped = grouped[grouped['num_connections'] >= min_connections]
                    grouped = grouped.sort_values('num_connections', ascending=False).head(top_n)

                    for _, row in grouped.iterrows():
                        entry = {
                            "dst_ip": row.get('dst_ip', ''),
                            "src_app": row.get('src_app', ''),
                            "src_env": row.get('src_env', ''),
                            "port": int(row['port']) if 'port' in row and pd.notna(row['port']) else None,
                            "proto": int(row['proto']) if 'proto' in row and pd.notna(row['proto']) else None,
                            "connections": int(row['num_connections'])
                        }
                        results["unmanaged_destinations"].append(entry)

        result = {
            "lookback_days": lookback_days,
            "direction_filter": direction,
            "min_connections": min_connections,
            "unmanaged_source_count": len(results["unmanaged_sources"]),
            "unmanaged_destination_count": len(results["unmanaged_destinations"]),
            "unmanaged_sources": results["unmanaged_sources"],
            "unmanaged_destinations": results["unmanaged_destinations"],
            "recommendation": (
                "Unmanaged traffic represents policy blind spots. Consider: "
                "1) Creating IP lists for known external services, "
                "2) Deploying VEN agents on unmanaged workloads, "
                "3) Adding rules for legitimate unmanaged traffic sources."
            )
        }

        return [types.TextContent(type="text", text=json.dumps(result, indent=2))]

    except Exception as e:
        error_msg = f"Failed to find unmanaged traffic: {describe_error(e)}"
        logger.error(error_msg, exc_info=True)
        return [types.TextContent(type="text", text=json.dumps({"error": error_msg}, indent=2))]


def _is_external(row) -> bool:
    """True when the destination is not a workload this PCE manages.

    Egress is defined by the absence of a managed destination workload, not by
    RFC1918 ranges: a flow to an unmanaged internal host is just as interesting
    as one to the internet, and an IP-list name alone does not tell us which.
    """
    hostname = row.get('dst_hostname')
    return hostname in (None, NA, '') or pd.isna(hostname)


def handle_discover_process_egress(ctx, arguments: dict) -> list:
    """Which processes talk to destinations outside the managed estate.

    A focused answer to the shadow-IT question. get-traffic-flows can produce
    the same data with group_by, but the curation is the value here: external
    only, FQDN preferred over IP, ranked, and annotated with whether policy is
    actually permitting it.
    """
    logger.debug("DISCOVER PROCESS EGRESS CALLED: %s", ScrubbedArgs(arguments))

    lookback = int(arguments.get('lookback_days', 7))
    arguments.setdefault('start_date',
                         (datetime.now() - timedelta(days=lookback)).strftime('%Y-%m-%d'))
    arguments.setdefault('end_date', datetime.now().strftime('%Y-%m-%d'))
    # Caller-supplied dates go through the same normalisation.
    arguments['start_date'] = to_query_start(arguments['start_date'])
    arguments['end_date'] = to_query_end(arguments['end_date'])

    try:
        pce = ctx.pce
        unresolved = _resolve_label_filters(pce, arguments)
        problem = _unresolved_error(unresolved, pce)
        if problem:
            return [types.TextContent(type="text", text=json.dumps(problem))]

        # Egress findings are aggregated, so pull wide and let the response
        # budget -- not the query -- decide what comes back.
        max_results = min(int(arguments.get('max_results', MCP_QUERY_MAX_RESULTS)),
                          MCP_QUERY_MAX_RESULTS)

        # Push the process filter into the Explorer query rather than applying
        # it after the pull. Client-side filtering runs AFTER the max_results
        # cap, so on a busy PCE the processes you asked for may not be inside
        # the first 500 flows at all. The API substring-matches the full path,
        # so "Claude.exe" matches C:\...\AnthropicClaude\Claude.exe.
        wanted = arguments.get('process')
        service_filter = list(arguments.get('include_services') or [])
        if wanted and not service_filter:
            names = [wanted] if isinstance(wanted, str) else list(wanted)
            service_filter = [{"process_name": n} for n in names if n]

        query = TrafficQuery.build(
            start_date=arguments['start_date'],
            end_date=arguments['end_date'],
            include_sources=_normalise_filter(arguments.get('include_sources')),
            exclude_sources=arguments.get('exclude_sources', []),
            include_destinations=_normalise_filter(arguments.get('include_destinations')),
            exclude_destinations=arguments.get('exclude_destinations', []),
            include_services=service_filter,
            exclude_services=arguments.get('exclude_services', []),
            policy_decisions=arguments.get('policy_decisions', []),
            exclude_workloads_from_ip_list_query=False,   # egress lives in IP lists
            max_results=max_results,
            query_name=arguments.get('query_name', 'mcp-process-egress'),
        )
        raw = fetch_flows_raw(pce, query, arguments.get('query_name', 'mcp-process-egress'))
        df = raw_flows_to_dataframe(pce, raw)
        if df.empty:
            return [types.TextContent(type="text", text=json.dumps({
                "message": "No traffic flows found in the specified window",
                "window": {"start": arguments['start_date'], "end": arguments['end_date']},
                "pce_flows": len(raw),
            }))]

        # Only outbound flows. process_name describes the process on whichever
        # VEN reported the flow: outbound means the client on the source,
        # inbound means the listener on the destination. Verified on a live
        # PCE -- chrome.exe/mstsc.exe/putty.exe are outbound, httpd/sshd are
        # inbound. Without this filter a web server's httpd shows up as if it
        # were running on the endpoint that connected to it.
        source_side = df
        if 'flow_direction' in df.columns and not arguments.get('include_inbound', False):
            source_side = df[df['flow_direction'] != 'inbound']

        external = source_side[source_side.apply(_is_external, axis=1)]
        # Second pass, client-side. The server filter already narrowed the
        # pull; this only tightens the match (the API is substring-based).
        if wanted:
            needles = [wanted] if isinstance(wanted, str) else list(wanted)
            mask = external['process_name'].fillna('').str.lower().apply(
                lambda name: any(n.lower() in name for n in needles if n))
            external = external[mask]

        if arguments.get('only_named_processes', True):
            external = external[external['process_name'].notna()
                                & (external['process_name'] != '')]

        if external.empty:
            return [types.TextContent(type="text", text=json.dumps({
                "message": "No egress flows matched",
                "window": {"start": arguments['start_date'], "end": arguments['end_date']},
                "examined": {
                    "pce_flows": len(raw),
                    "rows": int(len(df)),
                    "outbound_rows": int(len(source_side)),
                    "with_external_destination": int(len(external)),
                },
                "hint": ("Every destination in this window is a workload this PCE manages, "
                         "so there is no egress to report. A zero here is a finding, not an "
                         "error. Process names also require a VEN with process visibility; "
                         "set only_named_processes=false to include unattributed flows, or "
                         "include_inbound=true to also count destination-side processes."),
            }))]

        # Group on the basename, not the full path. The PCE reports
        # C:\Users\<name>\...\Claude.exe, so eight users running one binary
        # become eight rows that look identical once rendered.
        external = external.copy()
        external['process_name'] = external['process_name'].map(process_basename)
        grouped, _, _ = group_flows(external, ["process", "destination",
                                               "port", "proto", "policy", "rule",
                                               "direction"])
        grouped = grouped.sort_values('num_connections', ascending=False)

        limit = int(arguments.get('limit', 50))
        findings, by_process, providers_seen = [], {}, {}
        # The rollups cover everything found; `limit` trims only the findings
        # list. Computed inside the trimmed loop they reported 11 processes and
        # one Anthropic client while a filtered query showed a second client
        # on the same seven IPs, just below the cut.
        for index, row in enumerate(grouped.to_dict('records')):
            target = _endpoint_label(row, 'dst')
            provider, confidence = classify_destination(row.get('dst_ip'))
            by_process.setdefault(row.get('process_name'), set()).add(target)
            if provider:
                providers_seen.setdefault(provider, set()).add(row.get('process_name'))
            if index >= limit:
                continue
            allowed = row.get('policy_decision') == 'allowed'
            finding = {
                "process": row.get('process_name'),
                "destination": target,
                "resolved_by_name": bool(row.get('dst_fqdn') not in (None, NA, '')),
                "port": _int(row.get('port')),
                "proto": _proto(row.get('proto')),
                "policy_decision": row.get('policy_decision'),
                "permitted_today": allowed,
                "connections": int(row.get('num_connections') or 0),
                "process_runs_on": ("destination"
                                    if row.get('flow_direction') == 'inbound'
                                    else "source"),
            }
            if provider:
                finding["likely_provider"] = provider
                finding["provider_confidence"] = confidence
            if row.get('matched_rules') not in (None, NA, ''):
                finding["matched_rule"] = row['matched_rules']
            findings.append(finding)

        return [types.TextContent(type="text", text=json.dumps({
            "window": {"start": arguments['start_date'], "end": arguments['end_date']},
            "totals": {
                "pce_flows": len(raw),
                "egress_rows": int(len(external)),
                "distinct_processes": len(by_process),
                "returned": len(findings),
                # Two unrelated kinds of incompleteness that a single
                # `truncated` flag used to conflate. findings_truncated means
                # the report was trimmed for size and the rest is one more call
                # away; flows_truncated means the PCE never gave us the whole
                # picture, so even the counts shown are lower bounds. Only the
                # second is a reason to distrust the answer.
                "findings_truncated": len(grouped) > limit,
                "flows_truncated": len(raw) >= max_results,
            },
            **({"coverage_note": (
                f"Hit the {max_results}-flow cap, so processes or destinations "
                f"below this one in volume may be missing entirely. Narrow the "
                f"lookback window, or pass `process` to filter server-side."
            )} if len(raw) >= max_results else {}),
            "processes": [
                {"process": name, "external_destinations": sorted(dests)[:20]}
                for name, dests in sorted(by_process.items(),
                                          key=lambda kv: -len(kv[1]))
            ],
            "providers": [
                {"provider": name, "processes": sorted(procs)}
                for name, procs in sorted(providers_seen.items())
            ],
            "findings": findings,
            "note": ("Egress means the destination is not a workload managed by this PCE. "
                     "permitted_today reflects current policy, so a true value on an "
                     "unexpected destination is the interesting case."),
        }, default=str))]
    except Exception as e:
        error_msg = f"Failed in PCE operation: {describe_error(e)}"
        logger.error(error_msg, exc_info=True)
        return [types.TextContent(type="text", text=json.dumps({"error": error_msg}))]
