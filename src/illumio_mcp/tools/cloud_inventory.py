"""cloud-get-resources: the Illumio Cloud inventory, summarised first.

The inventory is large -- 4,571 resources on one tenant, ~5 KB each raw, ~520
bytes flattened -- and the first version returned 500 rows by default, which
at full detail hit the 800 KB response cap and was refused by the client with
"exceeds maximum allowed tokens". So, like the traffic tools: aggregate first.
The default answer is the shape of the estate (by cloud, account, category,
object type, region, label coverage) with a handful of sample rows; row modes
page at 100 and carry a continuation token.
"""
import collections
import json
import logging

import mcp.types as types
import pandas as pd

from ..cloud_client import get_cloud_platform_client
from ..errors import describe_error
from ..log_scrub import ScrubbedArgs
from .workloads import _truncate_records, _truncate_split

logger = logging.getLogger('illumio_mcp')

FILTER_KEYS = ("account_ids", "categories", "clouds", "csp_ids", "illumio_regions", "ip_addresses",
               "label_ids", "object_types", "regions", "resource_ids", "resource_names", "states",
               "subcategories", "labels", "tags")
PAGE = 500                  # the platform's page size
ROWS_DEFAULT = 100          # compact: rows per call unless max_results says otherwise
ROWS_DEFAULT_FULL = 25      # full: a raw resource is 2-7 KB, so 100 would not fit the budget
SUMMARY_SCAN_DEFAULT = 5000 # summary: resources examined unless max_results says otherwise
# Row modes are bounded here, not at the global 800 KB cap: a Desktop client
# refused a response of that size outright, so the cap is a ceiling for the
# server, not a size a client will accept.
CLOUD_RESPONSE_MAX_BYTES = 200_000
TOP = 15
BASE_COLUMNS = ("id", "name", "csp_id", "cloud", "object_type", "category", "subcategory",
                "region", "illumio_region", "account_id", "account_name", "ip_addresses")


def _flatten(item: dict) -> dict:
    owner = item.get("owner_account") if isinstance(item.get("owner_account"), dict) else {}
    row = {k: item.get(k) for k in ("id", "name", "csp_id", "cloud", "object_type", "category",
                                     "subcategory", "region", "illumio_region", "account_id")}
    row["account_name"] = item.get("account_name") or owner.get("name")
    for lbl in item.get("labels") or []:
        if isinstance(lbl, dict) and "key" in lbl and "value" in lbl:
            row[lbl["key"]] = lbl["value"]
    ips = item.get("ips")
    addrs = (ips.get("addresses") or ips.get("private") or []) if isinstance(ips, dict) else (ips or [])
    if isinstance(addrs, list) and addrs:
        row["ip_addresses"] = ", ".join(str(a) for a in addrs[:5])
    return row


def _summary(rows: list[dict], total, scanned: int, next_token) -> dict:
    """The shape of the inventory: what is where, and how much of it is labelled."""
    def top(field, n=TOP):
        return dict(collections.Counter(r.get(field) or "-" for r in rows).most_common(n))
    label_keys = sorted({k for r in rows for k in r if k not in BASE_COLUMNS})
    coverage = {k: sum(1 for r in rows if r.get(k)) for k in label_keys}
    unlabelled = sum(1 for r in rows if not any(r.get(k) for k in label_keys))
    out = {
        "total_available": total, "scanned": scanned,
        "by_cloud": top("cloud"), "by_account": top("account_name"), "by_category": top("category"),
        "top_object_types": top("object_type"), "by_region": top("region"),
        "label_coverage": {**coverage, "unlabelled": unlabelled, "scanned": scanned},
        "sample": rows[:5],
        "note": ("Summary of the inventory; detail_level=compact pages 100 rows at a time "
                 "with next_page_token, and the filters narrow what is scanned."),
    }
    if next_token:
        out["scan_truncated"] = True
        out["next_page_token"] = next_token
        out["note"] += f" Scanned {scanned} of {total}; raise max_results or filter to scan the rest."
    return out


def handle_cloud_get_resources(ctx, arguments: dict) -> list:
    logger.debug("CLOUD GET RESOURCES: %s", ScrubbedArgs(arguments))
    arguments = arguments or {}
    try:
        client = get_cloud_platform_client()
        detail_level = arguments.get("detail_level", "summary")
        max_results = int(arguments.get("max_results", {
            "summary": SUMMARY_SCAN_DEFAULT, "full": ROWS_DEFAULT_FULL}.get(detail_level, ROWS_DEFAULT)))
        body = {k: arguments[k] for k in FILTER_KEYS if arguments.get(k)}
        for flag in ("include_enforcement_status", "json_view", "exclude_references"):
            if flag in arguments:
                body[flag] = arguments[flag]
        body["with_total_count"] = True
        body["max_results"] = min(max_results, PAGE)
        if arguments.get("page_token"):
            body["page_token"] = arguments["page_token"]

        items, total, next_token = [], None, None
        while len(items) < max_results:
            resp = client.post_inventory(body)
            page = resp.get("items") or []
            items.extend(page)
            if total is None:
                total = resp.get("total_size", len(page))
            next_token = resp.get("next_page_token")
            if not next_token or not page:
                break
            body["page_token"] = next_token
            body["max_results"] = min(max_results - len(items), PAGE)
        items = items[:max_results]
        if not items:
            return [types.TextContent(type="text", text=json.dumps({
                "message": "No cloud resources matched", "total": 0, "returned": 0, "truncated": False}))]
        total = total if total is not None else len(items)
        if detail_level == "summary":
            rows = [_flatten(i) for i in items]
            return [types.TextContent(type="text", text=json.dumps(
                _summary(rows, total, len(items), next_token), default=str))]
        meta = {"total_available": total, "total_fetched": len(items)}
        if next_token:
            meta["next_page_token"] = next_token
        if detail_level == "full":
            text = _truncate_records(items, meta, max_bytes=CLOUD_RESPONSE_MAX_BYTES)
        else:
            text = _truncate_split(pd.DataFrame([_flatten(i) for i in items]), meta,
                                   max_bytes=CLOUD_RESPONSE_MAX_BYTES)
        # A truncated page must not hand out a token that skips the rows it
        # dropped: 30 of 100 returned and a token pointing at row 100 loses 70.
        if next_token and json.loads(text).get("truncated"):
            meta.pop("next_page_token")
            meta["note"] = ("This page was cut to fit the response budget, so no continuation "
                            "token is offered; call again with a smaller max_results.")
            text = (_truncate_records(items, meta, max_bytes=CLOUD_RESPONSE_MAX_BYTES) if detail_level == "full"
                    else _truncate_split(pd.DataFrame([_flatten(i) for i in items]), meta,
                                         max_bytes=CLOUD_RESPONSE_MAX_BYTES))
        return [types.TextContent(type="text", text=text)]
    except Exception as e:
        msg = f"Failed in Cloud inventory API: {describe_error(e)}"
        logger.error(msg, exc_info=True)
        return [types.TextContent(type="text", text=json.dumps({"error": msg}))]
