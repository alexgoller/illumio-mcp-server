"""Bind caller-supplied HREFs to the caller's organisation and the expected
resource collection before any request is built from them.

A full HREF was treated as a capability: whatever path a caller put in
`href` became the request path, after an active-to-draft swap. With a
credential that spans organisations -- a shared key, or a multi-org user --
an operator could update or delete another organisation's service, rule or
container profile, and a reader could read another organisation's clusters.
The 2026-12-17 security scan called this out (findings 1 and 6).

The PCE authorises the credential, not the caller; this is the server-side
invariant that makes the caller's role meaningful. Every HREF must be
relative, unencoded, inside `/orgs/<the client's org>/`, and end in the
collection the tool expects.
"""
from __future__ import annotations

import re

_HREF_RE = re.compile(
    r"^/orgs/(?P<org>\d+)/"
    r"(?:sec_policy/(?:draft|active)/)?"
    r"(?:[a-z_]+/[A-Za-z0-9._-]+/)*"          # nesting: rule_sets/<id>/, container_clusters/<id>/
    r"(?P<collection>[a-z_]+)/(?P<id>[A-Za-z0-9._-]+)$"
)


class HrefRejected(ValueError):
    """The HREF is not one this caller may act on through this tool."""


def require_href(href, pce, collection: str) -> str:
    """Return `href` unchanged if it names a `collection` object in the
    client's organisation; raise HrefRejected otherwise.

    `pce.org_id` is the organisation the client was built for (per-user
    credentials in HTTP mode, PCE_ORG_ID in stdio). An absolute URL, an
    encoded path, a query string or a different organisation are all refused
    before any request is made.
    """
    if not isinstance(href, str) or not href.strip():
        raise HrefRejected("href must be a non-empty string")
    text = href.strip()
    if "://" in text or text.startswith("//") or any(c in text for c in "?#%\\ "):
        raise HrefRejected(f"{text!r} is not a plain PCE href (no URLs, query strings or encoding)")
    m = _HREF_RE.match(text)
    if m is None or m.group("collection") != collection:
        raise HrefRejected(f"{text!r} is not a {collection} href "
                           f"(expected /orgs/<org>/.../{collection}/<id>)")
    org_id = getattr(pce, "org_id", None)
    if org_id is not None and str(org_id) != m.group("org"):
        raise HrefRejected(f"{text!r} belongs to organisation {m.group('org')}; "
                           f"this session is bound to organisation {org_id}")
    return text


def href_error(exc: Exception) -> list:
    """The refusal as a tool result, in the shape every handler already uses."""
    import json
    import mcp.types as types
    return [types.TextContent(type="text", text=json.dumps(
        {"error": "invalid_href", "message": str(exc)}, indent=2))]
