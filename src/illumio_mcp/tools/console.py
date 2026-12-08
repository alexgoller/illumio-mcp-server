"""The Illumio Console feature: users, permissions, service accounts, API
keys, access restrictions and tenant settings, read through the Console REST
API (/api/public/v3) with the PCE API key.

Reads shape the Console's objects into compact rows and, in
console-access-review, into findings an access review needs: who is Owner,
which keys never expire or were never used, whether MFA and SSO are on.
Writes mirror what the Terraform provider verified live; a duplicate (409)
is reported with the existing object's id, never adopted -- an assistant
should not quietly take over an object a person made.

Everything here is visible only while features.feature_enabled("console").
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone

import mcp.types as types

from ..console_client import ConsoleConflict, ConsoleError, ConsoleNotFound, get_console_client
from ..errors import describe_error
from ..log_scrub import ScrubbedArgs
from .constants import MCP_MAX_RESPONSE_BYTES

logger = logging.getLogger("illumio_mcp.tools.console")

SETTINGS_PATHS = {
    "api_keys": "/settings/api_keys",
    "session": "/settings/session",
    "authentication": "/settings/authentication",
    "password_policy": "/settings/authentication/password",
    "saml": "/settings/authentication/saml",
    "oidc": "/settings/authentication/oidc",
    "passkey": "/settings/authentication/passkey",
    "trusted_proxy_ips": "/settings/trusted_proxy_ips",
}
INACTIVE_DAYS = 90
UNUSED_KEY_DAYS = 30
MAX_OWNERS_BEFORE_WARNING = 3


# ---------------------------------------------------------------------------
# shared
# ---------------------------------------------------------------------------

def _text(payload) -> list:
    return [types.TextContent(type="text", text=json.dumps(payload, default=str))]


def _error(message: str, **extra) -> list:
    return _text({"error": message, **extra})


def _fit(payload: dict, list_key: str) -> list:
    """The payload within the response budget: the list cut from the end,
    `truncated` and `returned` saying so."""
    items = payload.get(list_key) or []
    payload["returned"] = len(items)
    payload["truncated"] = False
    text = json.dumps(payload, default=str)
    while len(text) > MCP_MAX_RESPONSE_BYTES and items:
        items = items[: max(1, len(items) * 3 // 4)] if len(items) > 1 else []
        payload[list_key] = items
        payload["returned"] = len(items)
        payload["truncated"] = True
        text = json.dumps(payload, default=str)
    return [types.TextContent(type="text", text=text)]


def _run(name: str, arguments: dict, fn) -> list:
    """Run a handler body with the Console's errors turned into answers."""
    logger.debug("%s: %s", name, ScrubbedArgs(arguments))
    try:
        return fn(get_console_client(), dict(arguments or {}))
    except ConsoleNotFound as e:
        return _error(str(e), kind="not_found")
    except ConsoleConflict as e:
        return _error(str(e), kind="conflict")
    except ConsoleError as e:
        return _error(str(e), kind="console_error", status=e.status)
    except ValueError as e:
        return _error(str(e))
    except Exception as e:
        msg = f"Failed in Console API: {describe_error(e)}"
        logger.error(msg, exc_info=True)
        return _error(msg)


def _parse_ts(value) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _days_since(value, now: datetime) -> int | None:
    parsed = _parse_ts(value)
    return None if parsed is None else max(0, (now - parsed).days)


def _int(value, default=None):
    """The Console sends some numbers as strings ("7776000")."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _grants(raw) -> list[dict]:
    """roles_and_scopes as the Console returns it -> [{role_id, scope}]."""
    out = []
    for grant in raw or []:
        if not isinstance(grant, dict):
            continue
        role = grant.get("role") or {}
        out.append({"role_id": role.get("id") if isinstance(role, dict) else role,
                    "scope": [{"type": s.get("type"), "value": s.get("value")}
                              for s in (grant.get("scope") or []) if isinstance(s, dict)]})
    return out


def _grants_to_api(raw) -> list[dict]:
    """[{role_id, scope: [{type, value}]}] from the caller -> the API shape.
    Scope is always a list, so an unscoped grant serialises as "scope": []."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("roles_and_scopes must be a list of {role_id, scope}")
    out = []
    for grant in raw:
        if isinstance(grant, str):
            grant = {"role_id": grant}
        if not isinstance(grant, dict) or not grant.get("role_id"):
            raise ValueError(f"each grant needs a role_id, got {grant!r}")
        scope = grant.get("scope") or []
        if not isinstance(scope, list):
            raise ValueError("scope must be a list of {type, value}")
        for s in scope:
            if not isinstance(s, dict) or not s.get("type") or not s.get("value"):
                raise ValueError(f"each scope entry needs type and value, got {s!r}")
        out.append({"role": {"id": grant["role_id"]},
                    "scope": [{"type": s["type"], "value": s["value"]} for s in scope]})
    return out


def _has_role(grants: list[dict], role_id: str) -> bool:
    return any(g.get("role_id") == role_id for g in grants)


def _by(obj, *keys):
    for k in keys:
        obj = obj.get(k) if isinstance(obj, dict) else None
    return obj


# ---------------------------------------------------------------------------
# rows
# ---------------------------------------------------------------------------

def _user_row(u: dict, now: datetime) -> dict:
    grants = _grants(u.get("roles_and_scopes"))
    return {
        "id": u.get("id"),
        "email": u.get("email"),
        "display_name": u.get("display_name") or f"{u.get('first_name', '')} {u.get('last_name', '')}".strip(),
        "type": u.get("type"),
        "locked": bool(u.get("locked")),
        "deleted": bool(u.get("deleted")),
        "managed": u.get("managed"),
        "created_at": u.get("created_at"),
        "last_active_time": u.get("last_active_time") or None,
        "days_since_active": _days_since(u.get("last_active_time"), now),
        "roles": sorted({g["role_id"] for g in grants if g.get("role_id")}),
        "scoped_roles": sum(1 for g in grants if g.get("scope")),
        "roles_and_scopes": grants,
        "access_restriction": _by(u, "access_restriction", "name") or _by(u, "access_restriction", "id"),
        "effective_group": _by(u, "effective_group", "name") or u.get("effective_group") or None,
    }


def _key_row(k: dict, now: datetime, max_lifetime: int | None = None) -> dict:
    created = _parse_ts(k.get("created_at"))
    lifetime = _int(k.get("expires_in_seconds"), -1)
    expires_at = None
    if created is not None and lifetime is not None and lifetime >= 0:
        expires_at = created + timedelta(seconds=lifetime)
    if lifetime is not None and lifetime < 0:
        status = "no_expiry"
    elif k.get("expired") or (expires_at is not None and expires_at < now):
        status = "expired"
    elif expires_at is not None:
        status = f"expires_in_{max(0, (expires_at - now).days)}_days"
    else:
        status = "unknown"
    age = _days_since(k.get("created_at"), now)
    row = {
        "key_id": k.get("key_id"),
        "name": k.get("name"),
        "account_type": k.get("account_type") or ("service_account" if k.get("service_account_id") else "user"),
        "user_id": k.get("user_id") or None,
        "service_account_id": k.get("service_account_id") or None,
        "created_at": k.get("created_at"),
        "created_by": _by(k, "created_by", "email") or _by(k, "created_by", "name"),
        "age_days": age,
        "last_login_time": k.get("last_login_time") or None,
        "never_used": not k.get("last_login_time"),
        "expires_in_seconds": lifetime,
        "expires_at": expires_at.strftime("%Y-%m-%dT%H:%M:%SZ") if expires_at else None,
        "status": status,
        "state": k.get("state"),
    }
    if max_lifetime and age is not None:
        row["older_than_policy"] = age * 86400 > max_lifetime
    return row


def _service_account_row(sa: dict, now: datetime) -> dict:
    grants = _grants(sa.get("roles_and_scopes"))
    keys = [_key_row({**k, "account_type": "service_account", "service_account_id": sa.get("id")}, now)
            for k in (sa.get("api_keys") or []) if isinstance(k, dict)]
    return {
        "id": sa.get("id"),
        "name": sa.get("name"),
        "description": sa.get("description") or None,
        "roles": sorted({g["role_id"] for g in grants if g.get("role_id")}),
        "roles_and_scopes": grants,
        "access_restriction": _by(sa, "access_restriction", "name") or _by(sa, "access_restriction", "id"),
        "api_keys": keys,
        "created_by": _by(sa, "created_by", "email") or _by(sa, "created_by", "name"),
    }


def _group_row(g: dict) -> dict:
    grants = _grants(g.get("roles_and_scopes"))
    return {"id": g.get("id"), "name": g.get("name"), "claim": g.get("claim"),
            "roles": sorted({x["role_id"] for x in grants if x.get("role_id")}),
            "roles_and_scopes": grants}


def _restriction_row(r: dict) -> dict:
    return {"id": r.get("id"), "name": r.get("name"), "description": r.get("description") or None,
            "ips": r.get("ips") or [], "enforcement_exclusions": r.get("enforcement_exclusions") or [],
            "created_at": r.get("created_at"), "updated_at": r.get("updated_at")}


# ---------------------------------------------------------------------------
# reads
# ---------------------------------------------------------------------------

def _list(client, path: str, key: str, params: dict | None = None) -> list:
    body = client.get(path, params=params)
    if isinstance(body, list):
        return body
    items = body.get(key) if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("items")
    return items or []


def handle_console_get_users(ctx, arguments: dict) -> list:
    def body(client, args):
        now = datetime.now(timezone.utc)
        params = {"email": args["email"]} if args.get("email") else None
        rows = [_user_row(u, now) for u in _list(client, "/users", "users", params)]
        if args.get("role_id"):
            rows = [r for r in rows if args["role_id"] in r["roles"]]
        if args.get("type"):
            rows = [r for r in rows if r["type"] == args["type"]]
        if not args.get("include_grants", True):
            for r in rows:
                r.pop("roles_and_scopes", None)
        rows.sort(key=lambda r: (r["email"] or ""))
        return _fit({"console": client.host, "total": len(rows),
                     "owners": sorted(r["email"] for r in rows if "owner" in r["roles"]),
                     "users": rows}, "users")
    return _run("console-get-users", arguments, body)


def handle_console_get_roles(ctx, arguments: dict) -> list:
    def body(client, args):
        roles = _list(client, "/roles", "roles")
        out = []
        for r in roles:
            rid = r.get("id") if isinstance(r, dict) else r
            row = {"id": rid}
            if args.get("detail", True) and rid:
                try:
                    row.update({k: v for k, v in client.get(f"/roles/{rid}").items() if k != "id"})
                except ConsoleError as e:
                    row["detail_error"] = str(e)
            out.append(row)
        return _text({"console": client.host, "total": len(out), "roles": out,
                      "note": "role ids are what roles_and_scopes.role_id takes; a role whose scope is "
                              "unscoped takes no scope entries"})
    return _run("console-get-roles", arguments, body)


def handle_console_get_service_accounts(ctx, arguments: dict) -> list:
    def body(client, args):
        now = datetime.now(timezone.utc)
        rows = [_service_account_row(sa, now) for sa in _list(client, "/service_accounts", "service_accounts")]
        if args.get("name"):
            rows = [r for r in rows if (r["name"] or "").lower() == str(args["name"]).lower()]
        return _fit({"console": client.host, "total": len(rows), "service_accounts": rows}, "service_accounts")
    return _run("console-get-service-accounts", arguments, body)


def handle_console_get_api_keys(ctx, arguments: dict) -> list:
    def body(client, args):
        now = datetime.now(timezone.utc)
        max_lifetime = None
        try:
            max_lifetime = _int(client.get(SETTINGS_PATHS["api_keys"]).get("max_expiration_in_seconds"))
        except ConsoleError:
            pass
        kinds = [args["type"]] if args.get("type") else ["user", "service_account"]
        rows = []
        for kind in kinds:
            params = {"type": kind, "max_results": int(args.get("max_results", 1000))}
            rows.extend(_key_row(k, now, max_lifetime) for k in _list(client, "/api_keys", "api_keys", params))
        seen = set()
        rows = [r for r in rows if not (r["key_id"] in seen or seen.add(r["key_id"]))]
        if not args.get("include_expired", True):
            rows = [r for r in rows if r["status"] != "expired"]
        rows.sort(key=lambda r: (r["account_type"] or "", -(r["age_days"] or 0)))
        summary = {
            "no_expiry": sum(1 for r in rows if r["status"] == "no_expiry"),
            "expired": sum(1 for r in rows if r["status"] == "expired"),
            "never_used": sum(1 for r in rows if r["never_used"]),
            "older_than_policy": sum(1 for r in rows if r.get("older_than_policy")),
            "policy_max_lifetime_seconds": max_lifetime,
        }
        return _fit({"console": client.host, "total": len(rows), "summary": summary, "api_keys": rows}, "api_keys")
    return _run("console-get-api-keys", arguments, body)


def handle_console_get_external_groups(ctx, arguments: dict) -> list:
    def body(client, args):
        rows = [_group_row(g) for g in _list(client, "/external_groups", "external_groups")]
        return _fit({"console": client.host, "total": len(rows), "external_groups": rows}, "external_groups")
    return _run("console-get-external-groups", arguments, body)


def handle_console_get_access_restrictions(ctx, arguments: dict) -> list:
    def body(client, args):
        rows = [_restriction_row(r) for r in _list(client, "/access_restrictions", "access_restrictions")]
        return _fit({"console": client.host, "total": len(rows), "access_restrictions": rows},
                    "access_restrictions")
    return _run("console-get-access-restrictions", arguments, body)


def _read_settings(client, which: list[str]) -> tuple[dict, list[str]]:
    out, problems = {}, []
    for name in which:
        path = SETTINGS_PATHS.get(name)
        if not path:
            problems.append(f"unknown settings section {name!r}; choose from {sorted(SETTINGS_PATHS)}")
            continue
        try:
            data = client.get(path)
            if name == "saml" and isinstance(data, dict) and data.get("idp_cert"):
                data["idp_cert"] = f"<{len(data['idp_cert'])} chars>"
            out[name] = data
        except ConsoleError as e:
            problems.append(f"{name}: {e}")
    return out, problems


def handle_console_get_settings(ctx, arguments: dict) -> list:
    def body(client, args):
        which = args.get("sections") or list(SETTINGS_PATHS)
        settings, problems = _read_settings(client, list(which))
        payload = {"console": client.host, "settings": settings}
        if problems:
            payload["problems"] = problems
        return _text(payload)
    return _run("console-get-settings", arguments, body)


# ---------------------------------------------------------------------------
# access review
# ---------------------------------------------------------------------------

def _finding(fid: str, severity: str, title: str, evidence) -> dict:
    return {"id": fid, "severity": severity, "title": title, "evidence": evidence}


def review_findings(users: list[dict], accounts: list[dict], keys: list[dict], groups: list[dict],
                    restrictions: list[dict], settings: dict, *, inactive_days: int = INACTIVE_DAYS,
                    unused_key_days: int = UNUSED_KEY_DAYS) -> list[dict]:
    """The findings of an access review, from rows the reads produced. Pure."""
    f: list[dict] = []
    owners = [u["email"] for u in users if "owner" in u["roles"]]
    owner_accounts = [a["name"] for a in accounts if "owner" in a["roles"]]
    owner_groups = [g["name"] for g in groups if "owner" in g["roles"]]
    f.append(_finding("owners", "warning" if len(owners) + len(owner_accounts) > MAX_OWNERS_BEFORE_WARNING
                      or owner_accounts else "info",
                      "Who holds Owner", {"users": owners, "service_accounts": owner_accounts,
                                          "external_groups": owner_groups}))
    inactive = [u["email"] for u in users if not u["locked"] and not u["deleted"]
                and (u["days_since_active"] is None or u["days_since_active"] > inactive_days)]
    if inactive:
        f.append(_finding("inactive_users", "medium",
                          f"Users not active in {inactive_days} days (or never)", inactive))
    locked = [u["email"] for u in users if u["locked"]]
    if locked:
        f.append(_finding("locked_users", "info", "Locked users", locked))

    auth = settings.get("authentication") or {}
    pw = settings.get("password_policy") or {}
    sso_on = bool(auth.get("saml") or auth.get("oidc"))
    if auth.get("passwords", True) and pw and not pw.get("mfa_required"):
        f.append(_finding("mfa_not_required", "high", "Password sign-in without mandatory MFA",
                          {"passwords": auth.get("passwords"), "mfa_required": pw.get("mfa_required")}))
    if auth and not sso_on:
        f.append(_finding("sso_off", "medium", "Neither SAML nor OIDC is enabled; passwords only",
                          {"saml": auth.get("saml"), "oidc": auth.get("oidc")}))
    if sso_on:
        local = [u["email"] for u in users if u["type"] == "local" and not u["deleted"]]
        if local:
            f.append(_finding("local_users_with_sso", "low", "Local (password) users while SSO is enabled",
                              local))
    if auth and auth.get("passkeys") is False:
        f.append(_finding("passkeys_off", "low", "Passkeys are disabled", auth))
    if pw and _int(pw.get("max_age_days"), 0) == 0:
        f.append(_finding("passwords_never_expire", "low", "Passwords never expire",
                          {"max_age_days": pw.get("max_age_days")}))

    no_expiry = [k for k in keys if k["status"] == "no_expiry"]
    if no_expiry:
        f.append(_finding("keys_without_expiry", "medium", "API keys that never expire",
                          [{"name": k["name"], "key_id": k["key_id"], "account_type": k["account_type"],
                            "age_days": k["age_days"], "created_by": k["created_by"]} for k in no_expiry]))
    unused = [k for k in keys if k["never_used"] and (k["age_days"] or 0) > unused_key_days
              and k["status"] != "expired"]
    if unused:
        f.append(_finding("keys_never_used", "medium",
                          f"API keys older than {unused_key_days} days that were never used",
                          [{"name": k["name"], "key_id": k["key_id"], "age_days": k["age_days"]} for k in unused]))
    over = [k for k in keys if k.get("older_than_policy")]
    if over:
        f.append(_finding("keys_older_than_policy", "medium",
                          "API keys older than the tenant's maximum key lifetime",
                          [{"name": k["name"], "key_id": k["key_id"], "age_days": k["age_days"]} for k in over]))
    expired = [k["key_id"] for k in keys if k["status"] == "expired"]
    if expired:
        f.append(_finding("expired_keys_retained", "info", "Expired API keys still listed", expired))

    unrestricted = [a["name"] for a in accounts if not a["access_restriction"]]
    if unrestricted:
        f.append(_finding("service_accounts_unrestricted", "low",
                          "Service accounts without an access restriction (any source IP may use their keys)",
                          unrestricted))
    if not restrictions:
        f.append(_finding("no_access_restrictions", "info", "No access restrictions are defined", []))
    proxies = (settings.get("trusted_proxy_ips") or {}).get("trusted_proxy_ips")
    if proxies:
        f.append(_finding("trusted_proxies", "info", "Trusted proxy IPs (the Console trusts their X-Forwarded-For)",
                          proxies))
    return f


def handle_console_access_review(ctx, arguments: dict) -> list:
    def body(client, args):
        now = datetime.now(timezone.utc)
        users = [_user_row(u, now) for u in _list(client, "/users", "users")]
        accounts = [_service_account_row(a, now) for a in _list(client, "/service_accounts", "service_accounts")]
        groups = [_group_row(g) for g in _list(client, "/external_groups", "external_groups")]
        restrictions = [_restriction_row(r) for r in _list(client, "/access_restrictions", "access_restrictions")]
        settings, problems = _read_settings(client, list(SETTINGS_PATHS))
        max_lifetime = _int((settings.get("api_keys") or {}).get("max_expiration_in_seconds"))
        keys = []
        for kind in ("user", "service_account"):
            try:
                keys.extend(_key_row(k, now, max_lifetime)
                            for k in _list(client, "/api_keys", "api_keys", {"type": kind, "max_results": 1000}))
            except ConsoleError as e:
                problems.append(f"api_keys type={kind}: {e}")
        seen = set()
        keys = [k for k in keys if not (k["key_id"] in seen or seen.add(k["key_id"]))]
        findings = review_findings(users, accounts, keys, groups, restrictions, settings,
                                   inactive_days=int(args.get("inactive_days", INACTIVE_DAYS)),
                                   unused_key_days=int(args.get("unused_key_days", UNUSED_KEY_DAYS)))
        order = {"high": 0, "medium": 1, "low": 2, "warning": 1, "info": 3}
        findings.sort(key=lambda x: order.get(x["severity"], 9))
        payload = {
            "console": client.host,
            "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "totals": {"users": len(users), "service_accounts": len(accounts), "api_keys": len(keys),
                       "external_groups": len(groups), "access_restrictions": len(restrictions),
                       "owners": sum(1 for u in users if "owner" in u["roles"])},
            "findings": findings,
            "by_severity": {s: sum(1 for x in findings if x["severity"] == s) for s in order},
            "users": [{k: v for k, v in u.items() if k != "roles_and_scopes"} for u in users],
            "service_accounts": [{k: v for k, v in a.items() if k != "roles_and_scopes"} for a in accounts],
            "settings": settings,
        }
        if problems:
            payload["problems"] = problems
        return _fit(payload, "users")
    return _run("console-access-review", arguments, body)


# ---------------------------------------------------------------------------
# writes
# ---------------------------------------------------------------------------

def _require(args: dict, *names: str) -> None:
    missing = [n for n in names if not args.get(n)]
    if missing:
        raise ValueError(f"missing required argument(s): {', '.join(missing)}")


def _conflict(client, e: ConsoleConflict, path: str, key: str, field: str, value: str) -> list:
    """A 409 answered with the existing object, so the caller can decide."""
    existing = next((o for o in _list(client, path, key)
                     if str(o.get(field, "")).lower() == str(value).lower()), None)
    return _error(f"{key[:-1].replace('_', ' ')} with {field} {value!r} exists already; not changed",
                  kind="conflict", existing_id=existing.get("id") if existing else None,
                  detail=e.detail)


def handle_console_create_user(ctx, arguments: dict) -> list:
    def body(client, args):
        _require(args, "email", "first_name", "last_name")
        payload = {"email": args["email"], "first_name": args["first_name"], "last_name": args["last_name"]}
        if args.get("type"):
            if args["type"] not in ("local", "external"):
                raise ValueError("type must be local or external")
            payload["type"] = args["type"]
        if args.get("roles_and_scopes") is not None:
            payload["roles_and_scopes"] = _grants_to_api(args["roles_and_scopes"])
        if args.get("access_restriction_id"):
            payload["access_restriction"] = {"id": args["access_restriction_id"]}
        try:
            created = client.post("/users", payload)
        except ConsoleConflict as e:
            return _conflict(client, e, "/users", "users", "email", args["email"])
        return _text({"created": _user_row(created, datetime.now(timezone.utc))})
    return _run("console-create-user", arguments, body)


def handle_console_update_user(ctx, arguments: dict) -> list:
    def body(client, args):
        _require(args, "user_id")
        uid = args["user_id"]
        payload: dict = {}
        for k in ("first_name", "last_name"):
            if args.get(k) is not None:
                payload[k] = args[k]
        if args.get("locked") is not None:
            payload["locked"] = bool(args["locked"])
        if "access_restriction_id" in args:
            # "" clears the restriction; the Console takes an empty object for that.
            payload["access_restriction"] = {"id": args["access_restriction_id"]} if args["access_restriction_id"] else {}
        if args.get("roles_and_scopes") is not None:
            # Only the update request wraps the grants in items; reads return the plain array.
            payload["roles_and_scopes"] = {"items": _grants_to_api(args["roles_and_scopes"])}
        changed = []
        if args.get("type"):
            if args["type"] not in ("local", "external"):
                raise ValueError("type must be local or external")
            client.put(f"/users/{uid}/type", {"type": args["type"]})
            changed.append("type")
        if payload:
            client.put(f"/users/{uid}", payload)
            changed.extend(payload)
        if not changed:
            raise ValueError("nothing to update: give first_name, last_name, locked, type, "
                             "access_restriction_id or roles_and_scopes")
        user = client.get(f"/users/{uid}")
        return _text({"updated": changed, "user": _user_row(user, datetime.now(timezone.utc))})
    return _run("console-update-user", arguments, body)


def handle_console_delete_user(ctx, arguments: dict) -> list:
    def body(client, args):
        _require(args, "user_id")
        client.delete(f"/users/{args['user_id']}")
        return _text({"deleted": args["user_id"]})
    return _run("console-delete-user", arguments, body)


def handle_console_create_service_account(ctx, arguments: dict) -> list:
    def body(client, args):
        _require(args, "name")
        grants = _grants_to_api(args.get("roles_and_scopes"))
        if not grants:
            raise ValueError("a service account needs at least one role in roles_and_scopes")
        payload: dict = {"name": args["name"], "roles_and_scopes": grants}
        if args.get("description") is not None:
            payload["description"] = args["description"]
        if args.get("expires_in_seconds") is not None:
            payload["expires_in_seconds"] = int(args["expires_in_seconds"])
        if args.get("access_restriction_id"):
            payload["access_restriction"] = {"id": args["access_restriction_id"]}
        try:
            created = client.post("/service_accounts", payload)
        except ConsoleConflict as e:
            return _conflict(client, e, "/service_accounts", "service_accounts", "name", args["name"])
        return _text({"created": created,
                      "secret_note": "the key's secret is returned once, here, and never again; store it now"})
    return _run("console-create-service-account", arguments, body)


def handle_console_rotate_service_account_key(ctx, arguments: dict) -> list:
    def body(client, args):
        _require(args, "service_account_id")
        sid = args["service_account_id"]
        before = client.get(f"/service_accounts/{sid}")
        old_ids = [k.get("key_id") for k in (before.get("api_keys") or []) if isinstance(k, dict) and k.get("key_id")]
        payload: dict = {"service_account_id": sid}
        if args.get("expires_in_seconds") is not None:
            payload["expires_in_seconds"] = int(args["expires_in_seconds"])
        created = client.post(f"/service_accounts/{sid}/api_keys", payload)
        new_id = created.get("key_id")
        removed = []
        if args.get("delete_old", False) and old_ids:
            to_remove = [k for k in old_ids if k != new_id]
            if to_remove:
                client.delete(f"/service_accounts/{sid}/api_keys", params={"key_ids": ",".join(to_remove)})
                removed = to_remove
        return _text({"service_account_id": sid, "new_key": created, "removed_keys": removed,
                      "kept_keys": [k for k in old_ids if k not in removed and k != new_id],
                      "secret_note": "the new key's secret is returned once, here, and never again"})
    return _run("console-rotate-service-account-key", arguments, body)


def handle_console_delete_service_account(ctx, arguments: dict) -> list:
    def body(client, args):
        _require(args, "service_account_id")
        client.delete(f"/service_accounts/{args['service_account_id']}")
        return _text({"deleted": args["service_account_id"]})
    return _run("console-delete-service-account", arguments, body)


def handle_console_create_access_restriction(ctx, arguments: dict) -> list:
    def body(client, args):
        _require(args, "name", "ips")
        if not isinstance(args["ips"], list) or not args["ips"]:
            raise ValueError("ips must be a non-empty list of addresses or CIDRs")
        payload = {"name": args["name"], "description": args.get("description") or "",
                   "ips": list(args["ips"]), "enforcement_exclusions": list(args.get("enforcement_exclusions") or [])}
        try:
            created = client.post("/access_restrictions", payload)
        except ConsoleConflict as e:
            return _conflict(client, e, "/access_restrictions", "access_restrictions", "name", args["name"])
        return _text({"created": _restriction_row(created)})
    return _run("console-create-access-restriction", arguments, body)


def handle_console_delete_access_restriction(ctx, arguments: dict) -> list:
    def body(client, args):
        _require(args, "access_restriction_id")
        client.delete(f"/access_restrictions/{args['access_restriction_id']}")
        return _text({"deleted": args["access_restriction_id"]})
    return _run("console-delete-access-restriction", arguments, body)


def handle_console_create_external_group(ctx, arguments: dict) -> list:
    def body(client, args):
        _require(args, "name", "claim")
        payload = {"name": args["name"], "claim": args["claim"],
                   "roles_and_scopes": _grants_to_api(args.get("roles_and_scopes"))}
        try:
            created = client.post("/external_groups", payload)
        except ConsoleConflict as e:
            return _conflict(client, e, "/external_groups", "external_groups", "claim", args["claim"])
        return _text({"created": _group_row(created)})
    return _run("console-create-external-group", arguments, body)


def handle_console_delete_external_group(ctx, arguments: dict) -> list:
    def body(client, args):
        _require(args, "external_group_id")
        client.delete(f"/external_groups/{args['external_group_id']}")
        return _text({"deleted": args["external_group_id"]})
    return _run("console-delete-external-group", arguments, body)
