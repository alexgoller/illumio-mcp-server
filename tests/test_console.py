"""The Illumio Console feature: present only when configured, read and
written through /api/public/v3 with the PCE API key.

A fake Console serves the shapes measured on se13.illumio.ai on 2026-12-04
(users, roles, service accounts, api_keys, settings). No real tenant is
needed; tests/test_console_live.py runs the same tools against one when
CONSOLE_HOST is set.
"""
import asyncio
import base64
import json
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from illumio_mcp import console_client, features
from illumio_mcp.context import ToolContext
from illumio_mcp.tools import TOOL_REGISTRY, visible_tools
from illumio_mcp.tools import console as tool
from illumio_mcp.tools.console_defs import console_tool_definitions

CONSOLE_NAMES = {t.name for t in console_tool_definitions()}
READS = {n for n in CONSOLE_NAMES if "-get-" in n or n == "console-access-review"}
CTX = ToolContext(pce=None, is_stdio=True)
# Ages are measured against the real clock by the handlers, so the fake's
# timestamps are relative to now, five minutes past a whole day so that
# "84 days ago" still reads as 84 when the handler runs a moment later.
NOW = datetime.now(timezone.utc).replace(microsecond=0)


def _ago(days=0, hours=0):
    return _iso(NOW - timedelta(days=days, hours=hours, minutes=5))


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


# =========================================================================
# the fake Console
# =========================================================================

class FakeConsole:
    def __init__(self):
        self.requests = []
        self.users = {
            "u-ada": {"id": "u-ada", "email": "ada@example.com", "first_name": "Ada", "last_name": "L",
                      "display_name": "Ada L", "type": "local", "locked": False, "deleted": False,
                      "managed": False, "created_at": _ago(400),
                      "last_active_time": _ago(2),
                      "roles_and_scopes": [{"role": {"id": "owner"}, "scope": []}]},
            "u-bob": {"id": "u-bob", "email": "bob@example.com", "first_name": "Bob", "last_name": "B",
                      "display_name": "Bob B", "type": "local", "locked": False, "deleted": False,
                      "managed": False, "created_at": _ago(200),
                      "last_active_time": "",
                      "roles_and_scopes": [{"role": {"id": "ruleset_manager"},
                                            "scope": [{"type": "label", "value": "lbl-1"}]}]},
        }
        self.roles = {"owner": {"id": "owner", "system": True, "scope": "unscoped"},
                      "viewer": {"id": "viewer", "system": True, "scope": "unscoped"},
                      "ruleset_manager": {"id": "ruleset_manager", "system": True, "scope": "scoped"}}
        self.accounts = {
            "sa-ci": {"id": "sa-ci", "name": "ci", "description": "", "roles_and_scopes": [{"role": {"id": "viewer"}, "scope": []}],
                      "api_keys": [{"key_id": "k-ci-1", "auth_username": "api_ci1", "state": "active",
                                    "created_at": _ago(100), "expires_in_seconds": -1}]}}
        self.groups = {}
        self.restrictions = {}
        self.user_keys = [
            {"account_type": "user", "user_id": "u-ada", "service_account_id": "", "name": "Terraform testing",
             "description": "", "key_id": "k-ada-1", "created_at": _ago(84),
             "auth_username": "api_x", "last_login_time": "", "expires_in_seconds": -1, "expired": False,
             "created_by": {"id": "u-ada", "name": "Ada L", "type": "user", "email": "ada@example.com"}},
            {"account_type": "user", "user_id": "u-ada", "service_account_id": "", "name": "laptop",
             "description": "", "key_id": "k-ada-2", "created_at": _ago(10),
             "auth_username": "api_y", "last_login_time": _ago(hours=1),
             "expires_in_seconds": 7776000, "expired": False, "created_by": {"email": "ada@example.com"}},
            {"account_type": "user", "user_id": "u-bob", "service_account_id": "", "name": "old",
             "description": "", "key_id": "k-bob-1", "created_at": _ago(120),
             "auth_username": "api_z", "last_login_time": _ago(100),
             "expires_in_seconds": 7776000, "expired": True, "created_by": {"email": "bob@example.com"}},
        ]
        self.settings = {
            "/settings/api_keys": {"max_expiration_in_seconds": "7776000", "expired_retention_in_seconds": "7776000"},
            "/settings/session": {"access_token_expiry": 570, "refresh_token_expiry": 1200},
            "/settings/authentication": {"oidc": False, "passkeys": True, "saml": False, "passwords": True},
            "/settings/authentication/password": {"min_length": 12, "max_age_days": 120, "history_count": 6,
                                                  "mfa_required": True, "limits": {}},
            "/settings/authentication/saml": {"idp_cert": "X" * 1200, "enabled": False},
            "/settings/authentication/oidc": {"client_id": "", "enabled": False, "client_secret_active": False},
            "/settings/authentication/passkey": {"enabled": True},
            "/settings/trusted_proxy_ips": {"trusted_proxy_ips": [], "max_trusted_proxy_ips_per_tenant": "100"},
        }
        self.seq = 0

    def next_id(self, prefix):
        self.seq += 1
        return f"{prefix}-{self.seq}"


def _handler(fake: FakeConsole):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # quiet
            pass

        def _send(self, code, body=None):
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            if body is not None:
                self.wfile.write(json.dumps(body).encode())

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or b"{}") if n else {}

        def do_GET(self): self._route("GET")
        def do_POST(self): self._route("POST")
        def do_PUT(self): self._route("PUT")
        def do_DELETE(self): self._route("DELETE")

        def _route(self, method):
            url = urlparse(self.path)
            body = self._body()
            fake.requests.append({"method": method, "path": url.path, "query": parse_qs(url.query),
                                  "auth": self.headers.get("Authorization"), "body": body})
            if not url.path.startswith("/api/public/v3/"):
                return self._send(404, {"error": "not found"})
            parts = url.path[len("/api/public/v3/"):].strip("/").split("/")
            q = parse_qs(url.query)
            head = parts[0]
            if head == "settings":
                return self._send(200, fake.settings.get(url.path[len("/api/public/v3"):], {}))
            if head == "roles":
                if len(parts) == 1:
                    return self._send(200, {"roles": [{"id": r} for r in fake.roles]})
                return self._send(200, fake.roles[parts[1]]) if parts[1] in fake.roles else self._send(404)
            if head == "api_keys":
                kind = q.get("type", ["user"])[0]
                keys = fake.user_keys if kind == "user" else [
                    {**k, "account_type": "service_account", "service_account_id": sa["id"], "user_id": "",
                     "name": sa["name"], "last_login_time": "", "expired": False}
                    for sa in fake.accounts.values() for k in sa["api_keys"]]
                return self._send(200, {"api_keys": keys})
            if head == "users":
                return self._users(method, parts, q, body)
            if head == "service_accounts":
                return self._accounts(method, parts, q, body)
            if head in ("external_groups", "access_restrictions"):
                store = fake.groups if head == "external_groups" else fake.restrictions
                unique = "claim" if head == "external_groups" else "name"
                return self._collection(method, parts, body, store, head, unique)
            self._send(404, {"error": "no such path"})

        def _users(self, method, parts, q, body):
            if len(parts) == 1 and method == "GET":
                email = q.get("email", [None])[0]
                users = [u for u in fake.users.values() if not email or u["email"].lower() == email.lower()]
                return self._send(200, {"users": users})
            if len(parts) == 1 and method == "POST":
                if any(u["email"].lower() == body["email"].lower() for u in fake.users.values()):
                    return self._send(409, {"error": "A user with this email already exists"})
                uid = fake.next_id("user")
                u = {"id": uid, "email": body["email"], "first_name": body["first_name"], "last_name": body["last_name"],
                     "display_name": f"{body['first_name']} {body['last_name']}", "type": body.get("type", "local"),
                     "locked": False, "deleted": False, "managed": False, "created_at": _iso(NOW),
                     "roles_and_scopes": body.get("roles_and_scopes", [])}
                if body.get("access_restriction", {}).get("id"):
                    u["access_restriction"] = {"id": body["access_restriction"]["id"], "name": "restriction"}
                fake.users[uid] = u
                return self._send(201, u)
            u = fake.users.get(parts[1])
            if u is None:
                return self._send(404, {"error": "no such user"})
            if len(parts) == 3 and parts[2] == "type" and method == "PUT":
                u["type"] = body["type"]; return self._send(200)
            if len(parts) == 2 and method == "GET":
                return self._send(200, u)
            if len(parts) == 2 and method == "PUT":
                if not body:
                    return self._send(400, {"error": "no fields to update"})
                for k in ("first_name", "last_name", "locked"):
                    if k in body: u[k] = body[k]
                if "access_restriction" in body:
                    if body["access_restriction"].get("id"):
                        u["access_restriction"] = {"id": body["access_restriction"]["id"], "name": "restriction"}
                    else:
                        u.pop("access_restriction", None)
                if "roles_and_scopes" in body:
                    items = body["roles_and_scopes"].get("items") if isinstance(body["roles_and_scopes"], dict) else None
                    if items is None:
                        return self._send(400, {"error": "roles_and_scopes must carry items"})
                    u["roles_and_scopes"] = items
                return self._send(200, u)
            if len(parts) == 2 and method == "DELETE":
                del fake.users[parts[1]]; return self._send(200, {"deleted": True})
            self._send(405)

        def _accounts(self, method, parts, q, body):
            if len(parts) == 3 and parts[2] == "api_keys":
                sa = fake.accounts.get(parts[1])
                if sa is None: return self._send(404)
                if method == "POST":
                    kid = fake.next_id("key")
                    key = {"key_id": kid, "auth_username": "api_" + kid, "state": "active", "created_at": _iso(NOW),
                           "expires_in_seconds": body.get("expires_in_seconds", 7776000)}
                    sa["api_keys"].append(key)
                    return self._send(201, {**key, "service_account_id": sa["id"], "secret": "s3cr3t-" + kid})
                if method == "DELETE":
                    ids = set(q.get("key_ids", [""])[0].split(","))
                    sa["api_keys"] = [k for k in sa["api_keys"] if k["key_id"] not in ids]
                    return self._send(200, {"deleted": sorted(ids)})
            if len(parts) == 1 and method == "GET":
                return self._send(200, {"service_accounts": list(fake.accounts.values())})
            if len(parts) == 1 and method == "POST":
                if any(a["name"].lower() == body["name"].lower() for a in fake.accounts.values()):
                    return self._send(409, {"error": "name already in use"})
                if not body.get("roles_and_scopes"):
                    return self._send(400, {"error": "at least one role is required"})
                sid = fake.next_id("sa")
                sa = {"id": sid, "name": body["name"], "description": body.get("description", ""),
                      "roles_and_scopes": body["roles_and_scopes"],
                      "api_keys": [{"key_id": "key-" + sid, "auth_username": "api_" + sid, "state": "active",
                                    "created_at": _iso(NOW), "expires_in_seconds": body.get("expires_in_seconds", 7776000)}]}
                fake.accounts[sid] = sa
                return self._send(201, {"id": sid, "name": sa["name"], "key_id": "key-" + sid,
                                        "auth_username": "api_" + sid, "secret": "s3cr3t-" + sid})
            sa = fake.accounts.get(parts[1])
            if sa is None: return self._send(404, {"error": "no such service account"})
            if method == "GET": return self._send(200, sa)
            if method == "DELETE":
                del fake.accounts[parts[1]]; return self._send(200, {"deleted": True})
            self._send(405)

        def _collection(self, method, parts, body, store, key, unique):
            if len(parts) == 1 and method == "GET":
                return self._send(200, {key: list(store.values())})
            if len(parts) == 1 and method == "POST":
                if any(str(o.get(unique, "")).lower() == str(body.get(unique, "")).lower() for o in store.values()):
                    return self._send(409, {"error": f"{unique} already in use"})
                if key == "access_restrictions" and not body.get("ips"):
                    return self._send(400, {"error": "at least one ip is required"})
                oid = fake.next_id(key[:2])
                o = {"id": oid, **body}
                o.setdefault("roles_and_scopes", [])
                store[oid] = o
                return self._send(201, o)
            o = store.get(parts[1])
            if o is None: return self._send(404)
            if method == "GET": return self._send(200, o)
            if method == "DELETE":
                del store[parts[1]]; return self._send(200, {"deleted": True})
            self._send(405)
    return H


@pytest.fixture
def console(monkeypatch):
    fake = FakeConsole()
    server = HTTPServer(("127.0.0.1", 0), _handler(fake))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("CONSOLE_HOST", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("API_KEY", "api_test")
    monkeypatch.setenv("API_SECRET", "sekrit")
    monkeypatch.delenv("MCP_HIDE_FEATURES", raising=False)
    console_client.reset_client()
    try:
        yield fake
    finally:
        server.shutdown()
        console_client.reset_client()


@pytest.fixture
def unconfigured(monkeypatch):
    monkeypatch.delenv("CONSOLE_HOST", raising=False)
    monkeypatch.delenv("MCP_HIDE_FEATURES", raising=False)
    console_client.reset_client()


def _call(name, args=None):
    out = TOOL_REGISTRY[name].handler(CTX, args or {})
    return json.loads(out[0].text)


async def _advertised():
    from illumio_mcp import server as srv
    return {x.name for x in await srv.handle_list_tools()}


# =========================================================================
# gating
# =========================================================================

def test_registry_marks_every_console_tool_as_the_feature():
    specs = {n: s for n, s in TOOL_REGISTRY.items() if s.feature == "console"}
    assert set(specs) == CONSOLE_NAMES and len(specs) == 18
    assert all(not s.requires_pce for s in specs.values())
    for n, s in specs.items():
        assert s.mutating == (n not in READS), n
        if s.mutating:
            # Identity and credential writes: admin-only, confirm token required
            # (scan 2026-12, finding 3). The backend key holds Owner.
            assert s.roles == frozenset({"admin"}) and s.requires_confirm, n


def test_unconfigured_feature_is_invisible_everywhere(unconfigured):
    assert not features.feature_enabled("console")
    assert not (CONSOLE_NAMES & set(visible_tools()))
    assert not (CONSOLE_NAMES & asyncio.run(_advertised()))


def test_configured_feature_is_visible_and_advertised(console):
    assert features.feature_enabled("console")
    assert CONSOLE_NAMES <= set(visible_tools())
    assert CONSOLE_NAMES <= asyncio.run(_advertised())


def test_host_alone_is_not_configured(monkeypatch, unconfigured):
    monkeypatch.setenv("CONSOLE_HOST", "https://x.illumio.ai")
    monkeypatch.delenv("API_KEY", raising=False)
    assert not features.feature_enabled("console")


def test_hide_switch_overrides_configuration(console, monkeypatch):
    monkeypatch.setenv("MCP_HIDE_FEATURES", "console")
    assert not features.feature_enabled("console")
    assert not (CONSOLE_NAMES & set(visible_tools()))


def test_docs_generator_never_lists_console_tools():
    import pathlib
    text = (pathlib.Path(__file__).resolve().parents[1] / "docs" / "tools.md").read_text()
    assert "console-" not in text


# =========================================================================
# client
# =========================================================================

def test_client_uses_basic_auth_with_the_pce_key_under_the_v3_prefix(console):
    _call("console-get-roles", {"detail": False})
    req = console.requests[-1]
    assert req["path"] == "/api/public/v3/roles"
    assert req["auth"] == "Basic " + base64.b64encode(b"api_test:sekrit").decode()


def test_client_adds_https_when_the_host_has_no_scheme(monkeypatch):
    monkeypatch.setenv("CONSOLE_HOST", "se13.illumio.ai")
    monkeypatch.setenv("API_KEY", "k"); monkeypatch.setenv("API_SECRET", "s")
    console_client.reset_client()
    assert console_client.ConsoleClient().host == "https://se13.illumio.ai"
    console_client.reset_client()


def test_missing_host_is_a_clear_error(monkeypatch, unconfigured):
    monkeypatch.setenv("API_KEY", "k"); monkeypatch.setenv("API_SECRET", "s")
    with pytest.raises(RuntimeError, match="CONSOLE_HOST"):
        console_client.ConsoleClient()


def test_not_found_and_conflict_are_typed_answers_not_tracebacks(console):
    assert _call("console-delete-user", {"user_id": "nope"})["kind"] == "not_found"
    out = _call("console-create-user", {"email": "ADA@example.com", "first_name": "A", "last_name": "B"})
    assert out["kind"] == "conflict" and out["existing_id"] == "u-ada"
    assert len(console.users) == 2            # nothing adopted, nothing changed


# =========================================================================
# reads
# =========================================================================

def test_users_carry_roles_activity_and_owners(console):
    out = _call("console-get-users")
    assert out["total"] == 2 and out["owners"] == ["ada@example.com"]
    ada, bob = out["users"]
    assert ada["roles"] == ["owner"] and ada["days_since_active"] == 2 and ada["scoped_roles"] == 0
    assert bob["roles"] == ["ruleset_manager"] and bob["days_since_active"] is None and bob["scoped_roles"] == 1
    assert bob["roles_and_scopes"] == [{"role_id": "ruleset_manager", "scope": [{"type": "label", "value": "lbl-1"}]}]


def test_users_filter_by_email_server_side_and_by_role_client_side(console):
    out = _call("console-get-users", {"email": "bob@example.com"})
    assert [u["email"] for u in out["users"]] == ["bob@example.com"]
    assert console.requests[-1]["query"] == {"email": ["bob@example.com"]}
    assert [u["email"] for u in _call("console-get-users", {"role_id": "owner"})["users"]] == ["ada@example.com"]


def test_roles_read_detail_per_role(console):
    out = _call("console-get-roles")
    assert {r["id"]: r.get("scope") for r in out["roles"]} == {
        "owner": "unscoped", "viewer": "unscoped", "ruleset_manager": "scoped"}
    assert sum(1 for r in console.requests if r["path"].startswith("/api/public/v3/roles/")) == 3


def test_api_keys_compute_age_expiry_and_policy_breach(console):
    out = _call("console-get-api-keys")
    by_id = {k["key_id"]: k for k in out["api_keys"]}
    assert by_id["k-ada-1"]["status"] == "no_expiry" and by_id["k-ada-1"]["never_used"] is True
    assert by_id["k-ada-1"]["age_days"] == 84 and by_id["k-ada-1"]["older_than_policy"] is False
    assert by_id["k-ada-2"]["status"] == "expires_in_79_days" and by_id["k-ada-2"]["never_used"] is False
    assert by_id["k-bob-1"]["status"] == "expired" and by_id["k-bob-1"]["older_than_policy"] is True
    assert by_id["k-ci-1"]["account_type"] == "service_account" and by_id["k-ci-1"]["status"] == "no_expiry"
    assert out["summary"] == {"no_expiry": 2, "expired": 1, "never_used": 2, "older_than_policy": 2,
                              "policy_max_lifetime_seconds": 7776000}
    assert "secret" not in json.dumps(out)


def test_api_keys_type_filter_excludes_expired_on_request(console):
    out = _call("console-get-api-keys", {"type": "user", "include_expired": False})
    assert {k["key_id"] for k in out["api_keys"]} == {"k-ada-1", "k-ada-2"}


def test_service_accounts_carry_their_keys_without_secrets(console):
    out = _call("console-get-service-accounts")
    sa = out["service_accounts"][0]
    assert sa["name"] == "ci" and sa["roles"] == ["viewer"]
    assert sa["api_keys"][0]["status"] == "no_expiry" and "secret" not in json.dumps(out)


def test_settings_read_all_sections_and_summarise_the_certificate(console):
    out = _call("console-get-settings")
    assert set(out["settings"]) == set(tool.SETTINGS_PATHS)
    assert out["settings"]["saml"]["idp_cert"] == "<1200 chars>"
    assert out["settings"]["password_policy"]["mfa_required"] is True
    only = _call("console-get-settings", {"sections": ["session", "bogus"]})
    assert set(only["settings"]) == {"session"} and "bogus" in only["problems"][0]


# =========================================================================
# access review
# =========================================================================

def test_access_review_findings_on_the_fake_tenant(console):
    out = _call("console-access-review")
    ids = {f["id"]: f for f in out["findings"]}
    assert ids["owners"]["evidence"]["users"] == ["ada@example.com"] and ids["owners"]["severity"] == "info"
    assert ids["inactive_users"]["evidence"] == ["bob@example.com"]
    assert ids["sso_off"]["severity"] == "medium"
    assert "mfa_not_required" not in ids                      # mfa_required is true
    assert {k["key_id"] for k in ids["keys_without_expiry"]["evidence"]} == {"k-ada-1", "k-ci-1"}
    assert {k["key_id"] for k in ids["keys_never_used"]["evidence"]} == {"k-ada-1", "k-ci-1"}
    assert ids["keys_older_than_policy"]["evidence"][0]["key_id"] == "k-bob-1"
    assert ids["expired_keys_retained"]["evidence"] == ["k-bob-1"]
    assert ids["service_accounts_unrestricted"]["evidence"] == ["ci"]
    assert "no_access_restrictions" in ids
    assert out["totals"] == {"users": 2, "service_accounts": 1, "api_keys": 4, "external_groups": 0,
                             "access_restrictions": 0, "owners": 1}
    assert out["findings"][0]["severity"] in ("high", "medium", "warning")   # sorted by severity


def test_review_flags_mfa_off_and_owner_service_accounts():
    users = [{"email": "a@x", "roles": ["owner"], "locked": False, "deleted": False, "days_since_active": 1, "type": "external"}]
    accounts = [{"name": "bot", "roles": ["owner"], "access_restriction": "office"}]
    settings = {"authentication": {"saml": True, "oidc": False, "passwords": True, "passkeys": False},
                "password_policy": {"mfa_required": False, "max_age_days": 0}}
    f = {x["id"]: x for x in tool.review_findings(users, accounts, [], [], [{"id": "r"}], settings)}
    assert f["owners"]["severity"] == "warning" and f["owners"]["evidence"]["service_accounts"] == ["bot"]
    assert f["mfa_not_required"]["severity"] == "high"
    assert "sso_off" not in f and "local_users_with_sso" not in f
    assert f["passkeys_off"]["severity"] == "low" and "passwords_never_expire" in f
    assert "service_accounts_unrestricted" not in f and "no_access_restrictions" not in f


# =========================================================================
# writes
# =========================================================================

def test_create_user_sends_the_api_shape_and_returns_the_row(console):
    out = _call("console-create-user", {"email": "cy@example.com", "first_name": "Cy", "last_name": "C",
                                        "roles_and_scopes": [{"role_id": "ruleset_manager",
                                                              "scope": [{"type": "label", "value": "lbl-9"}]},
                                                             "viewer"]})
    sent = console.requests[-1]["body"]
    assert sent["roles_and_scopes"] == [{"role": {"id": "ruleset_manager"}, "scope": [{"type": "label", "value": "lbl-9"}]},
                                        {"role": {"id": "viewer"}, "scope": []}]
    assert out["created"]["roles"] == ["ruleset_manager", "viewer"]


def test_update_user_wraps_grants_in_items_and_sends_only_what_changed(console):
    out = _call("console-update-user", {"user_id": "u-bob", "locked": True, "roles_and_scopes": [],
                                        "type": "external", "access_restriction_id": ""})
    puts = [r for r in console.requests if r["method"] == "PUT"]
    assert puts[0]["path"].endswith("/users/u-bob/type") and puts[0]["body"] == {"type": "external"}
    assert puts[1]["body"] == {"locked": True, "access_restriction": {}, "roles_and_scopes": {"items": []}}
    assert out["user"]["locked"] is True and out["user"]["roles"] == [] and out["user"]["type"] == "external"
    assert sorted(out["updated"]) == ["access_restriction", "locked", "roles_and_scopes", "type"]


def test_update_user_with_nothing_to_change_is_refused_before_any_request(console):
    before = len(console.requests)
    assert "nothing to update" in _call("console-update-user", {"user_id": "u-bob"})["error"]
    assert len(console.requests) == before


def test_bad_grants_are_refused_before_any_request(console):
    before = len(console.requests)
    out = _call("console-create-user", {"email": "d@x", "first_name": "D", "last_name": "D",
                                        "roles_and_scopes": [{"scope": []}]})
    assert "role_id" in out["error"] and len(console.requests) == before


def test_service_account_lifecycle_create_rotate_delete(console):
    created = _call("console-create-service-account", {"name": "scanner", "roles_and_scopes": ["viewer"],
                                                       "expires_in_seconds": 86400})
    assert created["created"]["secret"].startswith("s3cr3t") and "secret_note" in created
    sid = created["created"]["id"]
    rotated = _call("console-rotate-service-account-key", {"service_account_id": sid, "delete_old": True})
    assert rotated["new_key"]["secret"] and rotated["removed_keys"] == ["key-" + sid] and rotated["kept_keys"] == []
    assert [k["key_id"] for k in console.accounts[sid]["api_keys"]] == [rotated["new_key"]["key_id"]]
    kept = _call("console-rotate-service-account-key", {"service_account_id": sid})
    assert kept["removed_keys"] == [] and len(console.accounts[sid]["api_keys"]) == 2
    assert _call("console-delete-service-account", {"service_account_id": sid})["deleted"] == sid
    assert sid not in console.accounts


def test_service_account_without_roles_is_refused(console):
    assert "at least one role" in _call("console-create-service-account",
                                        {"name": "x", "roles_and_scopes": []})["error"]


def test_access_restriction_and_external_group_lifecycle(console):
    ar = _call("console-create-access-restriction", {"name": "office", "ips": ["203.0.113.0/24"]})
    assert ar["created"]["ips"] == ["203.0.113.0/24"] and ar["created"]["enforcement_exclusions"] == []
    dup = _call("console-create-access-restriction", {"name": "Office", "ips": ["10.0.0.1"]})
    assert dup["kind"] == "conflict" and dup["existing_id"] == ar["created"]["id"]
    assert _call("console-get-access-restrictions")["total"] == 1
    assert "deleted" in _call("console-delete-access-restriction", {"access_restriction_id": ar["created"]["id"]})

    g = _call("console-create-external-group", {"name": "Admins", "claim": "illumio-admins",
                                                "roles_and_scopes": ["owner"]})
    assert g["created"]["roles"] == ["owner"]
    assert _call("console-get-external-groups")["external_groups"][0]["claim"] == "illumio-admins"
    assert "deleted" in _call("console-delete-external-group", {"external_group_id": g["created"]["id"]})


def test_missing_required_arguments_are_named(console):
    assert "missing required argument(s): user_id" in _call("console-delete-user")["error"]
    assert "ips" in _call("console-create-access-restriction", {"name": "x"})["error"]


def test_tool_definitions_match_the_registry():
    assert {t.name for t in console_tool_definitions()} == {n for n, s in TOOL_REGISTRY.items() if s.feature == "console"}
