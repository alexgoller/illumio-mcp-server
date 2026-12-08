"""The Console tools against a real tenant. Skipped unless CONSOLE_HOST,
API_KEY and API_SECRET are set (conftest loads .env).

Reads are exercised as they are. The write lifecycles create objects with a
distinctive `mcp-live-test-` prefix and delete them again, even on failure,
so a tenant used for this never keeps anything behind. A user is created
with an address under example.invalid, which no mail can reach.
"""
import json
import os
import time

import pytest

from illumio_mcp import console_client, features
from illumio_mcp.context import ToolContext
from illumio_mcp.tools import TOOL_REGISTRY

pytestmark = pytest.mark.skipif(
    not all(os.getenv(v) for v in ("CONSOLE_HOST", "API_KEY", "API_SECRET")),
    reason="CONSOLE_HOST/API_KEY/API_SECRET not set; no Console tenant to test against")

CTX = ToolContext(pce=None, is_stdio=True)
PREFIX = "mcp-live-test-"
STAMP = str(int(time.time()))


def _call(name, args=None):
    console_client.reset_client()
    out = TOOL_REGISTRY[name].handler(CTX, args or {})
    body = json.loads(out[0].text)
    assert "error" not in body or "kind" in body, body
    return body


def _ok(name, args=None):
    body = _call(name, args)
    assert "error" not in body, body
    return body


def test_feature_is_on():
    assert features.feature_enabled("console")


def test_reads_answer_with_the_documented_shapes():
    users = _ok("console-get-users")
    assert users["total"] >= 1 and users["owners"], users
    me = users["users"][0]
    assert {"id", "email", "roles", "roles_and_scopes", "days_since_active"} <= set(me)

    roles = _ok("console-get-roles")
    ids = {r["id"] for r in roles["roles"]}
    assert "owner" in ids and roles["total"] >= 5

    keys = _ok("console-get-api-keys")
    assert set(keys["summary"]) == {"no_expiry", "expired", "never_used", "older_than_policy",
                                    "policy_max_lifetime_seconds"}
    assert keys["summary"]["policy_max_lifetime_seconds"] > 0
    assert "secret" not in json.dumps(keys).lower().replace("secret_note", "")

    settings = _ok("console-get-settings")["settings"]
    assert set(settings) >= {"api_keys", "session", "authentication", "password_policy", "saml", "oidc",
                             "passkey", "trusted_proxy_ips"}
    assert isinstance(settings["authentication"].get("passwords"), bool)

    _ok("console-get-service-accounts")
    _ok("console-get-external-groups")
    _ok("console-get-access-restrictions")


def test_access_review_runs_and_names_the_owners():
    review = _ok("console-access-review")
    ids = {f["id"] for f in review["findings"]}
    assert "owners" in ids
    assert review["totals"]["owners"] >= 1
    assert review["by_severity"]["high"] + review["by_severity"]["medium"] >= 0


def test_access_restriction_lifecycle():
    name = f"{PREFIX}ar-{STAMP}"
    created = _ok("console-create-access-restriction",
                  {"name": name, "ips": ["203.0.113.0/24"], "description": "mcp live test"})["created"]
    try:
        assert created["id"] and created["ips"] == ["203.0.113.0/24"]
        dup = _call("console-create-access-restriction", {"name": name, "ips": ["203.0.113.1"]})
        assert dup.get("kind") == "conflict" and dup.get("existing_id") == created["id"], dup
        listed = _ok("console-get-access-restrictions")
        assert any(r["id"] == created["id"] for r in listed["access_restrictions"])
    finally:
        assert "deleted" in _call("console-delete-access-restriction", {"access_restriction_id": created["id"]})
    gone = _call("console-delete-access-restriction", {"access_restriction_id": created["id"]})
    assert gone.get("kind") == "not_found", gone


def test_external_group_lifecycle():
    claim = f"{PREFIX}claim-{STAMP}"
    created = _ok("console-create-external-group",
                  {"name": f"{PREFIX}group-{STAMP}", "claim": claim, "roles_and_scopes": ["viewer"]})["created"]
    try:
        assert created["id"] and created["roles"] == ["viewer"]
        listed = _ok("console-get-external-groups")
        assert any(g["id"] == created["id"] and g["claim"] == claim for g in listed["external_groups"])
    finally:
        assert "deleted" in _call("console-delete-external-group", {"external_group_id": created["id"]})


def test_service_account_lifecycle_with_key_rotation():
    name = f"{PREFIX}sa-{STAMP}"
    created = _ok("console-create-service-account",
                  {"name": name, "description": "mcp live test", "roles_and_scopes": ["viewer"]})
    sid = created["created"]["id"]
    try:
        assert created["created"].get("secret"), "the first key's secret must be returned once"
        first_key = created["created"].get("key_id")
        rotated = _ok("console-rotate-service-account-key", {"service_account_id": sid, "delete_old": True})
        assert rotated["new_key"].get("secret") and rotated["new_key"]["key_id"] != first_key
        assert first_key in rotated["removed_keys"], rotated
        listed = _ok("console-get-service-accounts", {"name": name})
        assert listed["total"] == 1
        keys = [k["key_id"] for k in listed["service_accounts"][0]["api_keys"]]
        assert keys == [rotated["new_key"]["key_id"]], keys
        dup = _call("console-create-service-account", {"name": name, "roles_and_scopes": ["viewer"]})
        assert dup.get("kind") == "conflict" and dup.get("existing_id") == sid, dup
    finally:
        assert "deleted" in _call("console-delete-service-account", {"service_account_id": sid})


def test_user_lifecycle():
    email = f"{PREFIX}{STAMP}@example.invalid"
    created = _ok("console-create-user", {"email": email, "first_name": "MCP", "last_name": "LiveTest",
                                          "roles_and_scopes": ["viewer"]})["created"]
    uid = created["id"]
    try:
        assert created["roles"] == ["viewer"] and created["type"] == "local"
        updated = _ok("console-update-user", {"user_id": uid, "locked": True, "last_name": "Renamed",
                                              "roles_and_scopes": []})
        assert updated["user"]["locked"] is True and updated["user"]["roles"] == []
        assert updated["user"]["display_name"].endswith("Renamed")
        dup = _call("console-create-user", {"email": email.upper(), "first_name": "X", "last_name": "Y"})
        assert dup.get("kind") == "conflict" and dup.get("existing_id") == uid, dup
        found = _ok("console-get-users", {"email": email})
        assert [u["id"] for u in found["users"]] == [uid]
    finally:
        assert "deleted" in _call("console-delete-user", {"user_id": uid})
