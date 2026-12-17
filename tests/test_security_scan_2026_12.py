"""Regression tests for the 2026-12-17 security scan (codex/daybreak, rev 6a324a1).

Nine findings; eight are fixed here and each has its section below. Finding 9
(DNS rebinding of an accepted pce_host) stays a documented gap by decision.
No PCE and no network: fake backends throughout.
"""
import asyncio
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace as NS

import pytest
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from illumio_mcp.context import ToolContext


# =============================================================================
# Findings 1 and 6: caller HREFs are bound to the client's organisation
# =============================================================================

from illumio_mcp.href_guard import require_href, HrefRejected  # noqa: E402


class _PCE:
    def __init__(self, org_id=5):
        self.org_id = org_id
        self.calls = []

    def put(self, href, **kw): self.calls.append(("PUT", href)); return NS(json=lambda: {})
    def delete(self, href, **kw): self.calls.append(("DELETE", href)); return NS(json=lambda: {})
    def get(self, href, **kw):
        self.calls.append(("GET", href))
        return NS(json=lambda: [], raise_for_status=lambda: None, status_code=200)


@pytest.mark.parametrize("href, collection", [
    ("/orgs/5/services/12", "services"),
    ("/orgs/5/sec_policy/draft/services/12", "services"),
    ("/orgs/5/sec_policy/active/rule_sets/3/sec_rules/9", "sec_rules"),
    ("/orgs/5/container_clusters/abc-123/container_workload_profiles/def", "container_workload_profiles"),
    ("/orgs/5/workloads/0a1b-2c3d", "workloads"),
])
def test_same_org_hrefs_of_the_expected_collection_pass(href, collection):
    assert require_href(href, _PCE(5), collection) == href


@pytest.mark.parametrize("href, reason", [
    ("/orgs/6/services/12", "organisation 6"),
    ("https://pce.example/orgs/5/services/12", "plain PCE href"),
    ("//evil/orgs/5/services/12", "plain PCE href"),
    ("/orgs/5/services/12?x=1", "plain PCE href"),
    ("/orgs/5/services/%31%32", "plain PCE href"),
    ("/orgs/5/rule_sets/3/sec_rules/9", "not a services href"),
    ("/orgs/5/services", "not a services href"),
    ("", "non-empty"),
    (None, "non-empty"),
])
def test_foreign_malformed_or_wrong_collection_hrefs_are_refused(href, reason):
    with pytest.raises(HrefRejected, match=reason):
        require_href(href, _PCE(5), "services")


def test_without_a_bound_org_the_shape_is_still_checked():
    pce = _PCE(org_id=None)
    assert require_href("/orgs/77/services/1", pce, "services")
    with pytest.raises(HrefRejected):
        require_href("/orgs/77/labels/1", pce, "services")


def test_service_update_refuses_a_foreign_org_href_before_any_request():
    from illumio_mcp.tools.services import handle_update_service
    pce = _PCE(5)
    out = json.loads(handle_update_service(ToolContext(pce=pce, is_stdio=True),
                                           {"href": "/orgs/6/sec_policy/draft/services/12", "name": "x"})[0].text)
    assert out["error"] == "invalid_href" and "organisation 6" in out["message"]
    assert pce.calls == [], "no request may be built from a refused href"


def test_deny_rule_delete_refuses_an_absolute_url():
    from illumio_mcp.tools.deny_rules import handle_delete_deny_rule
    pce = _PCE(5)
    out = json.loads(handle_delete_deny_rule(ToolContext(pce=pce, is_stdio=True),
                                             {"href": "https://pce/orgs/5/sec_policy/draft/rule_sets/1/deny_rules/2"})[0].text)
    assert out["error"] == "invalid_href" and pce.calls == []


def test_container_profile_update_refuses_the_wrong_collection():
    from illumio_mcp.tools.containers import handle_update_container_workload_profile
    pce = _PCE(5)
    out = json.loads(handle_update_container_workload_profile(
        ToolContext(pce=pce, is_stdio=True),
        {"profile_href": "/orgs/5/workloads/abc", "enforcement_mode": "full"})[0].text)
    assert out["error"] == "invalid_href" and pce.calls == []


def test_org_paths_come_from_the_client_not_the_process_global(monkeypatch):
    """A per-user client for org 5 must never read org PCE_ORG_ID's clusters."""
    from illumio_mcp.tools import containers
    monkeypatch.setattr(containers, "PCE_ORG_ID", 99, raising=False)
    pce = _PCE(5)
    containers.handle_get_container_clusters(ToolContext(pce=pce, is_stdio=True), {})
    assert pce.calls and all("/orgs/5/" in href for _, href in pce.calls), pce.calls


# =============================================================================
# Finding 3: Console identity and credential writes are admin-only + confirm
# =============================================================================

def test_console_identity_and_credential_writes_are_admin_only_with_confirm():
    from illumio_mcp.tools import TOOL_REGISTRY
    writes = {n: s for n, s in TOOL_REGISTRY.items() if s.feature == "console" and s.mutating}
    assert len(writes) == 10
    for name, spec in writes.items():
        assert spec.roles == frozenset({"admin"}), name
        assert spec.requires_confirm, name
    reads = {n: s for n, s in TOOL_REGISTRY.items() if s.feature == "console" and not s.mutating}
    assert all("reader" in s.roles for s in reads.values()), "reads stay available to every role"


# =============================================================================
# Finding 4: no session follows redirects
# =============================================================================

class _Redirector(BaseHTTPRequestHandler):
    hits = []

    def log_message(self, *a): pass

    def do_GET(self):
        _Redirector.hits.append(self.path)
        if self.path.startswith("/redir"):
            self.send_response(302); self.send_header("Location", "/secret"); self.end_headers(); return
        body = b'{"secret": true}'
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)


@pytest.fixture
def redirecting_server():
    srv = HTTPServer(("127.0.0.1", 0), _Redirector)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    _Redirector.hits.clear()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def test_pce_session_does_not_follow_redirects(redirecting_server):
    from illumio_mcp.pce import build_pce_for, PCECredentials
    pce = build_pce_for(PCECredentials("pce.example.com", 8443, 1, "k", "s"))
    resp = pce._session.get(redirecting_server + "/redir")          # .get() would force allow_redirects=True
    assert resp.status_code == 302 and _Redirector.hits == ["/redir"], "the redirect target was fetched"


def test_cloud_and_console_sessions_do_not_follow_redirects(redirecting_server, monkeypatch):
    from illumio_mcp import cloud_client
    s = cloud_client._session({"x": "y"}, verify=True)
    assert s.request("GET", redirecting_server + "/redir").status_code == 302
    monkeypatch.setenv("CONSOLE_HOST", redirecting_server); monkeypatch.setenv("API_KEY", "k"); monkeypatch.setenv("API_SECRET", "s")
    from illumio_mcp import console_client
    console_client.reset_client()
    c = console_client.get_console_client()
    assert c._session.get(redirecting_server + "/redir").status_code == 302
    assert "/secret" not in _Redirector.hits


# =============================================================================
# Finding 8: /setup is guarded like register-pce-credentials
# =============================================================================

class _Keystore:
    def __init__(self): self.stored = []
    def put(self, **kw): self.stored.append(kw)


def _setup_app(groups, role_config):
    from illumio_mcp.transport.setup_page import build_setup_routes

    class _InjectUser(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            request.state.user = NS(sub="alice", iss="https://idp", groups=groups)
            return await call_next(request)

    ks = _Keystore()
    app = Starlette(routes=build_setup_routes(ks, role_config), middleware=[Middleware(_InjectUser)])
    return app, ks


@pytest.fixture
def role_config():
    from illumio_mcp.auth.roles import RoleConfig
    return RoleConfig(admin_groups=["admins"], operator_groups=["ops"], reader_groups=["readers"])


def _post(app, **form):
    data = {"pce_host": "pce.example.com", "pce_port": "8443", "pce_org_id": "1",
            "api_key": "k", "api_secret": "s", **form}
    with TestClient(app) as c:
        return c.post("/setup", data=data)


def test_a_reader_cannot_register_a_pce_through_the_form(role_config):
    app, ks = _setup_app(["readers"], role_config)
    r = _post(app)
    assert r.status_code == 403 and ks.stored == []


def test_the_form_refuses_a_blocked_host_before_storing(role_config):
    app, ks = _setup_app(["ops"], role_config)
    r = _post(app, pce_host="127.0.0.1")
    assert r.status_code == 400 and "Rejected PCE host" in r.text and ks.stored == []


def test_an_operator_with_an_allowed_host_is_stored(role_config):
    app, ks = _setup_app(["ops"], role_config)
    r = _post(app)
    assert r.status_code == 200 and ks.stored[0]["creds"].host == "pce.example.com"


# =============================================================================
# Finding 2: bodies are bounded before any route parses them
# =============================================================================

async def _echo_len(request: Request):
    body = await request.body()
    return JSONResponse({"received": len(body)})


def _limited_app(**kw):
    from illumio_mcp.transport.body_limit import BodyLimitMiddleware
    return Starlette(routes=[Route("/setup", _echo_len, methods=["POST"]),
                             Route("/confirm", _echo_len, methods=["POST"]),
                             Route("/mcp", _echo_len, methods=["POST"])],
                     middleware=[Middleware(BodyLimitMiddleware, **kw)])


def test_declared_oversized_bodies_are_refused_before_parsing():
    with TestClient(_limited_app()) as c:
        assert c.post("/setup", content=b"x" * (64 * 1024 + 1)).status_code == 413
        assert c.post("/confirm", content=b"{}" * 40_000).status_code == 413
        assert c.post("/setup", content=b"x" * 1024).json() == {"received": 1024}


def test_streamed_bodies_without_content_length_are_cut_at_the_cap():
    def chunks():
        for _ in range(80):
            yield b"y" * 1024                      # 80 KB, no Content-Length
    with TestClient(_limited_app()) as c:
        r = c.post("/setup", content=chunks())
        assert r.status_code == 413


def test_the_default_cap_matches_the_mcp_session_managers_and_is_configurable(monkeypatch):
    from illumio_mcp.transport.body_limit import BodyLimitMiddleware, DEFAULT_MAX_BODY_BYTES
    assert BodyLimitMiddleware(None).limit_for("/mcp") == DEFAULT_MAX_BODY_BYTES == 4 * 1024 * 1024
    monkeypatch.setenv("MCP_MAX_BODY_BYTES", "1000")
    assert BodyLimitMiddleware(None).limit_for("/mcp") == 1000
    assert BodyLimitMiddleware(None).limit_for("/setup") == 64 * 1024, "route caps are not the default"


def test_setup_is_rate_limited_like_confirm():
    from illumio_mcp.auth.rate_limit import RateLimiter
    assert RateLimiter().limit_for("/setup")[1] == 10


# =============================================================================
# Finding 5: unknown key IDs are cheap, refreshes are single-flight, lookups bounded
# =============================================================================

class _CountingJWKS:
    def __init__(self, known=("good",)):
        self.known, self.fetches, self.lock = set(known), 0, threading.Lock()

    def get_signing_key(self, kid):
        with self.lock:
            self.fetches += 1
        time.sleep(0.01)
        if kid in self.known:
            return NS(key=f"key-{kid}")
        raise KeyError(kid)


def test_a_repeated_unknown_kid_costs_one_fetch():
    from illumio_mcp.auth.jwt_validator import _KeyResolver
    jwks = _CountingJWKS(); resolve = _KeyResolver(jwks)
    for _ in range(50):
        with pytest.raises(Exception):
            resolve("nope")
    assert jwks.fetches == 1, "every miss was a JWKS fetch before"
    assert resolve("good") == "key-good"


def test_concurrent_misses_do_not_fan_out_into_parallel_fetches():
    from illumio_mcp.auth.jwt_validator import _KeyResolver
    jwks = _CountingJWKS(); resolve = _KeyResolver(jwks)
    def miss():
        try: resolve("same-unknown")
        except Exception: pass
    threads = [threading.Thread(target=miss) for _ in range(20)]
    [t.start() for t in threads]; [t.join() for t in threads]
    assert jwks.fetches == 1


def test_middleware_bounds_key_resolution_time(monkeypatch):
    from illumio_mcp.auth import middleware as mw
    from illumio_mcp.auth.jwt_validator import JWTValidator
    monkeypatch.setattr(mw, "validation_timeout_seconds", lambda: 0.1)
    cfg = NS(resource_url="https://mcp.example", audience="aud", issuer="https://idp", jwks_url="https://idp/jwks")
    def slow_resolver(kid):
        time.sleep(3.0); return b"never"
    validator = JWTValidator(cfg, key_resolver=slow_resolver)
    async def ok(_): return JSONResponse({"ok": True})
    app = Starlette(routes=[Route("/mcp", ok)], middleware=[Middleware(mw.JWTAuthMiddleware, validator=validator, config=cfg)])
    with TestClient(app) as c:
        t0 = time.monotonic()
        r = c.get("/mcp", headers={"Authorization": "Bearer eyJhbGciOiJSUzI1NiIsImtpZCI6IngifQ.e30.sig"})
        elapsed = time.monotonic() - t0          # measured inside: client teardown waits for the worker
    assert r.status_code == 401 and "timed out" in r.headers.get("www-authenticate", "")
    assert elapsed < 1.5, f"the request waited {elapsed:.1f}s for the slow resolver"


def test_pre_auth_limiter_keys_on_the_client_address():
    from illumio_mcp.transport.preauth_rate_limit_middleware import PreAuthRateLimitMiddleware
    from illumio_mcp.auth.rate_limit import RateLimiter
    async def ok(_): return JSONResponse({"ok": True})
    app = Starlette(routes=[Route("/mcp", ok)],
                    middleware=[Middleware(PreAuthRateLimitMiddleware, limiter=RateLimiter({"/mcp": 3}))])
    with TestClient(app) as c:
        codes = [c.get("/mcp").status_code for _ in range(5)]
    assert codes[:3] == [200, 200, 200] and codes[3] == 429


# =============================================================================
# Finding 7: abandoned polling stops at the call's deadline; in-flight is capped
# =============================================================================

def test_polling_stops_when_the_tool_deadline_passes():
    from illumio_mcp import deadline
    from illumio_mcp.tools.traffic import poll_async_query
    class ForeverRunning:
        def __init__(self): self.polls = 0
        def get(self, href):
            self.polls += 1
            return NS(raise_for_status=lambda: None, json=lambda: {"status": "in_progress"})
    pce = ForeverRunning()
    token = deadline.set_deadline(0.3)
    try:
        t0 = time.monotonic()
        with pytest.raises(deadline.DeadlinePassed, match="time budget"):
            poll_async_query(pce, "/orgs/1/traffic_flows/async_queries/x")
        assert time.monotonic() - t0 < 2.0 and pce.polls <= 3
    finally:
        deadline.reset(token)


def test_without_a_deadline_the_poll_is_unchanged():
    from illumio_mcp import deadline
    assert deadline.remaining() is None
    deadline.check()                                  # no-op outside a tool call


def test_deadline_travels_into_the_handler_thread():
    from illumio_mcp import deadline
    seen = {}
    def handler():
        seen["remaining"] = deadline.remaining()
    async def run():
        token = deadline.set_deadline(5.0)
        try:
            await asyncio.to_thread(handler)
        finally:
            deadline.reset(token)
    asyncio.run(run())
    assert seen["remaining"] is not None and 0 < seen["remaining"] <= 5.0


def test_in_flight_calls_per_subject_are_capped(monkeypatch):
    from illumio_mcp import server
    monkeypatch.setenv("MCP_MAX_INFLIGHT_PER_SUBJECT", "2")
    server._INFLIGHT.clear()
    assert server._inflight_acquire("alice") and server._inflight_acquire("alice")
    assert not server._inflight_acquire("alice"), "a third concurrent call is refused"
    assert server._inflight_acquire("bob"), "another subject has its own budget"
    server._inflight_release("alice")
    assert server._inflight_acquire("alice")
    for _ in range(3): server._inflight_release("alice")
    server._inflight_release("bob")
    assert server._INFLIGHT == {}
