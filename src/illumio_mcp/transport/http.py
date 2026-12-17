"""HTTP transport for the MCP server using Streamable HTTP (MCP spec 2025-03-26).

Phase 3c: adds role-based authz + audit log + per-request request_id.

Routes:
  GET  /healthz                                -> 200 (unauth)
  GET  /readyz                                 -> 200 (unauth)
  GET  /.well-known/oauth-protected-resource   -> RFC 9728 metadata (unauth)
  GET  /setup                                  -> HTML form (auth required)
  POST /setup                                  -> Submit credentials (auth required)
  *    /mcp                                    -> Streamable HTTP MCP (auth required)
"""
from __future__ import annotations

import argparse
import contextlib
import logging
import os
from typing import AsyncIterator

import uvicorn
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Mount, Route

from ..auth.config import (
    OAuthConfig,
    MissingOAuthConfigError,
    is_dev_insecure,
    load_oauth_config_from_env,
)
from ..auth.jwt_validator import JWTValidator
from ..auth.middleware import JWTAuthMiddleware
from ..auth.prm import build_prm_document
from ..auth.keystore_init import build_keystore_from_env
from ..auth.crypto import MissingKEKError
from ..auth.roles import RoleConfig, load_role_config_from_env, map_user_role
from ..auth.audit_init import build_audit_log_from_env
from ..auth.audit import NullAuditLog
from ..auth.confirm import ConfirmTokenManager, MissingConfirmHmacKeyError
from ..auth.confirm_init import build_confirm_manager_from_env
from ..auth.confirm_replay import NullJtiStore
from ..auth.pce_mode import (load_pce_mode_from_env, is_shared_mode, is_hybrid_mode,
                             uses_keystore, uses_shared_env)
from ..server import (
    server as mcp_server,
    build_http_context_for,
    set_http_context,
    reset_http_context,
)
from .request_id import RequestIdMiddleware
from .security_headers import SecurityHeadersMiddleware
from .rate_limit_middleware import RateLimitMiddleware
from .body_limit import BodyLimitMiddleware
from .preauth_rate_limit_middleware import PreAuthRateLimitMiddleware
from .setup_page import build_setup_routes
from .confirm_endpoint import build_confirm_routes

logger = logging.getLogger("illumio_mcp.transport.http")


def _build_session_manager() -> StreamableHTTPSessionManager:
    return StreamableHTTPSessionManager(app=mcp_server, stateless=True)


def _wrap_with_per_request_context(handle_request, keystore, role_config, audit_log, confirm_manager, jti_store, pce_mode):
    """Wrap the session manager's ASGI handler so it sets the per-request
    ToolContext (built from the authenticated user) before invoking MCP."""
    async def app(scope, receive, send):
        if scope["type"] != "http":
            await handle_request(scope, receive, send)
            return
        state = scope.get("state", {})
        user = state.get("user")
        sub = getattr(user, "sub", None) if user else None
        iss = getattr(user, "iss", None) if user else None
        groups = getattr(user, "groups", []) if user else []
        role = map_user_role(groups, role_config) if role_config is not None else "admin"
        request_id = state.get("request_id")
        ctx = build_http_context_for(
            sub, iss, keystore, role, audit_log, request_id,
            confirm_manager=confirm_manager, jti_store=jti_store,
            pce_mode=pce_mode,
        )
        token = set_http_context(ctx)
        try:
            await handle_request(scope, receive, send)
        finally:
            reset_http_context(token)
    return app


def _build_app(
    oauth_config: OAuthConfig | None,
    keystore: object | None,
    role_config: RoleConfig | None,
    audit_log: object | None,
    confirm_manager: object | None,
    jti_store: object | None,
    pce_mode: str = "per_user",
) -> Starlette:
    session_manager = _build_session_manager()

    @contextlib.asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncIterator[None]:
        async with session_manager.run():
            logger.info("StreamableHTTPSessionManager started")
            yield
            logger.info("StreamableHTTPSessionManager stopped")

    async def healthz(_: Request) -> Response:
        return JSONResponse({"status": "ok"})

    async def readyz(_: Request) -> Response:
        return JSONResponse({"status": "ready"})

    mcp_handler = _wrap_with_per_request_context(
        session_manager.handle_request, keystore, role_config, audit_log,
        confirm_manager, jti_store, pce_mode,
    )
    routes = [
        Mount("/mcp", app=mcp_handler),
        Route("/healthz", healthz, methods=["GET"]),
        Route("/readyz", readyz, methods=["GET"]),
    ]

    # Order matters. Starlette applies these outermost-first, so security
    # headers wrap everything (including error responses and 429s), and the
    # rate limiter sits inside auth so it can key on the authenticated subject.
    middleware = [Middleware(SecurityHeadersMiddleware), Middleware(RequestIdMiddleware),
                  Middleware(BodyLimitMiddleware)]
    if oauth_config is not None:
        async def prm(_: Request) -> Response:
            return JSONResponse(build_prm_document(oauth_config))
        routes.append(Route("/.well-known/oauth-protected-resource", prm, methods=["GET"]))
        # /setup only makes sense in per_user mode (it writes to the keystore)
        if keystore is not None and not is_shared_mode(pce_mode):
            routes.extend(build_setup_routes(keystore, role_config))
        if confirm_manager is not None:
            routes.extend(build_confirm_routes(confirm_manager, audit_log))

        validator = JWTValidator(oauth_config)
        # Per-address budget outside auth: unknown key IDs cost a JWKS fetch,
        # and only this limiter sees requests auth will reject.
        middleware.append(Middleware(PreAuthRateLimitMiddleware))
        middleware.append(Middleware(JWTAuthMiddleware, validator=validator, config=oauth_config))
        middleware.append(Middleware(RateLimitMiddleware))
    else:
        logger.warning("MCP_DEV_INSECURE=1: HTTP server starting WITHOUT auth. Do not use in production.")

    return Starlette(debug=False, routes=routes, lifespan=lifespan, middleware=middleware)


def require_shared_pce_env(pce_mode: str) -> None:
    """Fail fast when the env the shared service account needs is missing."""
    for required in ("PCE_HOST", "PCE_PORT", "PCE_ORG_ID", "API_KEY", "API_SECRET"):
        if not os.getenv(required):
            raise SystemExit(
                f"MCP_PCE_MODE={pce_mode} requires {required} env var (same vars stdio uses)."
            )


def serve_http(host: str = "127.0.0.1", port: int = 8080) -> None:
    # The bind guard used to be inverted. It refused any non-loopback bind
    # unless MCP_DEV_INSECURE=1 -- and MCP_DEV_INSECURE is precisely what turns
    # auth OFF. The only way to serve a network interface was therefore to serve
    # it with no authentication at all, which made the entire OAuth, keystore,
    # RBAC and confirm stack unreachable in the deployment it exists for, and
    # pushed operators toward the one configuration that is actually dangerous.
    #
    # Inverted back to what it should always have been: a public bind is allowed
    # when auth is configured, and refused when it is not.
    public_bind = host not in ("127.0.0.1", "::1", "localhost")
    if public_bind and is_dev_insecure():
        raise SystemExit(
            f"Refusing to bind {host!r} with MCP_DEV_INSECURE=1: that combination "
            "serves an unauthenticated MCP server -- with PCE access -- to the "
            "network. Either bind 127.0.0.1 for local development, or configure "
            "auth (MCP_OAUTH_ISSUER etc.) and drop MCP_DEV_INSECURE."
        )

    if is_dev_insecure():
        oauth_config = None
        keystore = None
        role_config = None
        audit_log = NullAuditLog()
        confirm_manager = None
        jti_store = None
        pce_mode = "per_user"  # irrelevant in dev-insecure
    else:
        try:
            oauth_config = load_oauth_config_from_env()
        except MissingOAuthConfigError as e:
            raise SystemExit(str(e))
        pce_mode = load_pce_mode_from_env()
        # shared and hybrid both fall back to the env-loaded service account,
        # so both fail fast without its env; per_user and hybrid both read
        # the keystore, so both need MCP_KEK. Hybrid needs everything.
        if uses_shared_env(pce_mode):
            require_shared_pce_env(pce_mode)
        keystore = None
        if uses_keystore(pce_mode):
            try:
                keystore = build_keystore_from_env()
            except MissingKEKError as e:
                raise SystemExit(str(e))
        role_config = load_role_config_from_env()
        audit_log = build_audit_log_from_env()
        try:
            confirm_manager, jti_store = build_confirm_manager_from_env()
        except MissingConfirmHmacKeyError as e:
            raise SystemExit(str(e))

    app = _build_app(oauth_config, keystore, role_config, audit_log, confirm_manager, jti_store, pce_mode)
    extras = []
    if oauth_config is None:
        extras.append("DEV-INSECURE: no auth, no keystore, admin role, no confirm")
    elif is_shared_mode(pce_mode):
        extras.append("PCE-MODE: shared (single service account)")
    elif is_hybrid_mode(pce_mode):
        extras.append("PCE-MODE: hybrid (per-user keys where registered, shared otherwise; "
                      "PCE-side audit is mixed by design)")
    logger.info(f"Starting HTTP transport on http://{host}:{port}/mcp"
                + (f"  [{'; '.join(extras)}]" if extras else ""))
    uvicorn.run(app, host=host, port=port, log_level="info")


def main() -> None:
    parser = argparse.ArgumentParser(prog="illumio-mcp-http", description=__doc__)
    parser.add_argument("--host", default=os.getenv("MCP_HTTP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.getenv("MCP_HTTP_PORT", "8080")))
    args = parser.parse_args()
    serve_http(host=args.host, port=args.port)
