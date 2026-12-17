"""A per-client-address budget that applies BEFORE authentication.

The subject-keyed limiter has to sit inside auth, so it never sees the
requests auth rejects -- and resolving an unknown JWT `kid` costs a JWKS
fetch, which an unauthenticated client can force with a fresh `kid` per
request (scan 2026-12, finding 5). This limiter keys on the client address
and runs outside auth, so that cost is bounded per source.

Behind a reverse proxy every client shares the proxy's address; that is a
coarser budget, not a wrong one, and `MCP_PREAUTH_RATE_LIMIT` sizes it.
"""
from __future__ import annotations

import logging
import os

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from ..auth.rate_limit import RateLimiter

logger = logging.getLogger(__name__)

DEFAULT_PER_MINUTE = 120
PROTECTED_PREFIXES = ("/mcp", "/confirm", "/setup")


def _per_minute() -> int:
    raw = os.environ.get("MCP_PREAUTH_RATE_LIMIT")
    try:
        return int(raw) if raw else DEFAULT_PER_MINUTE
    except ValueError:
        logger.warning("MCP_PREAUTH_RATE_LIMIT=%r is not an integer; using %d", raw, DEFAULT_PER_MINUTE)
        return DEFAULT_PER_MINUTE


class PreAuthRateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, limiter: RateLimiter | None = None):
        super().__init__(app)
        per_minute = _per_minute()
        self.limiter = limiter or RateLimiter({p: per_minute for p in PROTECTED_PREFIXES})
        # RateLimiter re-reads MCP_RATE_LIMIT_<PATH>; those belong to the
        # subject limiter, so put the pre-auth figure back.
        if limiter is None:
            self.limiter.limits = {p: per_minute for p in PROTECTED_PREFIXES}

    async def dispatch(self, request: Request, call_next) -> Response:
        client = request.client.host if request.client else None
        if not client:
            return await call_next(request)
        allowed, retry_after = self.limiter.check(f"ip:{client}", request.url.path)
        if not allowed:
            logger.warning("pre-auth rate limit hit: client=%s path=%s", client, request.url.path)
            return JSONResponse({"error": "rate_limited",
                                 "message": f"Too many requests from this address. Retry in {retry_after}s."},
                                status_code=429, headers={"Retry-After": str(retry_after)})
        return await call_next(request)
