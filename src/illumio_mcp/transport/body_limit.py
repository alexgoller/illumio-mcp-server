"""Refuse oversized request bodies before any route parses them.

The MCP session manager limits its own bodies; `/setup` and `/confirm` are
plain Starlette routes outside it and called `request.form()` and
`request.json()` on whatever arrived (scan 2026-12, finding 2). This sits
outermost: a declared Content-Length over the cap is a 413 before a byte of
body is read, and a chunked body is cut off at the cap while it streams.
"""
from __future__ import annotations

import json
import logging
import os

logger = logging.getLogger(__name__)

DEFAULT_MAX_BODY_BYTES = 4 * 1024 * 1024       # the MCP session manager's own figure
ROUTE_MAX_BODY_BYTES = {
    "/setup": 64 * 1024,                       # a form with five short fields
    "/confirm": 64 * 1024,                     # {"tool": ..., "params_hash": ...}
}


def _default_limit() -> int:
    raw = os.environ.get("MCP_MAX_BODY_BYTES")
    try:
        return int(raw) if raw else DEFAULT_MAX_BODY_BYTES
    except ValueError:
        logger.warning("MCP_MAX_BODY_BYTES=%r is not an integer; using %d", raw, DEFAULT_MAX_BODY_BYTES)
        return DEFAULT_MAX_BODY_BYTES


class BodyTooLarge(Exception):
    def __init__(self, limit: int):
        super().__init__(limit)
        self.limit = limit


class BodyLimitMiddleware:
    """Pure ASGI so it can act before Starlette builds a Request."""

    def __init__(self, app, default: int | None = None, per_route: dict[str, int] | None = None):
        self.app = app
        self.default = default if default is not None else _default_limit()
        self.per_route = dict(ROUTE_MAX_BODY_BYTES if per_route is None else per_route)

    def limit_for(self, path: str) -> int:
        best = None
        for prefix, cap in self.per_route.items():
            if path == prefix or path.startswith(prefix + "/"):
                if best is None or len(prefix) > len(best[0]):
                    best = (prefix, cap)
        return best[1] if best else self.default

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        limit = self.limit_for(scope.get("path", ""))
        declared = None
        for name, value in scope.get("headers", []):
            if name.lower() == b"content-length":
                try:
                    declared = int(value)
                except ValueError:
                    declared = limit + 1               # malformed: treat as oversized
        if declared is not None and declared > limit:
            return await _reject(send, limit, scope)

        received = 0
        started = False

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise BodyTooLarge(limit)
            return message

        async def tracking_send(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except BodyTooLarge:
            if not started:
                await _reject(send, limit, scope)
            # else: the response is under way; the connection ends with it.


async def _reject(send, limit: int, scope) -> None:
    logger.warning("request body over %d bytes refused on %s", limit, scope.get("path"))
    body = json.dumps({"error": "payload_too_large",
                       "message": f"Request body exceeds {limit} bytes for {scope.get('path')}."}).encode()
    await send({"type": "http.response.start", "status": 413, "headers": [
        (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})
