"""HTTP client for the Illumio Console REST API.

The Console (https://<tenant>.illumio.ai) owns what moved out of the PCE:
users and their roles, external (IdP) groups, service accounts, API keys,
access restrictions and the tenant's authentication, session and API-key
settings. Its API lives under /api/public/v3, has no organization in its
paths, and authenticates with the PCE API key over Basic auth -- the key must
hold the Owner role in the Console. The host is tenant specific and cannot be
derived from the PCE host, so CONSOLE_HOST is the one extra setting.

Measured on 2026-12-04 against se13.illumio.ai with the demo100 key: every
read answers in about 200 ms; numbers in settings sometimes arrive as strings
("7776000"). The Console answers a duplicate email, claim or name with 409
(the PCE uses 406) and a removed object with 404; both are typed here so
the tools can say what happened instead of quoting a stack trace.

Built once per process by get_console_client(); settings are read at
construction, never at import, so tests can flip them.
"""
from __future__ import annotations

import os
from typing import Optional

import requests
from requests.adapters import HTTPAdapter

from .pce import BoundedRetry, PCE_REQUEST_TIMEOUT, PCE_RETRIES, disable_redirects

BASE_PATH = "/api/public/v3"


class ConsoleError(Exception):
    """A Console answer that is not success: status plus what the body said."""

    def __init__(self, status: int, method: str, path: str, detail: str = ""):
        self.status, self.method, self.path, self.detail = status, method, path, detail
        text = f"Console {method} {path} answered {status}"
        super().__init__(f"{text}: {detail}" if detail else text)


class ConsoleNotFound(ConsoleError):
    """404: the object is not (or no longer) in the Console."""


class ConsoleConflict(ConsoleError):
    """409: an object with the same email, claim or name exists already."""


def _settings() -> dict:
    return {
        "host": (os.getenv("CONSOLE_HOST") or "").rstrip("/"),
        "key": os.getenv("API_KEY") or "",
        "secret": os.getenv("API_SECRET") or "",
        "verify": os.getenv("CONSOLE_TLS_VERIFY", "true").lower() not in ("false", "0", "no"),
    }


def _detail(resp: requests.Response) -> str:
    try:
        body = resp.json()
    except ValueError:
        return resp.text.strip()[:300]
    if isinstance(body, dict):
        for key in ("error", "message", "detail", "errors"):
            if body.get(key):
                return str(body[key])[:300]
    return str(body)[:300]


class ConsoleClient:
    def __init__(self):
        cfg = _settings()
        if not cfg["host"]:
            raise RuntimeError("CONSOLE_HOST is not set")
        if not (cfg["key"] and cfg["secret"]):
            raise RuntimeError("API_KEY and API_SECRET are not set; the Console uses the PCE API key")
        host = cfg["host"]
        if "://" not in host:
            host = "https://" + host
        self._base_url = host + BASE_PATH
        self._timeout = int(os.getenv("MCP_PCE_REQUEST_TIMEOUT", PCE_REQUEST_TIMEOUT))
        s = requests.Session()
        s.auth = (cfg["key"], cfg["secret"])
        s.headers.update({"Content-Type": "application/json", "Accept": "application/json"})
        s.verify = cfg["verify"]
        adapter = HTTPAdapter(max_retries=BoundedRetry(
            total=int(os.getenv("MCP_PCE_RETRIES", PCE_RETRIES)), backoff_factor=1, backoff_max=10.0,
            status_forcelist=[429, 500, 502, 503, 504], respect_retry_after_header=True))
        s.mount("https://", adapter)
        s.mount("http://", adapter)
        disable_redirects(s)
        self._session = s

    @property
    def host(self) -> str:
        return self._base_url[: -len(BASE_PATH)]

    def _call(self, method: str, path: str, **kw):
        resp = self._session.request(method, self._base_url + path, timeout=self._timeout, **kw)
        if resp.status_code == 404:
            raise ConsoleNotFound(404, method, path, _detail(resp))
        if resp.status_code == 409:
            raise ConsoleConflict(409, method, path, _detail(resp))
        if resp.status_code >= 400:
            raise ConsoleError(resp.status_code, method, path, _detail(resp))
        if not resp.content:
            return {}
        try:
            return resp.json()
        except ValueError:
            return {"raw": resp.text}

    def get(self, path: str, params: dict | None = None):
        return self._call("GET", path, params=params)

    def post(self, path: str, body: dict):
        return self._call("POST", path, json=body)

    def put(self, path: str, body: dict):
        return self._call("PUT", path, json=body)

    def delete(self, path: str, params: dict | None = None):
        return self._call("DELETE", path, params=params)


_client: Optional[ConsoleClient] = None


def get_console_client() -> ConsoleClient:
    global _client
    if _client is None:
        _client = ConsoleClient()
    return _client


def reset_client() -> None:
    """Tests change the environment between cases."""
    global _client
    _client = None
