"""HTTP clients for the Illumio Cloud Platform APIs.

Two clients, two identities. "Illumio Platform APIs for Cloud" (March 2026)
gives each API its own service-account type and header style:

  CloudPlatformClient  inventory and label assignment
                       a Cloud (CS) service account, Basic auth + X-Tenant-Id
  CloudTrafficClient   unified traffic (FQS) async queries, on the CONSOLE
                       host (<tenant>.illumio.ai, the same host PR #91's
                       Console tools use), as a Unified Console service
                       account (Console > Access > Service Accounts),
                       x-api-key + x-api-secret

The November measurement that "x-api-key answers 401" was made with the
CLOUD key, which is the wrong identity for FQS whatever the header. Sent as
Basic auth, that key passes the gateway and fails inside: 500 "Failed to
authenticate user with Core" on create, "Failed to read CSI value" on list.
The same two errors read as "entitlement" for a month.

Settings are read at construction time (never at import); both clients carry
the same bounded retry policy and request timeout as the PCE client -- a dead
endpoint becomes an error, not a hang -- and are built once per process.
"""
from __future__ import annotations

import base64
import os
from typing import Optional

import requests
from requests.adapters import HTTPAdapter

from .pce import BoundedRetry, PCE_REQUEST_TIMEOUT, PCE_RETRIES, disable_redirects


def _settings() -> dict:
    return {
        "host": (os.getenv("CLOUD_API_HOST") or "").rstrip("/"),
        "key": os.getenv("CLOUD_API_KEY") or "",
        "secret": os.getenv("CLOUD_API_SECRET") or "",
        "tenant": os.getenv("CLOUD_TENANT_ID") or "",
        # FQS is served by the Console, not cloud.illum.io (measured
        # 2026-12-08). CLOUD_TRAFFIC_API_HOST overrides; CONSOLE_HOST is the
        # normal source, shared with the Console tools.
        "traffic_host": (os.getenv("CLOUD_TRAFFIC_API_HOST") or os.getenv("CONSOLE_HOST") or "").rstrip("/"),
        "traffic_key": os.getenv("CLOUD_TRAFFIC_API_KEY") or "",
        "traffic_secret": os.getenv("CLOUD_TRAFFIC_API_SECRET") or "",
        "verify": os.getenv("CLOUD_TLS_VERIFY", "true").lower() not in ("false", "0", "no"),
    }


def _session(headers: dict, verify: bool) -> requests.Session:
    s = requests.Session()
    s.headers.update({"Content-Type": "application/json", "Accept": "application/json", **headers})
    s.verify = verify
    adapter = HTTPAdapter(max_retries=BoundedRetry(
        total=int(os.getenv("MCP_PCE_RETRIES", PCE_RETRIES)), backoff_factor=1, backoff_max=10.0,
        status_forcelist=[429, 500, 502, 503, 504], respect_retry_after_header=True))
    s.mount("https://", adapter); s.mount("http://", adapter)
    disable_redirects(s)
    return s


class _Base:
    def __init__(self, headers: dict, host: str | None = None, host_var: str = "CLOUD_API_HOST"):
        cfg = _settings()
        host = cfg["host"] if host is None else host
        if not host:
            raise RuntimeError(f"{host_var} is not set")
        if "://" not in host:
            host = "https://" + host
        self._base_url = host
        self._timeout = int(os.getenv("MCP_PCE_REQUEST_TIMEOUT", PCE_REQUEST_TIMEOUT))
        self._session = _session(headers, cfg["verify"])

    def _url(self, path: str) -> str:
        return f"{self._base_url}{path}"

    def _call(self, method: str, path: str, **kw):
        resp = self._session.request(method, self._url(path), timeout=self._timeout, **kw)
        resp.raise_for_status()
        return resp.json()


class CloudPlatformClient(_Base):
    """Inventory and labeling: Basic auth plus X-Tenant-Id."""

    def __init__(self):
        super().__init__(_basic_headers())

    def post_inventory(self, body: dict) -> dict:
        """POST /api/v1/inventory/resources -- list/filter cloud resources."""
        return self._call("POST", "/api/v1/inventory/resources", json=body)

    def post_label_assignments(self, body: dict) -> dict:
        """POST /api/v1/label_assignments -- add/remove labels on cloud resources."""
        return self._call("POST", "/api/v1/label_assignments", json=body)


def _basic_headers() -> dict:
    cfg = _settings()
    creds = base64.b64encode(f"{cfg['key']}:{cfg['secret']}".encode()).decode()
    return {"Authorization": f"Basic {creds}", "X-Tenant-Id": cfg["tenant"]}


def _service_account_headers() -> dict:
    """The Unified Traffic API's own auth: a Console service-account key pair
    in x-api-key / x-api-secret. The tenant header is not in the documented
    contract; it is sent when configured because the gateway in front of
    inventory requires it and nothing rejects it."""
    cfg = _settings()
    if not (cfg["traffic_key"] and cfg["traffic_secret"]):
        raise RuntimeError(
            "CLOUD_TRAFFIC_API_KEY / CLOUD_TRAFFIC_API_SECRET are not set: the Unified "
            "Traffic API needs a Unified Console service account (Console > Access > "
            "Service Accounts), not the Cloud API key"
        )
    headers = {"x-api-key": cfg["traffic_key"], "x-api-secret": cfg["traffic_secret"]}
    if cfg["tenant"]:
        headers["X-Tenant-Id"] = cfg["tenant"]
    return headers


class CloudTrafficClient(_Base):
    """Unified traffic (FQS) on the Console host, as a Console service account."""

    def __init__(self):
        super().__init__(_service_account_headers(), host=_settings()["traffic_host"],
                         host_var="CONSOLE_HOST (or CLOUD_TRAFFIC_API_HOST)")

    def get_queries(self) -> dict:
        return self._call("GET", "/api/v1/fqs/async_queries/flows")

    def create_query(self, body: dict) -> dict:
        return self._call("POST", "/api/v1/fqs/async_queries/flows", json=body)

    def download_flows(self, uuid: str, offset: int = 0, limit: int = 5000) -> dict:
        return self._call("GET", f"/api/v1/fqs/async_queries/flows/download/{uuid}",
                          params={"offset": offset, "limit": limit})


_platform: Optional[CloudPlatformClient] = None
_traffic: Optional[CloudTrafficClient] = None


def get_cloud_platform_client() -> CloudPlatformClient:
    global _platform
    if _platform is None:
        _platform = CloudPlatformClient()
    return _platform


def get_cloud_traffic_client() -> CloudTrafficClient:
    global _traffic
    if _traffic is None:
        _traffic = CloudTrafficClient()
    return _traffic


def reset_clients() -> None:
    """Tests change the environment between cases."""
    global _platform, _traffic
    _platform = _traffic = None
