"""Optional features that exist only when configured.

A feature that is not configured is invisible: its tools are not advertised,
calling one is an ordinary unknown tool, the docs generator does not list it,
and nothing in an error message mentions it. Configuration is read at call
time, not import time, so tests can flip it without reloading modules.

MCP_HIDE_FEATURES="cloud,..." forces features off even when configured; the
docs generator uses it so docs/tools.md never depends on who ran it.
"""
from __future__ import annotations

import os

CLOUD = "cloud"
CLOUD_ENV = ("CLOUD_API_HOST", "CLOUD_API_KEY", "CLOUD_API_SECRET", "CLOUD_TENANT_ID")

# The Unified Traffic API (FQS) is a separate feature because it wants a
# separate identity: a Unified Console service account, sent as
# x-api-key/x-api-secret, where inventory and labeling take a Cloud service
# account over Basic auth ("Illumio Platform APIs for Cloud", March 2026).
# With the cloud key, FQS answers 500 "Failed to authenticate user with Core".
# It is also served from the Console host (<tenant>.illumio.ai), not from
# cloud.illum.io: measured 2026-12-08, the Console answers the FQS path with
# a JSON "Service account does not exist." for an unknown x-api-key, where
# cloud.illum.io answers 401 and the Console answers HTML 404 to Basic auth.
CLOUD_TRAFFIC = "cloud-traffic"
CLOUD_TRAFFIC_ENV = ("CLOUD_TRAFFIC_API_KEY", "CLOUD_TRAFFIC_API_SECRET")
CLOUD_TRAFFIC_HOST_ENV = ("CLOUD_TRAFFIC_API_HOST", "CONSOLE_HOST")

# The Illumio Console (https://<tenant>.illumio.ai) owns users, permissions,
# service accounts, API keys and the tenant's authentication settings. It
# authenticates with the PCE API key, so the only extra setting is its host.
CONSOLE = "console"
CONSOLE_ENV = ("CONSOLE_HOST", "API_KEY", "API_SECRET")


def _hidden() -> set[str]:
    return {f.strip() for f in os.getenv("MCP_HIDE_FEATURES", "").split(",") if f.strip()}


def feature_enabled(name: str) -> bool:
    if name in _hidden():
        return False
    if name == CLOUD:
        return all(os.getenv(v) for v in CLOUD_ENV)
    if name == CLOUD_TRAFFIC:
        return (any(os.getenv(v) for v in CLOUD_TRAFFIC_HOST_ENV)
                and all(os.getenv(v) for v in CLOUD_TRAFFIC_ENV))
    if name == CONSOLE:
        return all(os.getenv(v) for v in CONSOLE_ENV)
    return False
