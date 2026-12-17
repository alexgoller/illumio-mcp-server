"""Browser onboarding page for per-user PCE credentials.

GET  /setup  -> HTML form
POST /setup  -> Process form, write to keystore, show success page

Auth is handled by the JWTAuthMiddleware mounted at the app level, so by the
time these handlers run, request.state.user is populated.
"""
from __future__ import annotations

import html

from starlette.requests import Request
from starlette.responses import HTMLResponse, Response
from starlette.routing import Route

from ..pce import PCECredentials
from ..pce_host_guard import validate_pce_host, PCEHostRejected


_FORM_HTML = """\
<!doctype html>
<html><head>
<title>Illumio MCP - Register PCE Credentials</title>
<style>
  body {{ font-family: system-ui, sans-serif; max-width: 540px; margin: 3em auto; padding: 0 1em; color: #222; }}
  h1 {{ font-size: 1.4em; margin-bottom: 0.2em; }}
  .meta {{ color: #666; font-size: 0.9em; margin-bottom: 2em; }}
  label {{ display: block; margin-top: 1em; font-weight: 600; }}
  input {{ width: 100%; padding: 0.5em; font-size: 1em; box-sizing: border-box; border: 1px solid #ccc; border-radius: 4px; }}
  button {{ margin-top: 2em; padding: 0.7em 1.5em; font-size: 1em; background: #1f6feb; color: white; border: 0; border-radius: 4px; cursor: pointer; }}
  .note {{ background: #fff3cd; padding: 1em; border-radius: 4px; font-size: 0.9em; margin-top: 1em; }}
</style>
</head><body>
<h1>Register PCE Credentials</h1>
<div class="meta">Authenticated as <code>{sub}</code> via <code>{iss}</code></div>
<form method="post" action="/setup" autocomplete="off">
  <label>PCE Host (URL)<input name="pce_host" placeholder="https://your-pce.example.com" required></label>
  <label>PCE Port<input name="pce_port" type="number" value="8443" required></label>
  <label>PCE Org ID<input name="pce_org_id" type="number" value="1" required></label>
  <label>API Key<input name="api_key" required></label>
  <label>API Secret<input name="api_secret" type="password" required></label>
  <label>Label (optional)<input name="label" placeholder="e.g. EMEA-prod"></label>
  <label><input type="checkbox" name="tls_verify" value="1" checked> Verify TLS</label>
  <button type="submit">Register</button>
</form>
<div class="note">
  Credentials are stored encrypted at rest. They will be used to authenticate
  this MCP server to PCE on your behalf. To remove them later, call the
  <code>delete-pce-credentials</code> MCP tool or visit <a href="/setup">/setup</a> again.
</div>
</body></html>
"""

_DONE_HTML = """\
<!doctype html>
<html><head><title>Illumio MCP - Registered</title>
<style>body{font-family:system-ui,sans-serif;max-width:540px;margin:3em auto;padding:0 1em;}</style>
</head><body>
<h1>PCE credentials registered</h1>
<p>You can now close this tab and use the MCP server from your client.</p>
<p><a href="/setup">Update credentials</a></p>
</body></html>
"""


def build_setup_routes(keystore, role_config=None) -> list[Route]:
    async def get_setup(request: Request) -> Response:
        user = getattr(request.state, "user", None)
        if user is None:
            return HTMLResponse("Unauthorized", status_code=401)
        # HTML-escape sub/iss before interpolation — they come from a JWT
        # whose issuer we trust to validate but whose sub/iss values we
        # cannot trust to be HTML-safe (a malicious or malformed IdP could
        # issue tokens with markup in those fields).
        return HTMLResponse(_FORM_HTML.format(
            sub=html.escape(user.sub),
            iss=html.escape(user.iss),
        ))

    async def post_setup(request: Request) -> Response:
        user = getattr(request.state, "user", None)
        if user is None:
            return HTMLResponse("Unauthorized", status_code=401)
        # The same policy as register-pce-credentials, which this form
        # duplicates: operators and admins may register a PCE, and the host
        # goes through the SSRF guard before anything is stored. Without
        # either, a reader could point the server at any reachable address
        # (scan 2026-12, finding 8).
        from ..auth.roles import map_user_role, OPERATOR, ADMIN
        role = map_user_role(getattr(user, "groups", []) or [], role_config) if role_config is not None else ADMIN
        if role not in (OPERATOR, ADMIN):
            return HTMLResponse("Forbidden: registering a PCE needs the operator or admin role", status_code=403)
        form = await request.form()
        try:
            safe_host = validate_pce_host(str(form.get("pce_host", "")))
        except PCEHostRejected as e:
            return HTMLResponse(f"Rejected PCE host: {html.escape(str(e))}", status_code=400)
        try:
            creds = PCECredentials(
                host=safe_host,
                port=int(form["pce_port"]),
                org_id=int(form["pce_org_id"]),
                api_key=str(form["api_key"]),
                api_secret=str(form["api_secret"]),
                tls_verify=form.get("tls_verify") == "1",
            )
        except (KeyError, ValueError) as e:
            return HTMLResponse(f"Bad form: {e}", status_code=400)
        label = str(form.get("label") or "") or None
        keystore.put(sub=user.sub, iss=user.iss, creds=creds, label=label)
        return HTMLResponse(_DONE_HTML)

    return [
        Route("/setup", get_setup, methods=["GET"]),
        Route("/setup", post_setup, methods=["POST"]),
    ]
