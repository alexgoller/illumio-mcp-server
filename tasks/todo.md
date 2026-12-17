# Security scan 2026-12-17 (codex/daybreak, rev 6a324a1) — 0.18.0

Decisions (Alex, 2026-12-17): F3 admin-only + confirm, Owner grants allowed;
F9 stays a documented gap; all in one release.

- [x] F2  Body-limit middleware (outermost; 413 before parsing; /setup,/confirm 64 KiB); /setup rate-limited
- [x] F5  JWKS: negative kid cache + single-flight refresh + validation in a thread with timeout; pre-auth per-IP limiter
- [x] F4  allow_redirects=False on PCE, Cloud and Console sessions
- [x] F8  /setup: validate_pce_host + operator/admin role, same as register-pce-credentials
- [x] F7  Tool deadline ContextVar; poll loops stop at it; per-subject in-flight cap
- [x] F1/F6  require_href(href, pce, collection) at every raw-HREF site; PCE_ORG_ID globals -> pce.org_id
- [x] F3  Console identity/credential mutations: _ADMIN_ONLY + requires_confirm
- [x] F9  Known-gaps entry refreshed with the scan reference (no code)
- [x] Docs: security-model.md scan section, configuration.md new vars, CHANGELOG 0.18.0 Security, version bump
- [x] Tests per finding; full suite; live: PCE/Cloud/Console/FQS still work with redirects off and href guard on
- [ ] PR, CI, merge, tag v0.18.0

## Review

All nine verified against the code first; none was a false positive on the
dataflow. Eight fixed, F9 left open by decision. The HREF guard is one
function applied at thirteen sites rather than per-tool checks; the body
limit is pure ASGI so it runs before Starlette builds a Request; the JWKS
fix keeps PyJWKClient and wraps it rather than replacing it. Live checks
on all three backends passed with redirects disabled. Suite result and
release in the PR.
