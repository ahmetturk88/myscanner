# Runtime security configuration

Set APP_ENV=production on the VPS web process and all Celery processes.
Render services explicitly use production mode in render.yaml.

Set the same private SECRET_KEY on the web, worker, and Beat services.
Generate it locally with:
python -c "import secrets; print(secrets.token_urlsafe(48))"

Store it in the hosting environment, never in Git. Production refuses missing,
known placeholder, or shorter-than-32-character keys. Changing the key invalidates
existing sessions, remember-me cookies, and email-verification tokens.

Production disables Flask debug mode and requires HTTPS for session and remember-me
cookies. Terminate TLS at the web reverse proxy before launch.

Local development defaults to HTTP-compatible cookies and debug off.
FLASK_DEBUG=1 explicitly enables local debugging. Use a private local SECRET_KEY
in an ignored .env file to keep sessions and verification tokens across restarts.
If no usable local key exists, each process generates its own temporary key;
this fallback is only suitable for one local process, not production.

This change does not configure TLS, reverse-proxy trust, or the complete VPS deployment.

## Content-Security-Policy

`services/security_headers.py` sends a CSP on every response. Scripts run only from our own origin or with
the response's random nonce; inline `on*` handlers are not used (buttons use `data-click`, `data-change`,
`data-input` or `data-enter` with `static/page_actions.js`, and each page registers the functions it allows).
Icons are served from `static/vendor/fontawesome-6.5.0` (solid set only); only Google Fonts come from outside.

`CSP_MODE` (set in `compose.vps.yml`):

- `report` (default): the browser blocks nothing and reports what the policy would block to `/csp-report`.
- `enforce`: the browser blocks it.
- `off`: no CSP header.

Reports are logged as `csp-violation directive=... blocked=... page=...` with only the blocked origin and the
page path (no query strings), at most 60 lines a minute per worker. To read them on the VPS:
`dc logs --since 24h web | grep csp-violation | sort | uniq -c | sort -rn | head`.
Switch to `enforce` once that shows nothing that matters. New templates must put `nonce="{{ csp_nonce }}"` on
inline `<script>` blocks; `tests/test_content_security_policy.py` checks this.
