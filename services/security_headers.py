"""Browser hardening headers for every MyScanner response, including the Content-Security-Policy.

The CSP allows scripts only from our own origin or with this response's nonce, so injected
inline code does not run. Templates mark their inline <script> blocks with nonce="{{ csp_nonce }}"
and use data-click/data-change attributes (static/page_actions.js) instead of on* handlers.

CSP_MODE: "report" (default) only reports what would be blocked, "enforce" blocks it, "off" sends none.
"""
import logging
import os
import secrets
import threading
import time
from urllib.parse import urlsplit

BASELINE = {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    # The QR scanner may read the camera from our own origin only.
    'Permissions-Policy': 'camera=(self), microphone=(), geolocation=(), payment=(), usb=()',
}
HSTS = 'max-age=31536000'
CSP_MODES = ('report', 'enforce', 'off')
REPORT_PATH = '/csp-report'
log = logging.getLogger('services.csp')


def csp_policy(nonce):
    return '; '.join([
        "default-src 'self'",
        f"script-src 'self' 'nonce-{nonce}'",
        # Style attributes stay allowed for now: far lower risk than scripts.
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src 'self' https://fonts.gstatic.com",
        "img-src 'self' data: blob:",
        # The password check asks Pwned Passwords from the browser with only the first 5 characters of the
        # SHA-1 hash (static/password_workspace.js); nothing else may be reached from a page.
        "connect-src 'self' https://api.pwnedpasswords.com",
        "media-src 'self' blob:",
        "worker-src 'self' blob:",
        "frame-src 'none'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
        f'report-uri {REPORT_PATH}',
        'report-to csp',
    ])


def csp_mode(environ=None):
    value = (os.environ if environ is None else environ).get('CSP_MODE', 'report').strip().lower()
    return value if value in CSP_MODES else 'report'


def request_nonce():
    """One random nonce per request, shared by the header and the templates."""
    from flask import g
    nonce = g.get('csp_nonce')
    if not nonce:
        nonce = g.csp_nonce = secrets.token_urlsafe(18)
    return nonce


def apply_security_headers(response, production, secure, mode='off', nonce=None):
    for name, value in BASELINE.items():
        response.headers.setdefault(name, value)
    # HSTS only over HTTPS in production; subdomains/preload need an owner decision.
    if production and secure:
        response.headers.setdefault('Strict-Transport-Security', HSTS)
    if mode != 'off' and nonce:
        name = 'Content-Security-Policy' if mode == 'enforce' else 'Content-Security-Policy-Report-Only'
        response.headers.setdefault(name, csp_policy(nonce))
        response.headers.setdefault('Reporting-Endpoints', f'csp="{REPORT_PATH}"')
    return response


class _Throttle:
    """At most `limit` logged reports per minute per worker, so reports can't flood the logs."""
    def __init__(self, limit=60):
        self.limit, self.window, self.count, self.lock = limit, 0, 0, threading.Lock()

    def allow(self):
        with self.lock:
            minute = int(time.time() // 60)
            if minute != self.window:
                self.window, self.count = minute, 0
            self.count += 1
            return self.count <= self.limit


def _clean(value, limit=80):
    return ''.join(ch for ch in str(value or '')[:limit] if ch.isprintable() and ch not in '"\\')


def summarize_report(body):
    """Only the directive, the blocked origin and the page path: no queries, no user data."""
    items = body if isinstance(body, list) else [body]
    out = []
    for item in items[:5]:
        if not isinstance(item, dict):
            continue
        data = item.get('csp-report') or item.get('body') or {}
        if not isinstance(data, dict):
            continue
        directive = data.get('effective-directive') or data.get('effectiveDirective') or data.get('violated-directive') or ''
        blocked = data.get('blocked-uri') or data.get('blockedURL') or ''
        page = data.get('document-uri') or data.get('documentURL') or ''
        parts = urlsplit(str(blocked)) if '://' in str(blocked) else None
        blocked = f'{parts.scheme}://{parts.hostname}' if parts and parts.hostname else str(blocked).split(':')[0]
        out.append({'directive': _clean(directive, 40), 'blocked': _clean(blocked),
                    'page': _clean(urlsplit(str(page)).path, 120)})
    return out


def init_security_headers(app):
    from flask import request
    mode = csp_mode()
    app.config['CSP_MODE'] = mode
    throttle = _Throttle()

    @app.context_processor
    def _csp_nonce():
        return {'csp_nonce': request_nonce()}

    @app.after_request
    def _security_headers(response):
        return apply_security_headers(response, app.config.get('SESSION_COOKIE_SECURE') is True,
                                      request.is_secure, app.config.get('CSP_MODE', 'off'), request_nonce())

    def csp_report():
        if (request.content_length or 0) <= 16384:
            body = request.get_json(force=True, silent=True)
            for item in summarize_report(body) if body is not None else []:
                if throttle.allow():
                    log.warning('csp-violation directive=%s blocked=%s page=%s',
                                item['directive'], item['blocked'], item['page'])
        return ('', 204)

    app.add_url_rule(REPORT_PATH, 'csp_report', csp_report, methods=['POST'])
    return app
