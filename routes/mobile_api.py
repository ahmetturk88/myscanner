"""API for the MyScanner mobile app, under /api/mobile/v1.

Every route here except sign-in is authorised by an app token in the
`Authorization: Bearer` header and by nothing else: the session cookie is never
read, so a browser visiting another site cannot act through these routes. That
is why this blueprint, and only it, is exempt from the cookie-based CSRF check.

Tools reuse the website's own endpoints, so quotas, validation and ownership
rules are identical for the app and the site.
"""
import json
from datetime import datetime, timezone

from flask import Blueprint, current_app, g, jsonify, redirect, request, session, url_for
from flask_login import current_user

from extensions import db
from logging_config import log_activity
from models import User
from services import mobile_auth

mobile_bp = Blueprint('mobile', __name__, url_prefix='/api/mobile/v1')
PUBLIC = {'mobile.login', 'mobile.oauth_start', 'mobile.oauth_exchange', 'mobile.providers', 'mobile.app_version',
          'mobile.pdf_download',  # the one-time link itself is the credential
          'mobile.help_guides'}  # public help text, the same as the website's /help pages

# The app's tool names, mapped to the website endpoints that do the work.
TOOLS = {
    # 'file' is the website's unified scan (antivirus, MalwareBazaar and the plain-language summary);
    # the older async_scan_file endpoint returns raw analyzer output with no summary. 'site' is the
    # website's evidence job; the older async_scan_site saved a report with no summary, so the app
    # showed no green, yellow or red verdict for websites.
    'url': 'api_url_analyze', 'site': 'api_site_scan', 'file': 'api_scan_file',
    'email': 'api_check_email', 'ip': 'api_check_ip',
    'domain': 'api_domain_lookup', 'subdomain': 'api_subdomain_finder', 'ssl': 'api_ssl_checker',
    'message': 'api_check_message', 'message-feedback': 'api_message_feedback',
    'message-finish': 'api_message_finish', 'qr-image': 'api_qr_image', 'qr-payload': 'api_qr_payload',
    # Since app 0.9.0 the password is checked on the phone; only the results come here (the old 'password'
    # tool, which sent the password itself, is gone: every app must be build 20 or newer).
    'password-summary': 'api_password_summary',
}


def _profile(user):
    from services.account_overview import daily_allowance
    return {'id': user.id, 'username': user.username, 'email': user.email, 'role': user.role,
            'allowance': daily_allowance(user)}


@mobile_bp.before_request
def require_app_token():
    if request.endpoint in PUBLIC:
        return None
    user = mobile_auth.authenticate(mobile_auth.bearer(request.headers.get('Authorization')))
    if user is None:
        return jsonify(error='Your session has ended. Please sign in again.'), 401, {'WWW-Authenticate': 'Bearer'}
    g._login_user = user  # Flask-Login's current user for this request; the cookie is not consulted
    return None


def _localise_plain(value, lang):
    """Every report summary under a 'plain' key, translated; everything else as it was."""
    from services.report_i18n import translate_plain
    if isinstance(value, dict):
        return {key: translate_plain(item, lang) if key == 'plain' and isinstance(item, dict) and 'headline' in item
                else _localise_plain(item, lang) for key, item in value.items()}
    if isinstance(value, list):
        return [_localise_plain(item, lang) for item in value]
    return value


@mobile_bp.after_request
def localise_reports(response):
    """Plain-language summaries in the app's language (Accept-Language: tr or ar); English otherwise."""
    try:
        from services.report_i18n import CATALOGS, preferred_language
        from services.site_i18n import APP_LANGUAGES
        lang = preferred_language(request.headers.get('Accept-Language'))
        # A language reaches the app only with the app's own screens in it (see APP_LANGUAGES).
        if (lang not in CATALOGS or lang not in APP_LANGUAGES or response.status_code != 200 or response.is_streamed
                or response.mimetype != 'application/json' or response.direct_passthrough):
            return response
        data = json.loads(response.get_data(as_text=True))
        localised = _localise_plain(data, lang)
        if localised == data:
            return response
        response.set_data(json.dumps(localised, ensure_ascii=False))  # set_data also updates Content-Length
        vary = response.headers.get('Vary')
        if 'accept-language' not in (vary or '').lower():
            response.headers['Vary'] = f'{vary}, Accept-Language' if vary else 'Accept-Language'
    except Exception:
        current_app.logger.warning('Could not translate a report summary', exc_info=True)
    return response


def _call(endpoint, **kwargs):
    """Run a website endpoint for the signed-in app user."""
    return current_app.view_functions[endpoint](**kwargs)


# ---------------------------------------------------------------- account

@mobile_bp.route('/auth/login', methods=['POST'])
def login():
    from services.auth_rate_limit import AuthRateLimited, check_auth_request
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    email = str(data.get('email') or '').strip().lower()
    password = data.get('password')
    if not email or not isinstance(password, str) or not password:
        return jsonify(error='Enter your email and password.'), 400
    try:
        check_auth_request('login', request.remote_addr or 'unknown', email)
    except AuthRateLimited as limited:
        return jsonify(error='Too many sign-in attempts. Please wait and try again.'), 429, {'Retry-After': str(limited.retry_after)}
    user = User.query.filter_by(email=email).first()
    if user is None or not user.check_password(password):
        if user is None:
            User.waste_password_check(password)  # same timing as a wrong password
        current_app.logger.warning('Failed app sign-in attempt')
        return jsonify(error='Invalid email or password.'), 401
    if not user.is_verified:
        return jsonify(error='Please verify your email address first. Open the link we sent you, or sign in on the website to get a new one.'), 403
    token, expires = mobile_auth.issue(user, data.get('device'))
    user.last_login = datetime.now(timezone.utc).replace(tzinfo=None)
    db.session.commit()
    log_activity(user.username, 'login', 'Signed in to the mobile app')
    return jsonify(token=token, expires_at=expires.isoformat() + 'Z', user=_profile(user))


@mobile_bp.route('/auth/oauth/<provider>')
def oauth_start(provider):
    """Begin Google/GitHub sign-in in the phone's browser; the callback returns a code to the app."""
    from services.oauth_login import OAuthError, start
    redirect_uri = request.args.get('redirect', '')
    challenge = request.args.get('challenge', '')
    if not mobile_auth.APP_REDIRECT.match(redirect_uri) or not mobile_auth.CHALLENGE.match(challenge):
        return jsonify(error='Invalid sign-in request'), 400
    session['mobile_oauth'] = {'provider': provider, 'redirect': redirect_uri, 'challenge': challenge}
    try:
        return redirect(start(provider, url_for('oauth_callback', provider=provider, _external=True), session))
    except OAuthError as error:
        session.pop('mobile_oauth', None)
        return redirect(mobile_auth.app_return(redirect_uri, error=str(error)))


@mobile_bp.route('/auth/oauth/exchange', methods=['POST'])
def oauth_exchange():
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    user = mobile_auth.redeem_code(data.get('code'), data.get('verifier'))
    if user is None:
        return jsonify(error='Sign-in expired. Please try again.'), 401
    token, expires = mobile_auth.issue(user, data.get('device'))
    log_activity(user.username, 'login', 'Mobile app sign-in completed')
    return jsonify(token=token, expires_at=expires.isoformat() + 'Z', user=_profile(user))


@mobile_bp.route('/auth/providers')
def providers():
    from services.oauth_login import enabled_providers
    return jsonify(providers=enabled_providers())


@mobile_bp.route('/help')
@mobile_bp.route('/help/<slug>')
def help_guides(slug=None):
    """The 'What happened?' guides (#141) in one language, public, so their text can change without an app build."""
    from services import help_guides as guides
    from services.report_i18n import preferred_language
    lang = (request.args.get('lang') or '').lower()
    lang = lang if lang in ('en', 'ar', 'tr') else preferred_language(request.headers.get('Accept-Language'))
    lang = lang if lang in ('en', 'ar', 'tr') else 'en'
    if slug is None:
        body = {'index': guides.localise(guides.INDEX, lang),
                'guides': [{key: guides.localise(item[key], lang) for key in ('slug', 'icon', 'title', 'summary')}
                           for item in guides.GUIDES]}
    else:
        guide = guides.guide(slug)
        if guide is None:
            return jsonify(error='Not found'), 404
        body = {'index': guides.localise(guides.INDEX, lang), 'guide': guides.localise(guide, lang),
                'tools': guides.localise({name: guides.TOOL_TITLES[name] for name in guide['tools']}, lang)}
    response = jsonify(lang=lang, **body)
    response.headers['Cache-Control'] = 'public, max-age=600'
    response.headers['Vary'] = 'Accept-Language'
    return response


@mobile_bp.route('/app/version')
def app_version():
    """Whether this build of the app should update (services/app_release.py); asked before sign-in too."""
    from services.app_release import policy
    build = request.args.get('build', '')
    response = jsonify(policy(int(build) if build.isdigit() else None))
    response.headers['Cache-Control'] = 'no-store'
    return response


@mobile_bp.route('/auth/logout', methods=['POST'])
def logout():
    mobile_auth.revoke(mobile_auth.bearer(request.headers.get('Authorization')))
    return jsonify(ok=True)


@mobile_bp.route('/me')
def me():
    return jsonify(user=_profile(current_user))


@mobile_bp.route('/account/delete', methods=['POST'])
def delete_account():
    from services.account_deletion import delete_account as remove, matches
    data = request.get_json(silent=True)
    if not matches(current_user, data.get('confirm_email') if isinstance(data, dict) else None):
        return jsonify(error='Type your account email address to confirm.'), 400
    user_id = current_user.id
    remove(user_id)
    log_activity(None, 'account_deleted', f'Account #{user_id} deleted from the mobile app')
    return jsonify(ok=True)


# ---------------------------------------------------------------- tools and reports

@mobile_bp.route('/tools/<name>', methods=['POST'])
def tool(name):
    if name not in TOOLS:
        return jsonify(error='Unknown tool'), 404
    return _call(TOOLS[name])


@mobile_bp.route('/scans/recent')
def recent_scans():
    return _call('api_recent_scans')


@mobile_bp.route('/reports/recent')
def recent_reports():
    """Every tool's checks, each with its kind (the older /scans/recent stays links only for older app versions)."""
    return _call('api_recent_reports')


@mobile_bp.route('/account/history', methods=['GET', 'POST'])
def history_settings():
    return _call('api_history_settings')


@mobile_bp.route('/account/history/clear', methods=['POST'])
def clear_history():
    return _call('api_clear_history')


@mobile_bp.route('/reports/saved/<int:report_id>')
def saved_report(report_id):
    return _call('api_saved_report', report_id=report_id)


@mobile_bp.route('/reports/saved/<int:report_id>/delete', methods=['POST'])
def delete_saved_report(report_id):
    return _call('api_delete_saved_report', report_id=report_id)


@mobile_bp.route('/shares', methods=['GET', 'POST'])
def shares():
    """share-link-v1: the user's public report links, and making one (the website's endpoint)."""
    return _call('api_shares')


@mobile_bp.route('/shares/<int:link_id>/revoke', methods=['POST'])
def revoke_share(link_id):
    return _call('api_revoke_share', link_id=link_id)


@mobile_bp.route('/scans/<int:scan_id>/status')
def scan_status(scan_id):
    return _call('api_scan_status', scan_id=scan_id)


@mobile_bp.route('/scans/<int:scan_id>')
def scan_result(scan_id):
    return _call('api_scan_result', scan_id=scan_id)


@mobile_bp.route('/scans/<int:scan_id>/analysis')
def scan_analysis(scan_id):
    return _call('api_url_analysis', scan_id=scan_id)


@mobile_bp.route('/scans/<int:scan_id>/screenshot')
def scan_screenshot(scan_id):
    return _call('api_scan_screenshot', scan_id=scan_id)


@mobile_bp.route('/site-screenshots/<name>')
def site_screenshot(name):
    """A website report's front-page preview: the owner's only, never cached (the website's endpoint)."""
    return _call('api_site_screenshot', name=name)


@mobile_bp.route('/tasks/<task_id>')
def task(task_id):
    return _call('task_status', task_id=task_id)


# ---------------------------------------------------------------- PDF reports
# The app has no file storage of its own, so it opens a PDF in the phone's browser. The PDF is built
# here for the signed-in user (the website's own export routes, so the same receipts and ownership
# checks), kept for a few minutes under a random one-time link, and deleted when it is fetched.
PDF_EXPORTS = {'site': 'report_pdf.download_site_pdf', 'email': 'report_pdf.download_email_pdf',
               'file': 'file_pdf.download_file_pdf', 'message': 'api_message_pdf'}
PDF_LINK_SECONDS = 300
PDF_PENDING_MAX = 200            # links waiting to be opened, across all users: bounds the tmpfs
PDF_MAX_BYTES = 15 * 1024 * 1024
PDF_PER_USER = (20, 600)         # PDFs one app user may request per ten minutes


def _pdf_folder():
    import os
    import tempfile
    folder = os.path.join(tempfile.gettempdir(), 'myscanner-pdf')
    os.makedirs(folder, mode=0o700, exist_ok=True)
    return folder


def _pdf_link(response):
    """Store the PDF a website export route returned; answer with its one-time link."""
    import os
    import secrets
    import time
    from flask import make_response
    response = make_response(response)  # views may return (body, status)
    if response.mimetype != 'application/pdf' or response.status_code != 200:
        return response if response.status_code >= 400 else (jsonify(error='This report can’t be exported as a PDF.'), 404)
    response.direct_passthrough = False
    data = response.get_data()
    if not data.startswith(b'%PDF') or len(data) > PDF_MAX_BYTES:
        return jsonify(error='This report can’t be exported as a PDF.'), 422
    folder = _pdf_folder()
    now = time.time()
    pending = 0
    for name in os.listdir(folder):  # links nobody opened
        path = os.path.join(folder, name)
        try:
            if now - os.path.getmtime(path) > PDF_LINK_SECONDS:
                os.remove(path)
            else:
                pending += 1
        except OSError:
            pass
    if pending >= PDF_PENDING_MAX:
        return jsonify(error='PDF export is busy right now. Please try again in a few minutes.'), 503, {'Retry-After': '60'}
    token = secrets.token_hex(24)
    # Created owner-only and exclusively: a token collision or a pre-made file can't be overwritten.
    descriptor = os.open(os.path.join(folder, token + '.pdf'), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, 'wb') as handle:
        handle.write(data)
    return jsonify(url=f'/api/mobile/v1/pdf/{token}', expires_in=PDF_LINK_SECONDS)


def _pdf_allowance():
    """None while this user may make another PDF; the 429 answer once they have made too many."""
    from services.auth_rate_limit import AuthRateLimited, consume_limit
    try:
        consume_limit('mobile-pdf', str(current_user.id), *PDF_PER_USER)
    except AuthRateLimited as error:
        return jsonify(error='Too many PDFs in a short time. Please try again in a few minutes.'), 429, {'Retry-After': str(error.retry_after)}
    return None


@mobile_bp.route('/reports/<kind>/pdf', methods=['POST'])
def report_pdf(kind):
    if kind not in PDF_EXPORTS:
        return jsonify(error='Unknown report'), 404
    return _pdf_allowance() or _pdf_link(_call(PDF_EXPORTS[kind]))


@mobile_bp.route('/scans/<int:scan_id>/pdf', methods=['POST'])
def scan_pdf(scan_id):
    return _pdf_allowance() or _pdf_link(_call('download_pdf', scan_id=scan_id))


@mobile_bp.route('/pdf/<token>')
def pdf_download(token):
    import io
    import os
    import re
    import time
    from flask import send_file
    if not re.fullmatch(r'[0-9a-f]{48}', token):
        return jsonify(error='This link has expired.'), 404
    path = os.path.join(_pdf_folder(), token + '.pdf')
    try:
        fresh = time.time() - os.path.getmtime(path) <= PDF_LINK_SECONDS
        with open(path, 'rb') as handle:
            data = handle.read()
        os.remove(path)
    except OSError:
        return jsonify(error='This link has expired.'), 404
    if not fresh:
        return jsonify(error='This link has expired.'), 404
    response = send_file(io.BytesIO(data), mimetype='application/pdf', as_attachment=True,
                         download_name='myscanner-report.pdf', max_age=0)
    response.headers['Cache-Control'] = 'private, no-store'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'   # the link must not travel on to another site
    response.headers['X-Robots-Tag'] = 'noindex, nofollow'
    return response


# ---------------------------------------------------------------- AI assistant

@mobile_bp.route('/ai/contexts', methods=['POST'])
def ai_create_context():
    return _call('api_ai_create_context')


@mobile_bp.route('/ai/contexts/<context_id>')
def ai_context(context_id):
    return _call('api_ai_get_context', context_id=context_id)


@mobile_bp.route('/ai/contexts/<context_id>/explain', methods=['POST'])
def ai_explain(context_id):
    return _call('api_ai_explain', context_id=context_id)


@mobile_bp.route('/ai/contexts/<context_id>/chat', methods=['POST'])
def ai_chat(context_id):
    return _call('api_ai_chat', context_id=context_id)


@mobile_bp.route('/ai/assistant', methods=['POST'])
def ai_assistant():
    return _call('api_ai_general')
