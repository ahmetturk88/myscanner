import os
from dotenv import load_dotenv
if os.getenv('APP_ENV', '').lower() != 'production' and os.getenv('RENDER', '').lower() != 'true':
    load_dotenv()

from extensions import db, login_manager, bcrypt
from flask import Flask, render_template, request, jsonify, redirect, url_for, flash, send_file, session, Response, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from itsdangerous import URLSafeTimedSerializer
from markupsafe import Markup
from datetime import datetime, timedelta
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, PageBreak
from reportlab.lib.units import cm
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
from io import BytesIO
import requests
import threading
import secrets
import time
import json
import hashlib
import hmac
import re
import socket
import dns.resolver
import smtplib
import Levenshtein
import redis
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from email_validator import validate_email, EmailNotValidError
from typing import Any
from services.domain_analyzer import DomainAnalyzer
from services.site_analyzer import SiteAnalyzer
from services.url_analyzer import URLDeepAnalyzer
from services.subdomain_finder import SubdomainFinder
from services.password_analyzer import PasswordAnalyzer
from services.social import SOCIAL_LINKS
from services.ai_receipts import with_ai_receipt
from models import User, Scan
from models import User, Scan, LogEntry
from services.ip_analyzer import IPAnalyzer
from services.domain_analyzer import DomainAnalyzer
from services.ssl_analyzer import SSLAnalyzer
from services.web_scan_request import validate_web_scan_request
from services.file_deep_analyzer import FileDeepAnalyzer  # ✅ صحيح
from werkzeug.utils import secure_filename
from celery.result import AsyncResult
from celery_app import celery, make_celery
import uuid
from tasks import scan_file_task, scan_site_task, batch_scan_task, scan_url_task, bulk_email_task
from services.permissions import check_permission, reserve_request_quota
from services.daily_quota import refund_after_failure
from models.async_scan_task import AsyncScanTask
from services.safe_http import PublicHTTPSession, UnsafeTargetError
from services.task_dispatch import enqueue_owned_task
from services.upload_validation import (FILE_MAX_SIZE, UploadValidationError, store_validated_upload,
    remove_temporary_upload)
from werkzeug.exceptions import RequestEntityTooLarge
from datetime import datetime, timedelta, timezone
from logging_config import log_activity
from services.vulnerability_scanner.scan_orchestrator import get_orchestrator
from services.vulnerability_scanner.report_generator import get_report_generator
from models.vulnerability import VulnerabilityScan, Vulnerability, ScanConfig
import resend
from typing import Optional
from services.pdf_report_generator import generate_vulnerability_report


# ================================================================
# Initialization
# ================================================================
app = Flask(__name__)
app.jinja_env.globals['social_links'] = SOCIAL_LINKS
app.jinja_env.globals['play_store_url'] = 'https://play.google.com/store/apps/details?id=com.myscanners.app'
from services.error_reporting import init_error_reporting, report_exception
init_error_reporting('web')
from logging_config import setup_logging

# ================================================================
# CSRF Protection (أضيفي هذا هنا)
# ================================================================
from flask_wtf.csrf import CSRFProtect, CSRFError
csrf = CSRFProtect()
csrf.init_app(app)


# ================================================================
# Config
# ================================================================
from services.runtime_security import security_settings
app.config.update(security_settings())
from services.trusted_proxy import configure_trusted_proxy, render_edge_candidate
trusted_proxy = configure_trusted_proxy(app)
from services.security_headers import init_security_headers
init_security_headers(app)
csrf.exempt(app.view_functions['csp_report'])
# Website language: pages render in English and are translated after rendering (services/site_i18n.py).
from services.site_i18n import client_catalog, current_language, localise_response
app.after_request(localise_response)
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'sqlite:///site.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
# Allow a 50 MB scanned file plus bounded multipart overhead (Caddy allows the same).
app.config['MAX_CONTENT_LENGTH'] = 51 * 1024 * 1024

@app.errorhandler(CSRFError)
def csrf_failure(error):
    message = 'Your session security token is missing or expired. Refresh the page and try again.'
    if request.path.startswith(('/api/', '/vulnerability/')) or request.is_json:
        return jsonify({'error': message, 'code': 'csrf_failed'}), 400
    return render_template('csrf_error.html', message=message), 400

@app.errorhandler(UnsafeTargetError)
def unsafe_scan_target(error):
    return jsonify({"error": str(error)}), 400

@app.errorhandler(UploadValidationError)
def invalid_upload(error):
    return jsonify({'error': str(error)}), error.status_code

@app.errorhandler(RequestEntityTooLarge)
def oversized_request(error):
    return jsonify({'error': 'Upload request too large.'}), 413

ABSTRACT_API_KEY = os.getenv('ABSTRACT_API_KEY')
from services.provider_credentials import abuseipdb_key, resend_key
ABUSEIPDB_API_KEY = abuseipdb_key()
# Direct SMTP recipient probes need outbound port 25, which many hosts block.
SMTP_PROBE_ENABLED = os.getenv('EMAIL_SMTP_PROBE', 'on').strip().lower() in ('1', 'true', 'on', 'yes')
RESEND_API_KEY = resend_key()
# File Scanner Settings
UPLOAD_FOLDER = 'temp_uploads'
MAX_FILE_SIZE = FILE_MAX_SIZE  # any file type; the analyzer identifies files by their bytes

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
# ================================================================
# Email Checker Constants & Lists
# ================================================================
from constants import DISPOSABLE_DOMAINS, FREE_DOMAINS
# ================================================================
# Advanced Email Checker Class
# ================================================================

from services.email_checker import AdvancedEmailChecker

# ================================================================
# Redis Cache Setup (Disabled - no Redis server)
# ================================================================
redis_client = None
print("[REDIS] Disabled - running without cache")
from logging_config import setup_logging, log_activity, log_performance, log_error
setup_logging(app)
# ================================================================
# Extensions
# ==============================================================

db.init_app(app)
make_celery(app)
from flask_migrate import Migrate    
migrate = Migrate(app, db)        
login_manager.init_app(app)
bcrypt.init_app(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Please log in to access this page.'
login_manager.login_message_category = 'warning'

@login_manager.user_loader
def load_user(user_id):
    return User.from_login_id(user_id)  # "id:mark": a password change signs out every browser

serializer = URLSafeTimedSerializer(app.config['SECRET_KEY'])

def reset_daily_scans():
    from services.permissions import reset_daily_scans as reset_expired
    with app.app_context():
        return reset_expired()

# ================================================================
# Email Helper (Resend API)
# ================================================================

import smtplib
import threading
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

# ================================================================
# Email Helper (Resend API) - Updated Version
# ================================================================

import resend

# تأكد من تعيين مفتاح Resend
resend.api_key = RESEND_API_KEY

# ثوابت البريد الإلكتروني
FROM_EMAIL = os.getenv('FROM_EMAIL', 'info@myscanners.com')
FROM_NAME = os.getenv('FROM_NAME', 'MyScanner Security')


def send_email(to_email: str, subject: str, body: str,
               html_body: Optional[str] = None, reply_to: Optional[str] = None) -> bool:
    """
    إرسال إيميل عبر Resend API مع دعم HTML
    ملاحظة: تم تحويلها إلى إرسال متزامن (synchronous) بدلاً من thread منفصل،
    لأن الـ daemon thread كان يُقتل على Render قبل أن ينفّذ resend.Emails.send()
    عندما يُعاد تدوير الـ worker مباشرة بعد إرسال الاستجابة — وهذا كان يفسر
    عدم ظهور أي [EMAIL] أو [EMAIL ERROR] في اللوج رغم أن الكود يبدو صحيحاً.
    """
    try:
        params = {
            "from": f"{FROM_NAME} <{FROM_EMAIL}>",
            "to": [to_email],
            "subject": subject,
            "text": body,
        }
        if html_body:
            params["html"] = html_body
        if reply_to:
            params["reply_to"] = [reply_to]

        resp = resend.Emails.send(params)
        app.logger.info(f"[EMAIL] Sent to {to_email} | ID: {resp.get('id')}")
        return True

    except Exception as e:
        app.logger.error(f"[EMAIL ERROR] {to_email}: {str(e)}")
        return False


def _email_language():
    from services.site_i18n import current_language
    try:
        return current_language()
    except RuntimeError:  # outside a request
        return 'en'


def send_verification_email(user):
    from services.account_emails import account_email
    token = serializer.dumps(user.email, salt='email-verify')
    base_url = os.getenv('BASE_URL', 'https://myscanners.com')
    subject, html_body, body = account_email('verify', _email_language(), user.display_name, f"{base_url}/verify/{token}")
    send_email(user.email, subject, body, html_body)

def _reset_fingerprint(user):
    # Binds a reset link to the current password hash: once the password
    # changes, every earlier link (including the one just used) is invalid.
    return hashlib.sha256(user.password_hash.encode()).hexdigest()[:32]


def password_policy_errors(password):
    errors = []
    if len(password) < 8:
        errors.append('at least 8 characters')
    if not re.search(r'[A-Z]', password):
        errors.append('at least one uppercase letter')
    if not re.search(r'[a-z]', password):
        errors.append('at least one lowercase letter')
    if not re.search(r'[0-9]', password):
        errors.append('at least one number')
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        errors.append('at least one special character')
    return errors


def send_reset_email(user):
    from services.account_emails import account_email
    token = serializer.dumps({'email': user.email, 'fp': _reset_fingerprint(user)}, salt='password-reset')
    base_url = os.getenv('BASE_URL', 'https://myscanners.com')
    subject, html_body, body = account_email('reset', _email_language(), user.display_name, f"{base_url}/reset-password/{token}")
    send_email(user.email, subject, body, html_body)


def send_account_exists_email(user):
    from services.account_emails import account_email
    base_url = os.getenv('BASE_URL', 'https://myscanners.com')
    subject, html_body, body = account_email('exists', _email_language(), user.display_name, f'{base_url}/login')
    send_email(user.email, subject, body, html_body)


def send_password_changed_email(user):
    from services.account_emails import account_email
    base_url = os.getenv('BASE_URL', 'https://myscanners.com')
    subject, html_body, body = account_email('changed', _email_language(), user.display_name, f'{base_url}/login',
                                             when=datetime.utcnow(), tone='#fbbf24')
    send_email(user.email, subject, body, html_body)

# ================================================================
# Database Models
# ================================================================


# ================================================================
# URL Scan in Background - الإصدار الجديد
# يستخدم: URLDeepAnalyzer + url.vet
# ================================================================



from routes.tip_routes import tip_bp
app.register_blueprint(tip_bp)

from routes.sandbox_routes import sandbox_bp
app.register_blueprint(sandbox_bp)

from routes.vuln_routes import vuln_bp
app.register_blueprint(vuln_bp)

from services.runtime_health import health_bp
app.register_blueprint(health_bp)
from routes.file_pdf import file_pdf_bp
app.register_blueprint(file_pdf_bp)
from routes.report_pdf import report_pdf_bp
app.register_blueprint(report_pdf_bp)
from routes.business import business_bp
app.register_blueprint(business_bp)

# Mobile app API: authorised only by app tokens in the Authorization header,
# never by the session cookie, so the cookie-based CSRF check does not apply.
from routes.mobile_api import mobile_bp
csrf.exempt(mobile_bp)
app.register_blueprint(mobile_bp)

# ================================================================
# Auth Routes
# ================================================================

from services.auth_rate_limit import AuthRateLimited, check_auth_request, check_verification_send, consume_limit
from sqlalchemy.exc import SQLAlchemyError


@app.before_request
def protect_auth_requests():
    if request.method == 'POST' and request.endpoint in {'login', 'register', 'forgot_password'} and not current_user.is_authenticated:
        try:
            # Middleware applies forwarded addresses only for configured
            # trusted peers. Direct clients cannot spoof this identity.
            check_auth_request(request.endpoint, request.remote_addr or 'unknown',
                               request.form.get('email', '').strip().lower())
        except SQLAlchemyError:
            app.logger.error('Authentication rate-limit storage unavailable')
            return render_template('auth_rate_limit.html', unavailable=True, retry_after=60), 503, {'Retry-After': '60'}


@app.errorhandler(AuthRateLimited)
def auth_rate_limited(error):
    return render_template('auth_rate_limit.html', unavailable=False, retry_after=error.retry_after), 429, {'Retry-After': str(error.retry_after)}


@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email    = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        confirm  = request.form.get('confirm_password', '')

        # التحقق من الحقول
        if not username or not email or not password:
            flash('All fields are required.', 'danger')
            return redirect(url_for('register'))

        # التحقق من تطابق كلمة المرور
        if password != confirm:
            flash('Passwords do not match.', 'danger')
            return redirect(url_for('register'))

        # التحقق من قوة كلمة المرور
        password_errors = password_policy_errors(password)
        if password_errors:
            flash('Password must have at least 8 characters, an uppercase letter, a lowercase letter, a number and a symbol.', 'danger')
            return redirect(url_for('register'))

        if '@' in username:
            # The name shows in greetings and on screen: an email address there would show the address to anyone nearby.
            flash('Your username can’t be an email address. Choose a name without “@”.', 'danger')
            return redirect(url_for('register'))

        if User.query.filter_by(username=username).first():
            flash('Username already taken.', 'danger')
            return redirect(url_for('register'))

        # An address that already has an account gets the same answer as a new one, so this page never tells
        # anyone who has an account here; the address's owner is told by email instead (a new verification link
        # when that account was never verified). Over the email limit, nothing is sent and the answer stays the same.
        existing = User.query.filter_by(email=email).first()
        if existing is not None:
            User.waste_password_check(password)  # a new account hashes its password: the same work, the same timing
            try:
                check_verification_send(existing.id)
                (send_account_exists_email if existing.is_verified else send_verification_email)(existing)
            except AuthRateLimited:
                pass
            flash('Account created! Please check your email to verify your account before logging in.', 'success')
            return redirect(url_for('login'))

        # إنشاء مستخدم جديد
        user = User(username=username, email=email)
        user.set_password(password)
        user.is_verified = False
        user.role = 'user'  # دور افتراضي
        
        # تعيين الحدود الافتراضية للمستخدم الجديد
        user.site_scan_remaining = 10
        user.file_scan_remaining = 5
        user.url_analyzer_remaining = 10
        user.email_check_remaining = 15
        user.ip_check_remaining = 15
        user.domain_lookup_remaining = 15
        user.ssl_check_remaining = 15
        user.subdomain_finder_remaining = 5
        user.password_check_remaining = 15
        user.ai_assistant_remaining = 10
        
        db.session.add(user)
        db.session.commit()
        check_verification_send(user.id)
        send_verification_email(user)

        flash('Account created! Please check your email to verify your account before logging in.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')

@app.route('/verify/<token>')
def verify_email(token):
    try:
        email = serializer.loads(token, salt='email-verify', max_age=3600)
    except Exception:
        flash('Verification link is invalid or has expired.', 'danger')
        return redirect(url_for('login'))

    user = User.query.filter_by(email=email).first()
    if not user:
        flash('User not found.', 'danger')
        return redirect(url_for('login'))

    if user.is_verified:
        flash('Account already verified. Please log in.', 'info')
    else:
        user.is_verified = True
        db.session.commit()
        logout_user()
        flash('Email verified! You can now log in.', 'success')

    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        email    = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        remember = request.form.get('remember') == 'on'

        # التحقق من وجود البريد
        user = User.query.filter_by(email=email).first()

        # An unknown address takes as long as a wrong password, so the answer's timing doesn't tell who has an
        # account; the log never names the address.
        if user is None or not user.check_password(password):
            if user is None:
                User.waste_password_check(password)
            app.logger.warning('Failed website sign-in attempt')
            flash('Invalid email or password.', 'danger')
            return redirect(url_for('login'))

        # ✅ التحقق من أن الحساب مفعّل
        # (تم إصلاح باگ الإزاحة هنا: كانت السطور التالية تنفذ دائماً
        # بغض النظر عن حالة is_verified، مما كان يمنع أي مستخدم من تسجيل
        # الدخول ويعيد إرسال إيميل التفعيل في كل مرة)
        if not user.is_verified:
            check_verification_send(user.id)
            flash('Please verify your email address before logging in. A new verification link has been sent to your email.', 'warning')
            send_verification_email(user)  # إعادة إرسال رابط التفعيل
            return redirect(url_for('login'))

        # تسجيل الدخول الناجح
        login_user(user, remember=remember)
        
        # تحديث آخر تسجيل دخول
        user.last_login = datetime.utcnow()
        db.session.commit()
        
        # تسجيل النشاط
        log_activity(user.username, 'login', f'Logged in from {request.remote_addr}')
        
        # No "Welcome back" notice: the workspace page already greets the user by name.
        
        next_page = request.args.get('next')
        from services.login_redirect import safe_login_redirect
        return redirect(safe_login_redirect(next_page, url_for('dashboard')))

    return render_template('login.html')

SITE_URL = os.getenv('BASE_URL', 'https://myscanners.com').rstrip('/')
PUBLIC_PAGES = ('landing', 'about', 'scams', 'help_index', 'business.landing', 'business.free_check', 'pro', 'contact', 'privacy', 'terms', 'register', 'login')


@app.context_processor
def inject_site_url():
    return {'site_url': SITE_URL}


@app.context_processor
def inject_site_language():
    from urllib.parse import urlencode

    def lang_url(code):
        args = {key: value for key, value in request.args.items() if key != 'lang'}
        args['lang'] = code
        return request.path + '?' + urlencode(args)
    from services.site_i18n import PUBLIC_LANGUAGES, direction
    lang = current_language()
    catalog = client_catalog(lang) if lang != 'en' else None
    # A language still in review shows in the switcher only to whoever opened it with ?lang=.
    languages = PUBLIC_LANGUAGES + ((lang,) if lang not in PUBLIC_LANGUAGES else ())
    return {'site_lang': lang, 'lang_url': lang_url, 'i18n_version': catalog[1] if catalog else '',
            'site_languages': languages, 'site_dir': direction(lang)}


@app.route('/i18n/<lang>.js')
def site_i18n_catalog(lang):
    """The translation catalog for static/site_i18n.js; versioned, so it can be cached for long."""
    catalog = client_catalog(lang) if lang != 'en' else None
    if not catalog:
        return Response('', status=404, mimetype='text/javascript')
    response = Response(catalog[0], mimetype='text/javascript')
    response.headers['Cache-Control'] = 'public, max-age=604800'
    return response


@app.route('/robots.txt')
def robots_txt():
    body = '\n'.join(['User-agent: *', 'Disallow: /admin', 'Disallow: /api/', 'Disallow: /result/', 'Disallow: /isletme/panel', '',
                      f'Sitemap: {SITE_URL}/sitemap.xml', ''])
    return Response(body, mimetype='text/plain')


@app.route('/sitemap.xml')
def sitemap_xml():
    # Each page in every public language (English without ?lang=); see services/site_i18n.py.
    from services.scam_guides import GUIDES
    pages = [url_for(name) for name in PUBLIC_PAGES] + [url_for('scam_guide', slug=guide['slug']) for guide in GUIDES]
    from services.help_guides import SLUGS as HELP_SLUGS
    pages += [url_for('help_guide', slug=slug) for slug in HELP_SLUGS]
    from services.site_i18n import PUBLIC_LANGUAGES
    suffixes = [''] + [f'?lang={code}' for code in PUBLIC_LANGUAGES if code != 'en']
    urls = ''.join(f'<url><loc>{SITE_URL}{page}{suffix}</loc></url>' for page in pages for suffix in suffixes)
    body = f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{urls}</urlset>'
    return Response(body, mimetype='application/xml')


@app.context_processor
def inject_tool_about():
    from services.tool_about import tool_about
    return {'tool_about': lambda tool: tool_about(tool, current_language()), 'help_menu': _help_menu}


def _help_menu():
    """The help guides' titles in the page language, for the assistant's chips and buttons (#141)."""
    from services import help_guides
    lang = current_language()
    return {'title': help_guides.INDEX['title'][lang], 'report_link': help_guides.INDEX['report_link'][lang],
            'guides': [{'slug': item['slug'], 'title': item['title'][lang]} for item in help_guides.GUIDES]}


@app.context_processor
def inject_oauth_providers():
    if request.endpoint in ('login', 'register'):
        from services.oauth_login import enabled_providers
        return {'oauth_providers': enabled_providers()}
    return {}


@app.route('/auth/<provider>/start')
def oauth_start(provider):
    from services.oauth_login import OAuthError, start
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    from services.login_redirect import safe_login_redirect
    session['oauth_next'] = safe_login_redirect(request.args.get('next'), url_for('dashboard'))
    try:
        return redirect(start(provider, url_for('oauth_callback', provider=provider, _external=True), session))
    except OAuthError as error:
        flash(str(error), 'warning')
        return redirect(url_for('login'))


@app.route('/auth/<provider>/callback')
def oauth_callback(provider):
    from services.oauth_login import OAuthError, finish, unique_username
    from services.mobile_auth import app_return, oauth_code
    target = session.pop('oauth_next', None) or url_for('dashboard')
    # Started from the mobile app: hand back a one-time code, not a website session.
    mobile = session.pop('mobile_oauth', None)
    mobile = mobile if isinstance(mobile, dict) and mobile.get('provider') == provider else None
    try:
        email, name = finish(provider, request.args, url_for('oauth_callback', provider=provider, _external=True), session)
    except OAuthError as error:
        if mobile:
            return redirect(app_return(mobile['redirect'], error=str(error)))
        flash(str(error), 'warning')
        return redirect(url_for('login'))
    user = User.query.filter_by(email=email).first()
    if user is None:
        user = User(username=unique_username(name, email, lambda c: User.query.filter_by(username=c).first() is not None),
                    email=email, is_verified=True, role='user')
        user.set_password(secrets.token_urlsafe(32))
        db.session.add(user)
        log_activity(user.username, 'register', f'Account created with {provider}')
    elif not user.is_verified:
        # The provider proved ownership of this address; whoever set the
        # unverified account's password may not own it, so drop that password.
        user.is_verified = True
        user.set_password(secrets.token_urlsafe(32))
    user.last_login = datetime.utcnow()
    db.session.commit()
    if mobile:
        log_activity(user.username, 'login', f'Signed in to the mobile app with {provider}')
        return redirect(app_return(mobile['redirect'], code=oauth_code(user.id, mobile['challenge'])))
    login_user(user)
    log_activity(user.username, 'login', f'Signed in with {provider} from {request.remote_addr}')
    from services.login_redirect import safe_login_redirect  # the workspace page itself greets the user
    return redirect(safe_login_redirect(target, url_for('dashboard')))


@app.route('/logout', methods=['POST'])
@login_required
def logout():
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))


@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        user  = User.query.filter_by(email=email).first()
        if user:
            send_reset_email(user)
        # Same answer whether or not the account exists (no enumeration).
        session['reset_sent_to'] = mask_email(email)
        return redirect(url_for('forgot_password'))
    return render_template('forgot_password.html', sent_to=session.pop('reset_sent_to', None))


def mask_email(email):
    name, _, domain = (email or '').partition('@')
    if not name or not domain:
        return 'your inbox'
    return (name[:2] if len(name) > 2 else name[:1]) + '•' * max(2, min(len(name) - 2, 6)) + '@' + domain


@app.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    try:
        payload = serializer.loads(token, salt='password-reset', max_age=1800)
    except Exception:
        payload = None
    user = None
    if isinstance(payload, dict) and isinstance(payload.get('email'), str):
        user = User.query.filter_by(email=payload['email']).first()
    if not user or not hmac.compare_digest(str(payload.get('fp', '')), _reset_fingerprint(user)):
        flash('Reset link is invalid or has expired.', 'danger')
        return redirect(url_for('forgot_password'))

    if request.method == 'POST':
        password = request.form.get('password', '')
        confirm = request.form.get('confirm_password', '')

        if password != confirm:
            flash('Passwords do not match.', 'danger')
            return redirect(request.url)

        password_errors = password_policy_errors(password)
        if password_errors:
            flash('Password must have at least 8 characters, an uppercase letter, a lowercase letter, a number and a symbol.', 'danger')
            return redirect(request.url)

        # ✅ استخدم bcrypt من extensions
        from extensions import bcrypt
        user.password_hash = bcrypt.generate_password_hash(password).decode('utf-8')
        from services.mobile_auth import revoke_all
        revoke_all(user.id)  # a reset signs the app out on every device
        db.session.commit()
        send_password_changed_email(user)
        log_activity(user.username, 'password_reset', f'Password reset from {request.remote_addr}')

        flash('Password updated! You can now log in.', 'success')
        return redirect(url_for('login'))

    return render_template('reset_password.html', token=token, account=mask_email(user.email))


@app.route('/account/history-settings', methods=['POST'])
@login_required
def history_settings_form():
    """The profile page's "keep my history for" choice (the app's setting, on the website)."""
    from services.saved_reports import HISTORY_CHOICES
    value = request.form.get('days', '')
    days = None if value == 'standard' else int(value) if value.isdigit() and int(value) in HISTORY_CHOICES else -1
    if days == -1:
        flash('Choose 30, 90 or 365 days, or keep the default.', 'danger')
    else:
        current_user.history_days = days
        db.session.commit()
        flash('Saved. This applies in the app too.', 'success')
    return redirect(url_for('profile') + '#history')


@app.route('/account/history-clear', methods=['POST'])
@login_required
def history_clear_form():
    """Delete every finished check, from every tool, after the person ticks that they understand."""
    if request.form.get('understand') != 'yes':
        flash('Tick the box to confirm that you want to delete all your history.', 'danger')
        return redirect(url_for('profile') + '#history')
    from services.saved_reports import clear_history
    removed = clear_history(current_user.id)
    log_activity(current_user.username, 'history_cleared', f'Deleted {removed} reports on the website')
    flash('Your history was deleted, in the app too.', 'success')
    return redirect(url_for('profile') + '#history')


@app.route('/account/delete', methods=['GET', 'POST'])
@login_required
def delete_account():
    from services.account_deletion import delete_account as remove, matches
    if request.method == 'POST':
        if not matches(current_user, request.form.get('confirm_email')):
            flash('Type your account email address exactly to confirm.', 'danger')
            return redirect(url_for('delete_account'))
        user_id = current_user.id
        logout_user()
        remove(user_id)
        log_activity(None, 'account_deleted', f'Account #{user_id} deleted from the website')
        flash('Your account and its data have been deleted.', 'info')
        return redirect(url_for('landing'))
    return render_template('delete_account.html')


@app.route('/profile')
@login_required
def profile():
    from services.account_overview import daily_allowance, scan_counts
    scans = Scan.query.filter_by(user_id=current_user.id).order_by(Scan.date_posted.desc()).limit(10).all()
    return render_template('profile.html', scans=scans, counts=scan_counts(current_user.id),
                           allowance=daily_allowance(current_user))


# ================================================================
# Main Routes
# ================================================================

@app.route('/')
def landing():
    if current_user.is_authenticated:
        return render_template('index.html')  # صفحة فحص الروابط
    return render_template('home.html')  # الصفحة الرئيسية العامة

@app.route('/dashboard', methods=['GET', 'POST'])
@login_required
def dashboard():
    if request.method == 'POST':
        url = request.form.get('url', '').strip()
        if not url:
            return redirect(url_for('dashboard'))
        from services.input_kind import mismatch
        wrong = mismatch('url', url)
        if wrong:  # #92: a bare IP address, an email address or a message belongs to another tool
            flash(wrong['error'], 'warning')
            return redirect(url_for('dashboard'))

        from services.safe_http import accept_scan_url
        from services.url_tricks import unmask
        try:
            if len(url) > 500:
                raise ValueError('URL too long')
            url, tricks = unmask(url)
            url = accept_scan_url(url)
        except (ValueError, UnsafeTargetError):
            flash('Please provide a valid HTTP or HTTPS URL.', 'warning')
            return redirect(url_for('dashboard'))

        from celery_app import require_broker
        try:
            require_broker(celery)
        except RuntimeError:
            flash('URL analysis is temporarily unavailable. Please try again later.', 'warning')
            return redirect(url_for('dashboard'))

        failure = reserve_request_quota('url_analyzer')
        if failure is not None:
            response, status = failure
            if status == 429:
                flash('You have reached your daily URL scan limit.', 'warning')
                return redirect(url_for('dashboard'))
            return failure

        from services.url_scan_storage import enqueue_url_scan
        try:
            scan_id = enqueue_url_scan(scan_url_task, url, current_user.id, tricks)
        except Exception:
            db.session.rollback()
            app.logger.error('URL scan could not be queued')
            flash('URL analysis is temporarily unavailable. Please try again later.', 'warning')
            return redirect(url_for('dashboard'))
        return redirect(url_for('result_page', scan_id=scan_id))

    return render_template('index.html')

@app.route('/result/<int:scan_id>')
@login_required
def result_page(scan_id):
    scan = db.session.get(Scan, scan_id)
    if not scan:
        flash('Scan not found.', 'danger')
        return redirect(url_for('dashboard'))
    if scan.user_id != current_user.id and not current_user.is_admin:
        flash('Access denied.', 'danger')
        return redirect(url_for('dashboard'))
    return render_template('result.html', scan=scan)


# ================================================================
# API Routes
# ================================================================

@app.route('/api/scan_status/<int:scan_id>')
@login_required
def api_scan_status(scan_id):
    scan = db.session.get(Scan, scan_id)
    if not scan or (scan.user_id != current_user.id and not current_user.is_admin):
        return jsonify({"error": "Not found"}), 404
    return jsonify({"id": scan.id, "status": scan.status, "verdict": scan.verdict})


@app.route('/api/scan_result/<int:scan_id>')
@login_required
def api_scan_result(scan_id):
    scan = db.session.get(Scan, scan_id)
    if not scan or (scan.user_id != current_user.id and not current_user.is_admin):
        return jsonify({"error": "Not found"}), 404

    raw = None
    if scan.raw_report:
        try:
            raw = json.loads(scan.raw_report)
        except Exception:
            raw = None

    if isinstance(raw, dict) and isinstance(raw.get('local_analysis'), dict) and isinstance(raw.get('deep_analysis'), dict):
        from services.url_assessment import saved_assessment
        raw['aggregate_assessment'] = saved_assessment(raw, raw['local_analysis'], raw['deep_analysis'])

    from services.url_screenshot import screenshot_path
    return jsonify({
        "id": scan.id, "url": scan.url,
        "status": scan.status, "verdict": scan.verdict,
        "result_html": scan.result, "raw_report": raw,
        "screenshot_url": f"/api/scan_screenshot/{scan.id}" if screenshot_path(scan.id).is_file() and not _adult_scan(raw) else None,
        "date": scan.date_posted.strftime("%Y-%m-%d %H:%M:%S")
    })


def _adult_scan(raw):
    """Adult content on the scanned page: its screenshot is never served (site, app or shared report)."""
    from services.url_report_view import adult_page
    return isinstance(raw, dict) and adult_page(raw.get('deep_analysis') if isinstance(raw.get('deep_analysis'), dict) else {})


@app.route('/api/site_screenshot/<name>')
@login_required
def api_site_screenshot(name):
    """A website check's preview, served only to the person who ran the check."""
    from services.url_screenshot import site_screenshot_path
    path = site_screenshot_path(current_user.id, name)
    if path is None or not path.is_file():
        return jsonify({"error": "Not found"}), 404
    response = send_file(path, mimetype='image/jpeg', max_age=0)
    response.headers['Cache-Control'] = 'private, no-store'
    return response


@app.route('/api/scan_screenshot/<int:scan_id>')
@login_required
def api_scan_screenshot(scan_id):
    from services.url_screenshot import screenshot_path
    scan = db.session.get(Scan, scan_id)
    if not scan or (scan.user_id != current_user.id and not current_user.is_admin):
        return jsonify({"error": "Not found"}), 404
    path = screenshot_path(scan.id)
    if not path.is_file():
        return jsonify({"error": "Not found"}), 404
    try:
        raw = json.loads(scan.raw_report) if scan.raw_report else {}
    except (TypeError, ValueError):
        raw = {}
    if _adult_scan(raw):
        return jsonify({"error": "This page shows adult content, so its preview is not shown."}), 404
    response = send_file(path, mimetype='image/jpeg', max_age=0)
    response.headers['Cache-Control'] = 'private, no-store'
    return response


@app.route('/api/recent_scans')
@login_required
def api_recent_scans():
    limit = min(max(request.args.get('limit', 15, type=int) or 15, 1), 100)
    if current_user.is_admin:
        scans = Scan.query.order_by(Scan.date_posted.desc()).limit(limit).all()
    else:
        scans = Scan.query.filter_by(user_id=current_user.id).order_by(Scan.date_posted.desc()).limit(limit).all()

    data = []
    for scan in scans:
        summary = ''
        if scan.result:
            soup = BeautifulSoup(scan.result, 'html.parser')
            summary = soup.get_text(strip=True)[:250]
        elif scan.raw_report:
            summary = 'Report available'
        else:
            summary = 'No summary available'
        
        data.append({
            "id": scan.id,
            "url": scan.url,
            "verdict": scan.verdict if scan.verdict else 'unknown',
            "summary": summary,
            "date": scan.date_posted.strftime("%Y-%m-%d %H:%M:%S")
        })
    
    return jsonify({"scans": data})

@app.route('/api/reports/recent')
@login_required
def api_recent_reports():
    """The history from every tool, newest first; each entry says what kind of check it was."""
    from services.saved_reports import KINDS, recent
    limit = min(max(request.args.get('limit', 15, type=int) or 15, 1), 100)
    kind = request.args.get('kind')
    reports = recent(current_user, limit, kind if kind in KINDS else None)
    return jsonify({'reports': reports}), 200, {'Cache-Control': 'no-store'}


@app.route('/api/reports/saved/<int:report_id>')
@login_required
def api_saved_report(report_id):
    from services.saved_reports import KINDS, load
    row, plain = load(current_user, report_id)
    if row is None or plain is None:
        return jsonify(error='Report not found'), 404
    from services.saved_reports import reopened
    return jsonify({'id': row.id, 'kind': row.kind, 'kind_label': KINDS.get(row.kind, 'Check'), 'target': row.target,
                    'date': row.created_at.strftime('%Y-%m-%d %H:%M:%S'), 'plain': plain,
                    'result': reopened(row, current_user)}), 200, {'Cache-Control': 'no-store'}


@app.route('/api/reports/saved/<int:report_id>/delete', methods=['POST'])
@login_required
def api_delete_saved_report(report_id):
    from services.saved_reports import delete
    if not delete(current_user, report_id):
        return jsonify(error='Report not found'), 404
    return jsonify(deleted=True)


# share-link-v1: public report links, made only when the owner asks (services/public_share.py).
@app.route('/api/shares', methods=['GET', 'POST'])
@login_required
def api_shares():
    from services import public_share
    if request.method == 'GET':
        return jsonify(links=public_share.live(current_user)), 200, {'Cache-Control': 'no-store'}
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    try:
        consume_limit('share-create', str(current_user.id), 20, 3600)
    except AuthRateLimited as error:
        return jsonify(error='Too many links in a row. Please try again later.'), 429, {'Retry-After': str(error.retry_after)}
    try:
        token, row = public_share.create(current_user, data.get('kind'), data.get('id'))
    except public_share.ShareRefused as error:
        return jsonify(error=str(error)), 400
    log_activity(current_user.username, 'share_link', f'Made a public link to a {row.kind} report')
    return jsonify(dict(public_share.describe(row), url=url_for('shared_report', token=token, _external=True))), 201, \
        {'Cache-Control': 'no-store'}


@app.route('/api/shares/<int:link_id>/revoke', methods=['POST'])
@login_required
def api_revoke_share(link_id):
    from services import public_share
    if not public_share.revoke(current_user, link_id):
        return jsonify(error='Report not found'), 404
    return jsonify(revoked=True)


@app.route('/s/<token>')
def shared_report(token):
    from services import public_share
    from services.site_i18n import current_language
    consume_limit('share-view', request.remote_addr or 'unknown', 60, 60)
    row = public_share.find(token)
    lang = current_language()
    report = public_share.public_view(row, lang) if row is not None else None
    status = 200 if report else 404
    response = app.make_response((render_template('shared_report.html', report=report, lang=lang), status))
    # The address carries the token: no search engine, no Referer to the sites it names, no shared caches.
    response.headers['X-Robots-Tag'] = 'noindex, nofollow, noarchive'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Cache-Control'] = 'private, no-store'
    return response


@app.route('/api/qr-image', methods=['POST'])
@login_required
def api_qr_image():
    """The QR codes in a photo or screenshot (read in memory with zxing-cpp; the picture is not kept)."""
    from services.qr_image import MAX_BYTES, QRImageError, codes_in
    image = request.files.get('image')
    if image is None:
        return jsonify(error='Choose a photo or screenshot of the code.', code='no_image'), 400
    try:
        consume_limit('qr-image-minute', str(current_user.id), 20, 60)
    except AuthRateLimited as error:
        return jsonify(error='Too many pictures in a row. Please wait a minute.', code='too_fast'), 429, {'Retry-After': str(error.retry_after)}
    except SQLAlchemyError:
        return jsonify(error='Reading QR codes is unavailable right now. Please try again.'), 503
    try:
        codes = codes_in(image.stream.read(MAX_BYTES + 1))
    except QRImageError as error:
        message = 'The picture is too large (8 MB at most).' if str(error) == 'too_large' else 'This file isn’t a picture we can read. Choose a PNG or JPEG photo or screenshot.'
        return jsonify(error=message, code=f'qr_{error}'), 400
    return jsonify(codes=codes, found=bool(codes)), 200, {'Cache-Control': 'no-store'}


@app.route('/api/qr-payload', methods=['POST'])
@login_required
def api_qr_payload():
    """What a QR code that isn't a web link would do (payment, Wi-Fi, SMS, app...): parsed only, never opened.
    Not logged or saved; the pages remove Wi-Fi passwords, sign-in secrets and contact cards before sending."""
    from services.qr_payload import inspect
    from services.simple_report_view import plain_qr_report
    data = request.get_json(silent=True)
    text = data.get('text') if isinstance(data, dict) else None
    if not isinstance(text, str):
        return jsonify(error='Send the text read from the QR code.'), 400
    try:
        consume_limit('qr-payload-minute', str(current_user.id), 30, 60)
    except AuthRateLimited as error:
        return jsonify(error='Too many codes in a row. Please wait a minute.', code='too_fast'), 429, {'Retry-After': str(error.retry_after)}
    except SQLAlchemyError:
        return jsonify(error='Reading QR codes is unavailable right now. Please try again.'), 503
    try:
        result = inspect(text)
    except ValueError as error:
        return jsonify(error=str(error)), 400
    result['plain'] = plain_qr_report(result)
    return jsonify(result), 200, {'Cache-Control': 'no-store'}


@app.route('/api/account/history', methods=['GET', 'POST'])
@login_required
def api_history_settings():
    """How long the person's history is kept: {days: null | 30 | 90 | 365}."""
    from services.saved_reports import HISTORY_CHOICES
    if request.method == 'POST':
        data = request.get_json(silent=True) or {}
        days = data.get('days') if isinstance(data, dict) else None
        if days is not None and days not in HISTORY_CHOICES:
            return jsonify(error='Choose 30, 90 or 365 days, or keep the default.'), 400
        current_user.history_days = days
        db.session.commit()
    return jsonify(days=current_user.history_days, choices=list(HISTORY_CHOICES))


@app.route('/api/account/history/clear', methods=['POST'])
@login_required
def api_clear_history():
    """Delete every finished check in the person's history, from every tool."""
    from services.saved_reports import clear_history
    removed = clear_history(current_user.id)
    log_activity(current_user.username, 'history_cleared', f'Deleted {removed} reports')
    return jsonify(deleted=removed)


@app.route('/reports/saved/<int:report_id>')
@login_required
def saved_report_page(report_id):
    from services.saved_reports import KINDS, load
    row, plain = load(current_user, report_id)
    if row is None or plain is None:
        abort(404)
    from services.saved_reports import TOOL_PAGE
    if row.result and row.kind in TOOL_PAGE and request.args.get('summary') != '1':
        # The tool's own page shows the whole report exactly as it was.
        return redirect(f'{TOOL_PAGE[row.kind]}?report={row.id}')
    lang = current_language()
    if lang != 'en':
        from services.report_i18n import translate_plain
        plain = translate_plain(plain, lang)
    return render_template('saved_report.html', report=row, plain=plain, kind_label=KINDS.get(row.kind, 'Check'),
                           again=SAVED_AGAIN.get(row.kind, ('/dashboard', 'Start a new scan')))


SAVED_AGAIN = {'email': ('/email-check', 'Check another address'), 'ip': ('/ip-check', 'Check another address'),
               'domain': ('/domain-lookup', 'Check another domain'), 'qr': ('/qr-scanner', 'Scan another QR code'),
               'ssl': ('/ssl-checker', 'Check another site'), 'file': ('/file-scanner', 'Check another file'),
               'site': ('/site-scanner', 'Check another website'), 'subdomains': ('/subdomain-finder', 'Check another domain'),
               'subdomain': ('/subdomain-finder', 'Check another domain'), 'message': ('/message-check', 'Check another screenshot')}


@app.route('/api/bulk-email-check', methods=['POST'])
@login_required
def api_bulk_email_check():
    """Queue up to 20 email checks; read the result from /api/task-status/<task_id>."""
    data = request.get_json(silent=True)
    emails = data.get('emails') if isinstance(data, dict) else None
    if not isinstance(emails, list) or not 1 <= len(emails) <= 20 or any(not isinstance(email, str) or not email.strip() or len(email) > 254 for email in emails):
        return jsonify(error='Provide 1-20 valid email strings'), 400
    failure = reserve_request_quota('email_check', len(emails))
    if failure is not None:
        return failure
    try:
        task_id = enqueue_owned_task(bulk_email_task, ([email.strip() for email in emails], current_user.id), current_user.id)
    except Exception:
        refund_after_failure(current_user.id, 'email_check', len(emails))
        app.logger.exception('Failed to enqueue bulk email check')
        return jsonify(error='Unable to queue the email checks. Please try again later.'), 503
    return jsonify(task_id=task_id, total=len(emails), status='started',
                   status_url=url_for('task_status', task_id=task_id)), 202

# ================================================================
# File Scanner API
# ================================================================

# ================================================================
# File Scanner API - الإصدار الجديد
# ================================================================

from services.file_threat_intel import get_file_threat_intel

@app.route('/api/scan-file', methods=['POST'])
@login_required
def api_scan_file():
    """Queue the unified file scan (FileDeepAnalyzer + MalwareBazaar)."""
    return _queue_file_job('file_scan')


@app.route('/api/file-deep-analysis', methods=['POST'])
@login_required
def api_file_deep_analysis():
    """Queue static file analysis with exiftool metadata."""
    return _queue_file_job('file_deep')


def _queue_file_job(kind):
    filename, temp_path = store_validated_upload(request.files.get('file'), MAX_FILE_SIZE, UPLOAD_FOLDER)
    failure = reserve_request_quota('file_scan')
    if failure is not None:
        remove_temporary_upload(temp_path)
        return failure
    from services.evidence_jobs import queue_evidence_job
    log_activity(current_user.username, 'file_scan', f'File scan queued: {filename}')
    response = queue_evidence_job(kind, {'path': temp_path, 'filename': filename})
    if isinstance(response, tuple) and response[1] >= 500:
        refund_after_failure(current_user.id, 'file_scan')
    return response


# ================================================================
# API: بدء فحص ملف غير متزامن
# ================================================================

@app.route('/api/async-scan-file', methods=['POST'])
@login_required
def async_scan_file():
    app.logger.info(f'📁 File scan started by {current_user.username}')
    """
    بدء فحص ملف في الخلفية (غير متزامن)
    يعود فوراً بـ task_id لتتبع التقدم
    """
    filename, temp_path = store_validated_upload(request.files.get('file'), MAX_FILE_SIZE, UPLOAD_FOLDER)
    failure = reserve_request_quota('file_scan')
    if failure is not None:
        remove_temporary_upload(temp_path)
        return failure
    try:
        task_id = enqueue_owned_task(
            scan_file_task, (temp_path, filename, current_user.id), current_user.id
        )
    except Exception:
        remove_temporary_upload(temp_path)
        refund_after_failure(current_user.id, 'file_scan')
        app.logger.exception('Failed to enqueue file scan')
        return jsonify({'error': 'Unable to queue file scan. Please try again later.'}), 503

    return jsonify({
        "task_id": task_id,
        "status": "started",
        "message": "File scan started in background"
    })


# ================================================================
# API: التحقق من حالة مهمة
# ================================================================

@app.route('/api/task-status/<task_id>')
@login_required
def task_status(task_id):
    app.logger.info(f'📊 Task status check: User={current_user.username}, Task={task_id}')
    """
    التحقق من حالة مهمة غير متزامنة
    """
    ownership = db.session.get(AsyncScanTask, task_id)
    if not ownership:
        return jsonify({'error': 'Task not found'}), 404
    if ownership.user_id != current_user.id and not current_user.is_admin:
        return jsonify({'error': 'Unauthorized'}), 403

    task = AsyncResult(task_id, app=celery)
    
    if task.state == 'PENDING':
        response = {
            'state': 'PENDING',
            'status': 'Task is waiting to start...',
            'progress': 0
        }
    elif task.state == 'STARTED':
        response = {
            'state': 'STARTED',
            'status': 'Task is running...',
            'progress': task.info.get('progress', 0) if task.info else 0
        }
    elif task.state == 'RUNNING':
        response = {
            'state': 'RUNNING',
            'status': task.info.get('status', 'Processing...'),
            'progress': task.info.get('progress', 0)
        }
    elif task.state == 'SUCCESS':
        result = task.result
        outcome = result.get('status') if isinstance(result, dict) else None
        if isinstance(outcome, str) and outcome in {'failed', 'error'}:
            # Only evidence jobs set user_error, from a fixed set of messages.
            message = result.get('user_error')
            response = {'state': 'FAILURE', 'outcome': 'failed',
                        'status': 'Task did not complete successfully',
                        'error': message if isinstance(message, str) and 0 < len(message) <= 200 else 'Analysis failed. Please retry.',
                        'progress': 0}
        else:
            messages = {'partial': 'Analysis finished with incomplete coverage',
                        'unavailable': 'Analysis unavailable'}
            response = {
                'state': 'SUCCESS',
                'outcome': outcome if isinstance(outcome, str) and outcome in messages else 'completed',
                'status': messages.get(outcome, 'Task completed successfully') if isinstance(outcome, str) else 'Task completed successfully',
                'result': result, 'progress': 100
            }
    elif task.state == 'FAILURE':
        response = {
            'state': 'FAILURE',
            'status': 'Task failed',
            'error': 'Analysis failed. Please retry.',
            'progress': 0
        }
    else:
        response = {
            'state': task.state,
            'status': 'Unknown state',
            'progress': 0
        }
    
    # Task results can contain scan reports; never let a browser or proxy cache them.
    return jsonify(response), 200, {'Cache-Control': 'no-store'}


# ================================================================
# API: بدء فحص موقع غير متزامن
# ================================================================

@app.route('/api/async-scan-site', methods=['POST'])
@login_required
def async_scan_site():
    app.logger.info(f'[INFO] Site scan requested by {current_user.username}')
    
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get('domain'), str):
        return jsonify(error='Provide a valid domain'), 400
    domain = data['domain'].strip()
    
    if not domain:
        app.logger.warning(f'⚠️ No domain provided by {current_user.username}')
        return jsonify({"error": "No domain provided"}), 400
    
    if len(domain) > 253:
        return jsonify(error='Domain exceeds the allowed length'), 400
    failure = reserve_request_quota('site_scan')
    if failure is not None:
        return failure

    app.logger.info(f'[INFO] Starting async scan for domain: {domain}')
    
    # إنشاء سجل فحص جديد
    new_scan = Scan(
        url=f"https://{domain}", 
        verdict='pending', 
        result='pending', 
        user_id=current_user.id,
        status='queued'
    )
    db.session.add(new_scan)
    db.session.commit()
    
    # بدء المهمة في الخلفية
    try:
        task_id = enqueue_owned_task(
            scan_site_task, (domain, current_user.id, new_scan.id), current_user.id
        )
    except Exception:
        app.logger.exception('Failed to enqueue site scan')
        from services.site_scan_storage import fail_site_scan
        fail_site_scan(new_scan.id, current_user.id, domain)  # also refunds the allowance
        return jsonify(error='Unable to queue the site scan. Please try again later.'), 503
    
    app.logger.info(f'[SUCCESS] Async scan started for {domain} | Task ID: {task_id}')
    
    return jsonify({
        "task_id": task_id,
        "scan_id": new_scan.id,
        "status": "started",
        "message": "Site scan started in background"
    })


# ================================================================
# API: فحص عدة روابط دفعة واحدة
# ================================================================

@app.route('/api/batch-scan', methods=['POST'])
@login_required
def batch_scan():
    """
    فحص مجموعة من الروابط دفعة واحدة
    """
    data = request.get_json(silent=True)
    urls = data.get('urls') if isinstance(data, dict) else None
    if not isinstance(urls, list) or not 1 <= len(urls) <= 20 or any(not isinstance(url, str) or not url.strip() or len(url) > 2048 for url in urls):
        return jsonify(error='Provide 1-20 valid URL strings'), 400
    from services.safe_http import normalize_url
    try:
        for url in urls:
            normalize_url(url)
    except (ValueError, UnsafeTargetError):
        return jsonify(error='Provide valid HTTP or HTTPS URLs'), 400
    failure = reserve_request_quota('url_analyzer', len(urls))
    if failure is not None:
        return failure

    try:
        task_id = enqueue_owned_task(batch_scan_task, (urls, current_user.id), current_user.id)
    except Exception:
        refund_after_failure(current_user.id, 'url_analyzer', len(urls))
        app.logger.exception('Failed to enqueue batch scan')
        return jsonify(error='Unable to queue the scans. Please try again later.'), 503
    
    return jsonify({
        "task_id": task_id,
        "total_urls": len(urls),
        "status": "started",
        "message": f"Batch scan of {len(urls)} URLs started"
    })
    
# Removed redundant and broken scan-file route

# ================================================================
# Admin
# ================================================================

@app.route('/admin/proxy-check')
@login_required
def admin_proxy_check():
    if not current_user.is_admin:
        return jsonify({'error': 'Forbidden'}), 403
    response = app.make_response(render_template('proxy_check.html'))
    response.headers['Cache-Control'] = 'no-store'
    return response


@app.route('/admin/proxy-info')
@login_required
def admin_proxy_info():
    if not current_user.is_admin:
        return jsonify({'error': 'Forbidden'}), 403
    response = jsonify({
        'peer_ip': request.environ.get('myscanner.proxy_peer', request.remote_addr),
        'client_ip': request.remote_addr,
        'scheme': request.scheme,
        'forwarded_for': request.headers.get('X-Forwarded-For', '')[:2048],
        'forwarded_proto': request.headers.get('X-Forwarded-Proto', '')[:100],
        'configured': trusted_proxy is not None,
        'applied': request.environ.get('myscanner.proxy_applied', False),
        'identity_source': request.environ.get('myscanner.identity_source', 'trusted-proxy' if request.environ.get('myscanner.proxy_applied') else 'direct'),
        'cf_connecting_ip': request.headers.get('CF-Connecting-IP', '')[:100],
        'cf_connecting_ipv6': request.headers.get('CF-Connecting-IPv6', '')[:100],
        'edge_candidate': render_edge_candidate(request.environ),
    })
    response.headers['Cache-Control'] = 'no-store'
    return response


@app.route('/admin')
@login_required
def admin_panel():
    if not current_user.is_admin:
        flash('Access denied.', 'danger')
        return redirect(url_for('dashboard'))
    users = User.query.order_by(User.date_joined.desc()).all()
    scans = Scan.query.order_by(Scan.date_posted.desc()).limit(50).all()
    return render_template('admin.html', users=users, scans=scans)
@app.route('/admin/logs')
@login_required
def admin_logs():
    if not current_user.is_admin:
        flash('Access denied.', 'danger')
        return redirect(url_for('dashboard'))

    page      = request.args.get('page', 1, type=int)
    action    = request.args.get('action', '').strip()
    user      = request.args.get('user', '').strip()
    ip        = request.args.get('ip', '').strip()
    date_from = request.args.get('date_from', '').strip()
    date_to   = request.args.get('date_to', '').strip()

    query = LogEntry.query

    if action:
        query = query.filter(LogEntry.action == action)
    if user:
        query = query.filter(LogEntry.username.ilike(f'%{user}%'))
    if ip:
        query = query.filter(LogEntry.ip_address.ilike(f'%{ip}%'))
    if date_from:
        try:
            query = query.filter(LogEntry.timestamp >= datetime.strptime(date_from, '%Y-%m-%d'))
        except ValueError:
            pass
    if date_to:
        try:
            from datetime import timedelta
            dt_to = datetime.strptime(date_to, '%Y-%m-%d') + timedelta(days=1)
            query = query.filter(LogEntry.timestamp < dt_to)
        except ValueError:
            pass

    logs = query.order_by(LogEntry.timestamp.desc()).paginate(page=page, per_page=50)

    stats = {
        'total':          LogEntry.query.count(),
        'logins':         LogEntry.query.filter_by(action='login').count(),
        'logouts':        LogEntry.query.filter_by(action='logout').count(),
        'site_scans':     LogEntry.query.filter_by(action='site_scan').count(),
        'ip_checks':      LogEntry.query.filter_by(action='ip_check').count(),
        'email_checks':   LogEntry.query.filter_by(action='email_check').count(),
        'domain_lookups': LogEntry.query.filter_by(action='domain_lookup').count(),
        'qr_scans':       LogEntry.query.filter_by(action='qr_scan').count(),
        'url_analyses':   LogEntry.query.filter_by(action='url_analysis').count(),
        'file_scans':     LogEntry.query.filter_by(action='file_scan').count(),
        'ssl_checks':     LogEntry.query.filter_by(action='ssl_check').count(),
        'subdomain_finds':LogEntry.query.filter_by(action='subdomain_finder').count(),
        'password_checks':LogEntry.query.filter_by(action='password_check').count(),
    }

    return render_template('admin_logs.html', logs=logs, stats=stats)


@app.route('/admin/logs/export')
@login_required
def admin_logs_export():
    if not current_user.is_admin:
        return jsonify({"error": "Access denied"}), 403

    action    = request.args.get('action', '').strip()
    user      = request.args.get('user', '').strip()
    ip        = request.args.get('ip', '').strip()
    date_from = request.args.get('date_from', '').strip()
    date_to   = request.args.get('date_to', '').strip()

    query = LogEntry.query
    if action:
        query = query.filter(LogEntry.action == action)
    if user:
        query = query.filter(LogEntry.username.ilike(f'%{user}%'))
    if ip:
        query = query.filter(LogEntry.ip_address.ilike(f'%{ip}%'))
    if date_from:
        try:
            query = query.filter(LogEntry.timestamp >= datetime.strptime(date_from, '%Y-%m-%d'))
        except ValueError:
            pass
    if date_to:
        try:
            dt_to = datetime.strptime(date_to, '%Y-%m-%d') + timedelta(days=1)
            query = query.filter(LogEntry.timestamp < dt_to)
        except ValueError:
            pass

    logs = query.order_by(LogEntry.timestamp.desc()).limit(5000).all()

    import csv
    from io import StringIO
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(['ID', 'Timestamp', 'Level', 'Action', 'Username', 'IP Address', 'Message'])
    for log in logs:
        writer.writerow([
            log.id,
            log.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
            log.level,
            log.action,
            log.username or '',
            log.ip_address or '',
            log.message or ''
        ])

    output.seek(0)
    from flask import Response
    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': f'attachment; filename=activity_logs_{datetime.now().strftime("%Y%m%d_%H%M%S")}.csv'}
    )

# ================================================================
# Admin Delete Functions
# ================================================================

@app.route('/admin/delete-user/<int:user_id>', methods=['POST'])
@login_required
def admin_delete_user(user_id):
    """حذف مستخدم من قاعدة البيانات"""
    if not current_user.is_admin:
        return jsonify({"error": "Access denied"}), 403
    
    if user_id == current_user.id:
        return jsonify({"error": "You cannot delete yourself"}), 400
    
    user = User.query.get_or_404(user_id)
    from models import ShareLink
    ShareLink.query.filter_by(user_id=user_id).delete(synchronize_session=False)  # their public links stop working
    db.session.delete(user)
    db.session.commit()
    
    return jsonify({"success": True, "message": f"User {user.username} deleted"})


@app.route('/admin/delete-scan/<int:scan_id>', methods=['POST'])
@login_required
def admin_delete_scan(scan_id):
    """حذف فحص من قاعدة البيانات"""
    if not current_user.is_admin:
        return jsonify({"error": "Access denied"}), 403
    
    scan = Scan.query.get_or_404(scan_id)
    from models import PageMemoryMatch, UrlJudgement
    UrlJudgement.query.filter_by(scan_id=scan_id).delete(synchronize_session=False)
    PageMemoryMatch.query.filter_by(scan_id=scan_id).delete(synchronize_session=False)
    if scan.user_id:
        from services.public_share import forget
        forget(scan.user_id, 'scan', [scan_id])
    db.session.delete(scan)
    db.session.commit()
    from services.url_screenshot import remove_screenshot
    remove_screenshot(scan_id)
    
    return jsonify({"success": True, "message": f"Scan {scan_id} deleted"})


@app.route('/admin/toggle-admin/<int:user_id>', methods=['POST'])
@login_required
def admin_toggle_admin(user_id):
    """تبديل صلاحيات الأدمن لمستخدم"""
    if not current_user.is_admin:
        flash('Access denied.', 'danger')
        return redirect(url_for('admin_panel'))
    
    if user_id == current_user.id:
        flash('You cannot change your own admin status.', 'warning')
        return redirect(url_for('admin_panel'))
    
    user = User.query.get_or_404(user_id)
    user.is_admin = not user.is_admin
    db.session.commit()
    
    status = "granted" if user.is_admin else "revoked"
    flash(f'Admin privileges {status} for {user.username}.', 'success')
    
    return redirect(url_for('admin_panel'))

@app.route('/email-check')
@login_required
def email_check():
    return render_template('email_check.html', smtp_probe_enabled=SMTP_PROBE_ENABLED)


@app.route('/api/check-email', methods=['POST'])
@login_required
@check_permission('email_check')
@with_ai_receipt('email')
def api_check_email():
    app.logger.info(f'[INFO] Email check requested by {current_user.username}')

    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get('email', ''), str) or not isinstance(data.get('verify_smtp', False), bool):
        return jsonify(error='Invalid email request'), 400
    email = data.get('email', '').strip()

    if not email:
        app.logger.warning(f'[WARNING] No email provided by {current_user.username}')
        return jsonify({"error": "No email provided"}), 400

    app.logger.info(f'[INFO] Checking email: {email} | User: {current_user.username}')

    try:
        checker = AdvancedEmailChecker(redis_client)
        result = checker.check_all(email, verify_smtp=data.get("verify_smtp", False) and SMTP_PROBE_ENABLED)
        from services.email_report_view import plain_email_report

        def email_pdf_receipt(found):
            # The PDF is built from this signed copy, so it says exactly what the page says.
            from services.report_receipts import issue_receipt
            try:
                return issue_receipt('email', dict(found, plain=plain_email_report(found)), str(current_user.id), app.config['SECRET_KEY'])
            except (ValueError, TypeError, AttributeError):
                return None

        if not result.get("valid"):
            app.logger.warning(f'[WARNING] Invalid email format: {email}')
            return jsonify({
                "error": result.get("error", "Invalid email format"),
                "suggestions": result.get("suggestions", [])
            }), 400

        app.logger.info(
            f'[SUCCESS] Email check completed for {email} '
            f'| Verdict: {result.get("verdict")} '
            f'| Score: {result.get("quality_score")}'
        )
        from flask import g
        from services.report_receipts import FIELDS as PDF_FIELDS
        # Kept with the saved report (not sent to the page): the PDF of a reopened report is built from it.
        g.saved_extra = {'_pdf_source': {key: result[key] for key in PDF_FIELDS['email'] if key in result and key != 'plain'}}
        log_activity(
            current_user.username,
            'email_check',
            f'Checked email: {email} | Verdict: {result.get("verdict")}'
        )

        return jsonify({
            "email": result["email"],
            "domain": result["domain"],
            "verdict": result["verdict"],
            "is_valid": result["valid"],
            "is_disposable": result["is_disposable"],
            "is_free": result["is_free"],
            # A null MX ("0 .") is a record that says the domain never receives mail, so it is not a mail server.
            "is_mx": (result["dns"]["mx"]["exists"] and not any(isinstance(r, dict) and r.get("exchange") in ("", ".")
                      for r in result["dns"]["mx"].get("records") or [])) if result["dns"]["mx"].get("status") != "unavailable" else None,
            "is_smtp": result["smtp"]["valid"],
            "deliverability": result["deliverability"],
            "quality_score": result["quality_score"] / 100,
            "address_risk": result["verdict"],
            "total_breaches": None,
            "last_breached": None,
            "breached_domains": [],
            "domain_age": result["domain_info"].get("age_days", 0),
            "registrar": result["domain_info"].get("registrar", "Unknown"),
            "spf_record": result["dns"]["spf"]["record"],
            "spf_valid": result["dns"]["spf"].get("audit", {}).get("configuration_valid"),
            "dkim_record": None,
            "dkim_valid": None,
            "dmarc_record": result["dns"]["dmarc"]["record"],
            "dmarc_valid": result["dns"]["dmarc"].get("audit", {}).get("configuration_valid"),
            "blacklisted": result["blacklist"]["is_blacklisted"],
            "blacklist_count": len(result["blacklist"].get("blacklisted_on", [])),
            "blacklist_results": result["blacklist"].get("blacklisted_on", []),
            "smtp_details": result["smtp"],
            "assessment": result.get("assessment"),
            "plain": plain_email_report(result),
            "pdf_receipt": email_pdf_receipt(result),
            "dns_evidence": result["dns"],
            "reputation_evidence": result["blacklist"],
            "domain_evidence": result["domain_info"],
            "checked_at": result.get("checked_at"),
            "quality_breakdown": {
                "score": result["quality_score"],
                "smtp_valid": result["smtp"]["valid"],
                "no_disposable": not result["is_disposable"],
                "not_blacklisted": not result["blacklist"]["is_blacklisted"],
                "spf_exists": result["dns"]["spf"]["exists"],
                "dmarc_exists": result["dns"]["dmarc"]["exists"]
            },
            "address_features": result.get("address_features", {}),
            "format_suggestions": result.get("format_suggestions", [])
        })

    except Exception as error:
        report_exception(error)
        app.logger.error("Email assessment unavailable")
        return jsonify(error="Email assessment temporarily unavailable. Please retry."), 503


# ================================================================
# IP Check
# ================================================================

@app.route('/ip-check')
@login_required
def ip_check():
    return render_template('ip_check.html')


@app.route('/api/check-ip', methods=['POST'])
@login_required
@check_permission('ip_check')
@with_ai_receipt('ip')
def api_check_ip():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get('ip'), str):
        return jsonify({'error': 'A public IPv4 or IPv6 address is required'}), 400
    try:
        result = IPAnalyzer().analyze_ip(data['ip'], ABUSEIPDB_API_KEY)
        if result.get('error'):
            return jsonify({'error': result['error']}), 400
        log_activity(current_user.username, 'ip_check', 'IP evidence lookup completed')
        from services.ip_report_view import plain_ip_report
        result['plain'] = plain_ip_report(result)
        response = jsonify(result)
        response.headers['Cache-Control'] = 'no-store'
        return response
    except Exception as error:
        report_exception(error)
        app.logger.error('IP evidence lookup failed')
        return jsonify({'error': 'IP lookup is temporarily unavailable'}), 503


# ================================================================
# PDF Report
# ================================================================

from reportlab.graphics.shapes import Drawing
from reportlab.graphics.charts.piecharts import Pie
from reportlab.lib.enums import TA_CENTER, TA_LEFT

# ================================================================
# PDF Report
# ================================================================

@app.route('/report/pdf/<int:scan_id>')
@login_required
def download_pdf(scan_id):
    """تحميل تقرير PDF احترافي"""
    scan = db.session.get(Scan, scan_id)
    if not scan:
        flash('Scan not found.', 'danger')
        return redirect(url_for('dashboard'))
    if scan.user_id != current_user.id and not current_user.is_admin:
        flash('Access denied.', 'danger')
        return redirect(url_for('dashboard'))
    
    try:
        saved = json.loads(scan.raw_report or '{}')
    except (ValueError, TypeError):
        saved = {}
    if not isinstance(saved, dict) or not isinstance(saved.get('local_analysis'), dict):
        return jsonify(error='Saved analysis is unavailable. Start a new URL scan to generate a report.'), 409
    from services.url_scan_coverage import apply_url_coverage
    analysis = apply_url_coverage(saved['local_analysis'])
    from services.url_assessment import saved_assessment
    analysis['aggregate_assessment'] = saved_assessment(saved, saved['local_analysis'], saved.get('deep_analysis', {}))

    # توليد PDF
    # Same verdict and wording as the report page, in the language the user reads the site in.
    buffer = generate_vulnerability_report(scan, analysis, None,  # 'MyScanner user', not the account name
                                           deep=saved.get('deep_analysis') if isinstance(saved.get('deep_analysis'), dict) else {},
                                           lang=current_language())
    
    return send_file(
        buffer,
        as_attachment=True,
        download_name=f'MyScanner-Report-{scan.id}-{datetime.utcnow().strftime("%Y%m%d")}.pdf',
        mimetype='application/pdf'
    )
# ================================================================
# Site Scanner
# ================================================================
@app.route('/site-scanner')
@login_required
def site_scanner():
    return render_template('site_scanner.html')


@app.route('/api/site-scan', methods=['POST'])
@login_required
@check_permission('site_scan')
def api_site_scan():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get('domain'), str):
        return jsonify({'error': 'Provide an HTTP or HTTPS URL'}), 400
    if any(type(data.get(flag, False)) is not bool for flag in ('include_provider', 'include_discovery')):
        return jsonify({'error': 'Scan options must be true or false'}), 400
    from services.safe_http import reject_non_public_literal
    try:
        reject_non_public_literal(data['domain'].strip())
    except UnsafeTargetError:
        return jsonify({'error': 'The target could not be assessed under the public-network policy'}), 400
    from services.evidence_jobs import queue_evidence_job
    log_activity(current_user.username, 'site_scan', 'Read-only site evidence queued')
    return queue_evidence_job('site', {'domain': data['domain'], 'include_provider': data.get('include_provider', False),
                                       'include_discovery': data.get('include_discovery', False)})
# ================================================================
# Password Checker
# ================================================================

@app.route('/password-check')
@login_required
def password_check():
    # The person's own name and email name, so the check (run in their browser) can warn when the password contains them.
    email = current_user.email if isinstance(getattr(current_user, 'email', None), str) else ''
    hints = [h for h in (current_user.username, email.split('@')[0]) if isinstance(h, str) and len(h) >= 3]
    return render_template('password_check.html', hints=hints)


@app.route('/api/password-summary', methods=['POST'])
@login_required
def api_password_summary():
    """The report for a password checked on the person's own device: we receive only the results
    (length, strength estimate, pattern kinds, leak count), never the password or its hash. No AI."""
    from services.password_analyzer import device_summary
    from services.simple_report_view import plain_password_report
    try:
        result = device_summary(request.get_json(silent=True))
    except ValueError as error:
        return jsonify(error=str(error)), 400
    failure = reserve_request_quota('password_check')
    if failure is not None:
        return failure
    result['plain'] = plain_password_report(result)
    log_activity(current_user.username, 'password_check', 'Checked password strength on the device')
    return jsonify(result), 200, {'Cache-Control': 'no-store'}


@app.route('/api/check-password', methods=['POST'])
@login_required
@with_ai_receipt('password')
def api_check_password():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get('password'), str) or not data['password'].strip() or len(data['password']) > 128:
        return jsonify(error='Provide a password of 1-128 characters'), 400
    password = data['password']
    check_breaches = data.get('check_breaches', False)
    if not isinstance(check_breaches, bool):
        return jsonify(error='check_breaches must be true or false'), 400
    failure = reserve_request_quota('password_check')
    if failure is not None:
        return failure
    analyzer = None
    try:
        analyzer = PasswordAnalyzer()
        result = analyzer.comprehensive_analysis(password, check_breaches=check_breaches)
        if "error" in result:
            return jsonify({"error": result["error"]}), 400
        result.pop('password', None)
        from services.simple_report_view import plain_password_report
        result['plain'] = plain_password_report(result)
        log_activity(current_user.username, 'password_check', 'Checked password strength')
        return jsonify(result), 200, {'Cache-Control':'no-store'}
    except Exception as error:
        report_exception(error, sensitive=True)
        app.logger.error('Password analysis unavailable')
        return jsonify(error='Password analysis is temporarily unavailable. Please retry later.'), 503
    finally:
        if analyzer is not None:
            analyzer.close()

# ================================================================
# Message check (is this SMS / WhatsApp / email a scam?)
# ================================================================

@app.route('/message-check')
@login_required
def message_check():
    from services.message_ai import vision_for
    return render_template('message_check.html', vision_allowed=vision_for(current_user))


@app.route('/api/check-message', methods=['POST'])
@login_required
def api_check_message():
    """JSON {text, lang}, or a form with an `image` (a screenshot, read on this server) and optional `text`."""
    from services.message_email import EmailError, read_email
    from services.message_ocr import MAX_BYTES, OCRError, read_text
    image = request.files.get('image')
    # An original email (.eml): its real links, not a picture of them. A screenshot wins if both are sent.
    original_email = request.files.get('email') if image is None else None
    data = request.form if image is not None or original_email is not None else (request.get_json(silent=True) or {})
    data = data if hasattr(data, 'get') else {}
    text = data.get('text') or ''
    if not isinstance(text, str) or len(text) > 6000:
        return jsonify(error='Paste the message: 1-6000 characters'), 400
    if image is None and original_email is None and not text.strip():
        return jsonify(error='Paste the message: 1-6000 characters'), 400
    try:
        consume_limit('message-check-minute', str(current_user.id), 5, 60)  # on top of the daily quota
    except AuthRateLimited as error:
        return jsonify(error='Too many checks in a row. Please wait a minute and try again.', code='too_fast'), 429, \
            {'Retry-After': str(error.retry_after)}
    except SQLAlchemyError:
        return jsonify(error='The message check is temporarily unavailable. Please retry later.'), 503
    failure = reserve_request_quota('message_check')
    if failure is not None:
        return failure
    picture, email_info, qr_codes = None, None, []
    if original_email is not None:
        try:
            text, email_info = read_email(original_email.stream.read(MAX_BYTES + 1))
        except EmailError as error:
            message = 'The email file is too large (8 MB at most).' if str(error) == 'too_large' else \
                'This file could not be read as an email. In Gmail open the email, then ⋮ › Download message.'
            refund_after_failure(current_user.id, 'message_check')  # nothing was checked: the try is not counted
            return jsonify(error=message, code=f'email_{error}'), 400
    if image is not None:
        picture = image.stream.read(MAX_BYTES + 1)
        # A QR code in the screenshot is checked like a link, so it is read first: a picture that is mostly a code
        # (a poster, a parking sign) has too few words for the text reading and must still get its link checked.
        try:
            from services.qr_image import codes_in
            codes = codes_in(picture)
        except Exception:
            codes = []
        try:
            read = read_text(picture)
        except OCRError as error:
            if str(error) == 'no_text' and codes:
                read = ''
            else:
                messages = {'too_large': 'The image is too large (8 MB at most).', 'bad_image': 'Send a PNG, JPEG or WebP screenshot.',
                            'no_text': 'We found no message text in this image. Try a sharper screenshot of the whole message.',
                            'busy': 'Many screenshots are being read right now. Please try again in a moment.',
                            'unavailable': 'Reading screenshots is unavailable right now. Please try again later.'}
                status = {'unavailable': 503, 'busy': 429}.get(str(error), 400)
                refund_after_failure(current_user.id, 'message_check')  # nothing was checked: the try is not counted
                return jsonify(error=messages[str(error)], code=f'ocr_{error}'), status
        text = (text.strip() + '\n' + read).strip() if text.strip() else read
        qr_codes = list(codes)
        codes = [c for c in codes if c not in text]
        if codes:
            text = (text + '\n' + '\n'.join(codes)).strip()[:6000]
    try:
        from services.message_check import as_url, prepare, redact
        from services.site_i18n import current_language
        from services.url_scan_request import start_quietly
        lang = data.get('lang')
        from services.message_ai import vision_for
        previous = None
        if email_info is not None and data.get('previous'):
            # The original email of a message whose screenshot was just checked: it builds on that check.
            from itsdangerous import BadSignature
            from services.message_check import build, summary_of
            try:
                before = _message_token().loads(str(data.get('previous')), max_age=3600)
                if before.get('user') == current_user.id:
                    previous = summary_of(build(before))
            except (BadSignature, KeyError, TypeError, ValueError):
                previous = None
        # The reader chooses per check: 'private' (no AI at all), 'standard' (the AI reads the masked text) or
        # 'vision' (it also sees the screenshot; only where allowed, and only when asked for this check).
        privacy = data.get('privacy') if data.get('privacy') in ('private', 'standard', 'vision') else 'standard'
        state = prepare(text, language=lang if lang in ('tr', 'en', 'ar') else current_language(),
                        ai=False if privacy == 'private' else None,
                        image=picture if privacy == 'vision' and vision_for(current_user) else None,
                        email=email_info, previous=previous, qr=qr_codes)
        state['private'] = privacy == 'private'
        picture = None  # the image is not kept or passed on
        state['shown_text'] = image is not None or email_info is not None  # what was read, personal data hidden
        if email_info is not None:
            state['shown'] = redact(email_info['shown'])[0]  # sender, subject and body: the links have their own list
        # Every link also gets the full scan (isolated browser, saved report), from the link-scan allowance.
        for link in state['links']:
            # A site that doesn't exist has nothing to scan, and the scan would cost the reader a link check.
            link['scan_id'] = None if link.get('missing') else start_quietly(as_url(link['link']))
        state['user'] = current_user.id
        if any(link.get('scan_id') for link in state['links']):
            return jsonify(status='scanning', token=_message_token().dumps(state),
                           links=len(state['links'])), 202, {'Cache-Control': 'no-store'}
        return _message_result(state)
    except Exception as error:
        report_exception(error, sensitive=True)
        app.logger.error('Message check unavailable')
        refund_after_failure(current_user.id, 'message_check')  # our failure: the try is not counted
        return jsonify(error='The message check is temporarily unavailable. Please retry later.'), 503


def _message_token():
    from itsdangerous import URLSafeTimedSerializer
    return URLSafeTimedSerializer(app.config['SECRET_KEY'], salt='message-check-v1')


def _message_result(state):
    from services.message_check import build
    result = build(state)
    if state.get('shown_text'):
        result['text'] = state.get('shown') or state['masked']
    result['token'] = _message_token().dumps(state)  # lets the original email build on this check
    import hashlib
    from services.saved_reports import save
    # The history keeps the verdict, never the message; checking the same message again replaces its entry.
    row = save(current_user.id, 'message', result.get('plain'), result=result, title=result.get('history_title'),
         source_key='message:' + hashlib.sha256(str(state.get('masked') or '').encode()).hexdigest())
    if row is not None:
        result['saved_id'] = row.id  # the app keeps its own copy of the screenshot under this number, on the phone
    log_activity(current_user.username, 'message_check', f'Checked a message: {result["plain"]["tone"]}')
    return jsonify(result), 200, {'Cache-Control': 'no-store'}


@app.route('/api/check-message/finish', methods=['POST'])
@login_required
def api_message_finish():
    """{token, final}: the verdict once the message's link scans are done. 202 while they still run, unless final.
    The token is the signed state from /api/check-message (masked text, signs, quick lookups, scan ids), so nothing
    about the message is stored on our side meanwhile."""
    from itsdangerous import BadSignature
    from services.message_check import PENDING, merge_scan, refresh_review
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    try:
        consume_limit('message-finish', str(current_user.id), 60, 60)  # the page asks every few seconds, not more
    except AuthRateLimited as error:
        return jsonify(error='Too many requests. Please wait a moment.', code='too_fast'), 429, {'Retry-After': str(error.retry_after)}
    except SQLAlchemyError:
        return jsonify(error='The message check is temporarily unavailable. Please retry later.'), 503
    try:
        state = _message_token().loads(str(data.get('token') or ''), max_age=900)
    except BadSignature:
        return jsonify(error='This check has expired. Please check the screenshot again.'), 400
    if state.get('user') != current_user.id:
        return jsonify(error='This check has expired. Please check the screenshot again.'), 400
    ids = [link['scan_id'] for link in state['links'] if link.get('scan_id')]
    scans = {scan.id: scan for scan in Scan.query.filter(Scan.id.in_(ids), Scan.user_id == current_user.id).all()} if ids else {}
    done = sum(1 for i in ids if i in scans and scans[i].status not in PENDING)
    if done < len(ids) and not data.get('final'):
        return jsonify(status='scanning', done=done, total=len(ids)), 202, {'Cache-Control': 'no-store'}
    for link in state['links']:
        scan = scans.get(link.get('scan_id'))
        if scan is None:
            link.pop('scan_id', None)
        else:
            merge_scan(link, scan.status, scan.verdict)
    try:
        # The summary is written again at most once per check, however often the same token comes back.
        import hashlib
        try:
            consume_limit('message-review-again', hashlib.sha256(str(data.get('token')).encode()).hexdigest(), 1, 900)
            state = refresh_review(state)
        except AuthRateLimited:
            pass
        return _message_result(state)
    except Exception as error:
        report_exception(error, sensitive=True)
        return jsonify(error='The message check is temporarily unavailable. Please retry later.'), 503


@app.route('/api/check-message/pdf', methods=['POST'])
@login_required
def api_message_pdf():
    """{token}: the finished check as a PDF to show a bank, a courier or the police. Rebuilt from the signed check:
    nothing is looked up again and no AI is asked."""
    from itsdangerous import BadSignature
    from services.message_check import build
    from services.report_pdf import generate_message_report
    from services.site_i18n import current_language
    try:
        consume_limit('report-pdf', str(current_user.id), 30, 600)  # building a PDF is heavy work
    except AuthRateLimited as error:
        return jsonify(error='Too many PDFs in a short time. Please try again in a few minutes.'), 429, {'Retry-After': str(error.retry_after)}
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    try:
        state = _message_token().loads(str(data.get('token') or ''), max_age=3600)
    except BadSignature:
        return jsonify(error='This check has expired. Please check the message again.'), 400
    if state.get('user') != current_user.id:
        return jsonify(error='This check has expired. Please check the message again.'), 400
    try:
        result = build(state)
        if state.get('shown_text'):
            result['text'] = state.get('shown') or state['masked']
        pdf = generate_message_report(result, None, lang=current_language())  # 'MyScanner user', not the account name
    except Exception as error:
        report_exception(error, sensitive=True)
        return jsonify(error='PDF generation is temporarily unavailable.'), 503
    response = send_file(pdf, mimetype='application/pdf', as_attachment=True, download_name='myscanner-message-report.pdf', max_age=0)
    response.headers['Cache-Control'] = 'private, no-store'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response


@app.route('/api/message-feedback', methods=['POST'])
@login_required
def api_message_feedback():
    """"This result is wrong": our verdict, the reader's answer and the sign keys. Never any text."""
    from models import MessageFeedback
    from services.message_check import RANK, WEIGHT
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    tone, answer, signals = data.get('tone'), data.get('answer'), data.get('signals')
    known = set(WEIGHT) | {'code_notice'}
    if tone not in RANK or answer not in ('real', 'scam') or not isinstance(signals, list) \
            or len(signals) > 20 or any(s not in known for s in signals):
        return jsonify(error='Choose whether the message was real or a scam.'), 400
    try:
        consume_limit('message-feedback', str(current_user.id), 20, 3600)
    except AuthRateLimited:
        return jsonify(ok=True)  # quietly ignore the excess: nothing to fix for the reader
    except SQLAlchemyError:
        return jsonify(error='Please try again later.'), 503
    db.session.add(MessageFeedback(tone=tone, answer=answer, signals=','.join(sorted(set(signals)))))
    db.session.commit()
    return jsonify(ok=True)


# ================================================================
# Subdomain Finder
# ================================================================

@app.route('/subdomain-finder')
@login_required
def subdomain_finder():
    return render_template('subdomain_finder.html')


@app.route('/api/subdomain-finder', methods=['POST'])
@login_required
@validate_web_scan_request('domain', 'include_ct', domain=True)
@check_permission('subdomain_finder')
def api_subdomain_finder():
    data = request.get_json(silent=True)
    from services.evidence_jobs import queue_evidence_job
    log_activity(current_user.username, 'subdomain_finder', 'Bounded domain discovery queued')
    from services.subdomain_finder import normalize_domain
    return queue_evidence_job('subdomain_discovery', {'domain': normalize_domain(data['domain']), 'include_ct': data.get('include_ct', True)})


# ================================================================
# Subdomain Scan API - الإصدار الجديد
# يستخدم: url.vet + التحليل المحلي
# ================================================================

@app.route('/api/scan-subdomain', methods=['POST'])
@login_required
@validate_web_scan_request('domain', 'include_provider', domain=True)
@check_permission('subdomain_finder')
def api_scan_subdomain():
    data = request.get_json(silent=True)
    from services.subdomain_finder import normalize_domain
    try:
        domain = normalize_domain(data['domain'].strip())
    except ValueError as error:
        return jsonify(error=str(error)), 400
    from services.evidence_jobs import queue_evidence_job
    log_activity(current_user.username, 'subdomain_scan', 'Read-only hostname assessment queued')
    return queue_evidence_job('subdomain_inspection', {'domain': domain, 'include_provider': data.get('include_provider', False)})

# ================================================================
# File Scanner  👈 👈 👈 أضف هنا
# ================================================================

@app.route('/file-scanner')
@login_required
def file_scanner():
    return render_template('file_scanner.html')


# ================================================================
# Other Pages
# ================================================================

@app.route('/favicon.ico')
def favicon():
    return send_file(os.path.join(app.static_folder, 'brand', 'myscanner-favicon.ico'), mimetype='image/x-icon', max_age=86400)


@app.route('/about')
def about():
    return render_template('about.html')

LEGAL_PAGES = {'tr': '{page}_tr.html', 'ar': '{page}_ar.html'}


@app.route('/privacy')
def privacy():
    # The Turkish page is written for KVKK (its own sections); the Arabic one translates it, and Turkish governs.
    return render_template(LEGAL_PAGES.get(current_language(), 'privacy.html').format(page='privacy'))

@app.route('/scams')
def scams():
    from services.scam_guides import GUIDES, UI
    lang = current_language()
    return render_template('scams/index.html', guides=GUIDES, ui=UI[lang], lang=lang)


@app.route('/help')
def help_index():
    from services import help_guides
    lang = current_language()
    return render_template('help/index.html', ui=help_guides.localise(help_guides.INDEX, lang),
                           guides=help_guides.localise(help_guides.GUIDES, lang), lang=lang)


@app.route('/help/<slug>')
def help_guide(slug):
    from services import help_guides
    guide = help_guides.guide(slug)
    if guide is None:
        abort(404)
    lang = current_language()
    return render_template('help/guide.html', ui=help_guides.localise(help_guides.INDEX, lang),
                           g=help_guides.localise(guide, lang), guides=help_guides.localise(help_guides.GUIDES, lang),
                           tool_titles=help_guides.localise(help_guides.TOOL_TITLES, lang),
                           tool_paths=help_guides.TOOL_PATHS, lang=lang)


@app.route('/scams/<slug>')
def scam_guide(slug):
    from services.scam_guides import BY_SLUG, GUIDES, TOOL_NAMES, UI
    guide = BY_SLUG.get(slug)
    if guide is None:
        abort(404)
    lang = current_language()
    return render_template('scams/guide.html', guide=guide, g=guide[lang], guides=GUIDES, ui=UI[lang], lang=lang,
                           tool_name=TOOL_NAMES[lang].get(guide['tool'], ''))


@app.route('/pro', methods=['GET', 'POST'])
def pro():
    from services import pro_page
    lang = current_language()
    text = pro_page.CONTENT[lang]
    if request.method == 'GET':
        if 'pro_source' not in session:
            session['pro_source'] = pro_page.visit_source(request.args, request.referrer, request.host.split(':')[0])
            if not pro_page.is_bot(request.headers.get('User-Agent')):
                pro_page.record_visit(session['pro_source'], lang)
        return render_template('pro.html', t=text, lang=lang, outcome=None)
    if request.form.get('website'):  # honeypot: people never see this field
        return render_template('pro.html', t=text, lang=lang, outcome='added')
    email = pro_page.normalize_email(request.form.get('email'))
    if email is None:
        return render_template('pro.html', t=text, lang=lang, outcome='invalid'), 400
    outcome = pro_page.sign_up(email, session.get('pro_source', 'direct'), lang,
                               current_user.id if current_user.is_authenticated else None)
    return render_template('pro.html', t=text, lang=lang, outcome=outcome)


@app.route('/admin/pro-interest')
@login_required
def admin_pro_interest():
    if not current_user.is_admin:
        abort(404)
    from services import pro_page
    return render_template('admin_pro_interest.html', stats=pro_page.stats(min(max(request.args.get('days', 30, type=int) or 30, 1), 365)))


@app.route('/admin/message-feedback')
@login_required
def admin_message_feedback():
    """What readers said about message-check verdicts, grouped by the signs that were found."""
    if not current_user.is_admin:
        abort(404)
    from datetime import datetime, timedelta, timezone
    from models import MessageFeedback
    days = min(max(request.args.get('days', 30, type=int) or 30, 1), 365)
    since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)
    rows = MessageFeedback.query.filter(MessageFeedback.created_at >= since).all()
    stats = {'days': days, 'total': len(rows), 'agreed': 0, 'missed': 0, 'false_alarms': 0}
    signs = {}
    for row in rows:
        warned = row.tone in ('danger', 'caution')
        wrong = 'missed' if row.answer == 'scam' and not warned else 'false_alarm' if row.answer == 'real' and warned else None
        if wrong is None:
            stats['agreed'] += 1
            continue
        stats['missed' if wrong == 'missed' else 'false_alarms'] += 1
        for sign in (row.signals.split(',') if row.signals else ['(no sign)']):
            signs.setdefault(sign, {'missed': 0, 'false_alarm': 0})[wrong] += 1
    stats['signs'] = sorted(signs.items(), key=lambda item: -(item[1]['missed'] + item[1]['false_alarm']))
    return render_template('admin_message_feedback.html', stats=stats)


@app.route('/admin/url-judge')
@login_required
def admin_url_judge():
    """The AI judge's shadow verdicts next to the scanner's, for deciding whether it may ever change a result."""
    if not current_user.is_admin:
        abort(404)
    from services.url_judge import stats
    return render_template('admin_url_judge.html', stats=stats(min(max(request.args.get('days', 30, type=int) or 30, 1), 90)))


@app.route('/admin/page-memory')
@login_required
def admin_page_memory():
    """Malicious page memory in shadow mode: which scans matched a known kit, for deciding whether it may ever count."""
    if not current_user.is_admin:
        abort(404)
    from services.page_memory import stats
    return render_template('admin_page_memory.html', stats=stats(min(max(request.args.get('days', 30, type=int) or 30, 1), 90)))


@app.route('/admin/yara')
@login_required
def admin_yara():
    """YARA Forge rules in shadow mode: which uploaded files they matched, for deciding whether they may ever count."""
    if not current_user.is_admin:
        abort(404)
    from services.yara_forge import stats
    return render_template('admin_yara.html', stats=stats(min(max(request.args.get('days', 30, type=int) or 30, 1), 90)))


@app.route('/terms')
def terms():
    return render_template(LEGAL_PAGES.get(current_language(), 'terms.html').format(page='terms'))

# ================================================================
# Contact Form Handler - Professional Version
# ================================================================

from services.contact_guard import check_submission, form_token, one_line


def contact_reply(ok, message, status=200):
    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return jsonify({"success": True, "message": message} if ok else {"success": False, "error": message}), status
    flash(message, 'success' if ok else 'danger')
    return redirect(url_for('contact'))


@app.route('/contact', methods=['GET', 'POST'])
def contact():
    if request.method == 'POST':
        sent = 'Your message has been sent successfully! We will respond within 3 business days.'
        verdict = check_submission(request.form, app.config['SECRET_KEY'])
        if verdict == 'bot':
            # Looks sent to the bot, so it has nothing to adapt to; nothing is emailed.
            app.logger.info('[CONTACT] Dropped an automated submission')
            return contact_reply(True, sent)
        if verdict == 'expired':
            return contact_reply(False, 'This page was open for a long time. Please reload it and send again.', 400)
        if verdict == 'invalid':
            return contact_reply(False, 'Please choose a topic and keep each field within its length limit.', 400)
        try:
            consume_limit('contact-ip', request.remote_addr or 'unknown', 5, 3600)
            consume_limit('contact-email', request.form.get('email', '').strip().lower(), 3, 3600)
        except AuthRateLimited as error:
            minutes = max(1, error.retry_after // 60)
            return contact_reply(False, f'Too many messages. Please try again in about {minutes} minutes.', 429)
        except SQLAlchemyError:
            app.logger.error('Contact rate-limit storage unavailable')
            return contact_reply(False, 'Failed to send message. Please try again later.', 503)

        # جلب البيانات من النموذج
        name = one_line(request.form.get('name', ''), 120)
        email = request.form.get('email', '').strip()
        company = one_line(request.form.get('company', ''), 120)
        phone = one_line(request.form.get('phone', ''), 40)
        subject = request.form.get('subject', '').strip()
        message = request.form.get('message', '').strip()

        # التحقق من الحقول الإلزامية
        if not name or not email or not message or not subject:
            return contact_reply(False, 'Please fill in all required fields.', 400)
        
        # بناء محتوى البريد الإلكتروني
        email_body = f"""
        ========================================
        NEW CONTACT MESSAGE FROM MyScanner
        ========================================
        
        📌 SUBJECT: {subject}
        
        👤 SENDER INFORMATION:
        ----------------------------------------
        Name:    {name}
        Email:   {email}
        Company: {company if company else 'Not provided'}
        Phone:   {phone if phone else 'Not provided'}
        IP:      {request.remote_addr}
        
        💬 MESSAGE:
        ----------------------------------------
        {message}
        
        ========================================
        Sent from MyScanner Contact Form
        ========================================
        """
        
        # إرسال البريد الإلكتروني
        try:
            # استخدم الدالة المساعدة التي لديك في app.py
            # send_email reports failure by returning False, not by raising.
            if not send_email(
                # Sent to the routed support address so replies default to it.
                to_email=os.getenv('CONTACT_INBOX', 'info@myscanners.com'),
                subject=f"[MyScanner Contact] {subject} from {name}",
                body=email_body,
                reply_to=email if re.fullmatch(r'[^@\s<>,;]+@[^@\s<>,;]+\.[^@\s<>,;]+', email) and len(email) <= 254 else None
            ):
                raise RuntimeError('Contact email was not accepted by the mail provider.')
            return contact_reply(True, sent)
        except Exception as e:
            app.logger.error(f"Failed to send contact email: {e}")
            return contact_reply(False, 'Failed to send message. Please try again later.', 500)
    
    # عرض صفحة الاتصال (GET request)
    return render_template('contact.html', form_token=form_token(app.config['SECRET_KEY']))

@app.route('/domain-lookup')
@login_required
def domain_lookup():
    return render_template('domain_lookup.html')


def domain_from_link(value):
    """The domain of a link typed into the domain box ('https://example.com/page' -> 'example.com'), or None when the
    value is already a bare domain or not a public link."""
    from urllib.parse import urlsplit
    from services.safe_http import normalize_url
    text = value.strip() if isinstance(value, str) else ''
    try:
        DomainAnalyzer.normalize(text)
        return None
    except Exception:
        pass
    try:
        host = urlsplit(normalize_url(text, any_port=True)).hostname
        return DomainAnalyzer.normalize(host) if host else None
    except Exception:
        return None


@app.route('/api/domain-lookup', methods=['POST'])
@login_required
@check_permission('domain_lookup')
@with_ai_receipt('domain')
def api_domain_lookup():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get('domain'), str):
        return jsonify({'error': 'A valid domain name is required'}), 400
    entered, domain = data['domain'].strip(), domain_from_link(data['domain'])
    try:
        result = DomainAnalyzer().analyze_domain(domain or entered)
        if domain and not result.get('error'):
            result['entered_url'] = entered[:2048]  # #115: the link typed in; only its domain was looked up
        if result.get('error'):
            return jsonify({'error': result['error']}), 400
        from services.domain_report_view import plain_domain_report
        result['plain'] = plain_domain_report(result)
        if result.get('domain_status') == 'found' and not result.get('official_brand'):
            # Early warning for MyScanner İşletme: a checked name that imitates a watched domain (only the name is kept).
            from services.business_lookalike import note_public_lookup_safely
            note_public_lookup_safely(result['domain'])
        log_activity(current_user.username, 'domain_lookup', 'Domain metadata lookup completed')
        response = jsonify(result)
        response.headers['Cache-Control'] = 'no-store'
        return response
    except Exception as error:
        report_exception(error)
        app.logger.error('Domain metadata lookup failed')
        return jsonify({'error': 'Domain lookup is temporarily unavailable'}), 503

@app.route('/qr-scanner')
@login_required
def qr_scanner():
    return render_template('qr_scanner.html')


@app.route('/ssl-checker')
@login_required
def ssl_checker():
    return render_template('ssl_checker.html')


@app.route('/api/ssl-checker', methods=['POST'])
@login_required
@check_permission('ssl_check')
@with_ai_receipt('ssl')
def api_ssl_checker():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get('domain'), str) or not data['domain'].strip() or len(data['domain']) > 2048:
        return jsonify(error='Provide a domain or HTTPS URL of at most 2048 characters'), 400
    from services.domain_analyzer import site_input_problem, NOT_A_SITE_ERROR, PRIVATE_ERROR
    problem = site_input_problem(data['domain'])
    if problem:
        return jsonify(error=problem), 400
    try:
        result = SSLAnalyzer().analyze_certificate(data['domain'])
        from services.simple_report_view import plain_ssl_report
        result['plain'] = plain_ssl_report(result)
        log_activity(current_user.username, 'ssl_check', 'Completed TLS observation')
        return jsonify(result), 200, {'Cache-Control':'no-store'}
    except UnsafeTargetError:
        return jsonify(error=PRIVATE_ERROR), 400  # #130: it resolves to a private or internal address
    except ValueError:
        return jsonify(error=NOT_A_SITE_ERROR), 400
    except Exception as error:
        report_exception(error)
        app.logger.error('TLS observation unavailable')
        return jsonify(error='TLS observation is temporarily unavailable'), 503


@app.route('/dashboard-v2')
@login_required
def dashboard_v2():
    from services.account_overview import daily_allowance, scan_counts
    return render_template('dashboard-v2.html', counts=scan_counts(current_user.id),
                           allowance=daily_allowance(current_user))

# ================================================================
# AI assistant: explains saved report evidence; never decides verdicts
# ================================================================

AI_CONTEXT_DAYS = 30
AI_CONTEXTS_PER_USER = 50


@app.context_processor
def inject_ai_assistant():
    from services.ai_assistant import enabled
    available = enabled()
    return {'ai_assistant_available': available, 'ai_assistant_enabled': available and current_user.is_authenticated}


def _owned_ai_context(context_id):
    from models import AIContext
    if not isinstance(context_id, str) or len(context_id) != 36:
        return None
    context = db.session.get(AIContext, context_id)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    if (context is None or context.user_id != current_user.id
            or context.source_kind not in VERIFIED_AI_SOURCES
            or (context.expires_at and context.expires_at <= now)):
        return None
    return context


# Where a context's evidence came from: a saved URL scan, or a tool result the server signed
# (services/ai_receipts.py). Evidence typed or edited in the browser is never accepted.
VERIFIED_AI_SOURCES = ('saved_report', 'signed_report')


def _ai_saved_url_evidence(scan):
    """Build report evidence from the server-owned URL scan, never from the browser."""
    try:
        raw = json.loads(scan.raw_report or '{}')
    except (TypeError, ValueError):
        raw = {}
    if not isinstance(raw, dict) or not raw:
        return None
    if isinstance(raw.get('local_analysis'), dict) and isinstance(raw.get('deep_analysis'), dict):
        from services.url_assessment import saved_assessment
        raw['aggregate_assessment'] = saved_assessment(raw, raw['local_analysis'], raw['deep_analysis'])
    raw['scan'] = {'id': scan.id, 'url': scan.url, 'status': scan.status,
                   'verdict': scan.verdict, 'security_score': getattr(scan, 'security_score', None),
                   'date': scan.date_posted.strftime('%Y-%m-%d %H:%M:%S') if scan.date_posted else None}
    return {'scan': raw.pop('scan'), 'analysis': raw}


def _ai_json(value, default):
    try:
        data = json.loads(value or '')
    except (TypeError, ValueError):
        return default
    return data if isinstance(data, type(default)) else default


@app.route('/api/ai/contexts', methods=['POST'])
@login_required
def api_ai_create_context():
    from models import AIContext
    from services import ai_assistant
    if not ai_assistant.enabled():
        return jsonify(error='The AI assistant is not available right now.'), 503
    if (request.content_length or 0) > 1024 * 1024:
        return jsonify(error='This report is too large for the AI assistant.'), 413
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or data.get('tool') not in ai_assistant.TOOLS:
        return jsonify(error='Invalid AI request'), 400
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    # Retention: contexts expire after 30 days and each user keeps the newest 50.
    AIContext.query.filter(AIContext.expires_at <= now).delete(synchronize_session=False)
    stale = [row.id for row in AIContext.query.filter_by(user_id=current_user.id).order_by(AIContext.created_at.desc())
             .offset(AI_CONTEXTS_PER_USER - 1).with_entities(AIContext.id).all()]
    if stale:
        AIContext.query.filter(AIContext.id.in_(stale)).delete(synchronize_session=False)
    source_report_id = None
    if isinstance(data.get('receipt'), str):
        # Any tool: the evidence the server signed when the tool finished, for this user and tool only.
        from itsdangerous import BadData
        from services import ai_receipts
        try:
            evidence_json = ai_receipts.load(data['receipt'], data['tool'], current_user.id, app.config['SECRET_KEY'])
        except BadData:
            return jsonify(error='This report has expired. Run the check again to ask the AI about it.'), 409
        source_kind = 'signed_report'
    elif (data['tool'] == 'url' and isinstance(data.get('report_id'), int)
          and not isinstance(data.get('report_id'), bool) and data['report_id'] > 0):
        scan = db.session.get(Scan, data['report_id'])
        if not scan or scan.user_id != current_user.id:
            return jsonify(error='Report not found'), 404
        evidence = _ai_saved_url_evidence(scan)
        if evidence is None:
            return jsonify(error='This report has no completed evidence for the AI assistant'), 409
        source_kind = 'saved_report'
        source_report_id = scan.id
        evidence_json = ai_assistant.sanitize_evidence(evidence)
    else:
        return jsonify(error='AI is available only for a report made by MyScanner. Update the app or run the check again.'), 409
    context = AIContext(id=str(uuid.uuid4()), user_id=current_user.id, tool=data['tool'],
                        source_kind=source_kind, source_report_id=source_report_id,
                        evidence_hash=hashlib.sha256(evidence_json.encode('utf-8')).hexdigest(),
                        evidence=evidence_json, explanations='{}', chat='[]', created_at=now,
                        expires_at=now + timedelta(days=AI_CONTEXT_DAYS))
    db.session.add(context)
    db.session.commit()
    return jsonify(id=context.id), 201


@app.route('/api/ai/contexts/<context_id>')
@login_required
def api_ai_get_context(context_id):
    context = _owned_ai_context(context_id)
    if context is None:
        return jsonify(error='Not found'), 404
    return jsonify(tool=context.tool, source_kind=context.source_kind,
                   explanations=_ai_json(context.explanations, {}), chat=_ai_json(context.chat, []))


AI_UNAVAILABLE = 'The AI assistant could not answer right now. Your allowance was not used. Please try again in a minute.'
AI_INTERRUPTED = 'The answer was interrupted. Your allowance was not used. Please try again.'


def _ai_event(payload):
    return f'data: {json.dumps(payload, ensure_ascii=False)}\n\n'


def _ai_stream(chunks, finish, label, leak_reply=None):
    """Stream answer text as server-sent events, then a final event from finish(text).

    The generator runs after the view has returned, so it captures plain values
    and does its database work in its own app context. The allowance was
    reserved before the stream starts; it is refunded when no complete answer
    reaches the user. A reply that starts reciting the private instructions is
    cut off (#132): chat answers become leak_reply, an explanation fails.
    """
    from services import ai_assistant
    from services.daily_quota import refund_quota
    user_id, username = current_user.id, current_user.username

    def generate():
        parts, provider = [], None
        try:
            for provider, text in chunks:
                parts.append(text)
                if ai_assistant.leaks_instructions(''.join(parts)):
                    chunks.close()
                    app.logger.warning('AI %s recited its instructions; reply replaced', label)
                    if leak_reply is None:
                        raise ValueError('reply recited the instructions')
                    parts = [leak_reply]
                    break
                yield _ai_event({'delta': text})
            with app.app_context():
                payload = finish(''.join(parts))
        except (ai_assistant.AIUnavailable, ValueError) as error:
            app.logger.warning('AI %s unavailable: %s', label, error)
            with app.app_context():
                refund_quota(user_id, 'ai_assistant')
            yield _ai_event({'error': AI_INTERRUPTED if parts else AI_UNAVAILABLE})
            return
        with app.app_context():
            log_activity(username, 'ai_assistant', f'AI {label} ({provider})')
        yield _ai_event({'done': True, **payload})

    return Response(generate(), mimetype='text/event-stream',
                    headers={'Cache-Control': 'no-cache, no-store', 'X-Accel-Buffering': 'no'})


def _ai_local_reply(text, label, actions=None):
    """A fixed answer sent without calling the provider or using the allowance (#135)."""
    def chunks():
        yield None, text
    return _ai_stream(chunks(), lambda answer: {'answer': answer, **({'actions': actions} if actions else {})}, label)


def _ai_message(data):
    """The validated question from a chat request, or an error response."""
    message = data.get('message') if isinstance(data, dict) else None
    if not isinstance(message, str) or not message.strip():
        return None, (jsonify(error='Write a question first'), 400)
    message = message.strip()
    from services.ai_assistant import CHAT_MESSAGE_LIMIT
    if len(message) > CHAT_MESSAGE_LIMIT:
        return None, (jsonify(error=f'Keep questions under {CHAT_MESSAGE_LIMIT} characters'), 400)
    return message, None


@app.route('/api/ai/contexts/<context_id>/explain', methods=['POST'])
@login_required
def api_ai_explain(context_id):
    from services import ai_assistant
    context = _owned_ai_context(context_id)
    if context is None:
        return jsonify(error='Not found'), 404
    data = request.get_json(silent=True)
    language = data.get('language') if isinstance(data, dict) else None
    if language not in ai_assistant.LANGUAGES:
        return jsonify(error='Unsupported language'), 400
    cached = _ai_json(context.explanations, {}).get(language)
    if isinstance(cached, dict):
        return jsonify(explanation=cached, cached=True)
    failure = reserve_request_quota('ai_assistant')
    if failure:
        return failure

    evidence = context.evidence

    def finish(text):
        from models import AIContext
        explanation = ai_assistant.parse_explanation(text, language, evidence)
        row = db.session.get(AIContext, context_id)
        if row is not None:
            saved = _ai_json(row.explanations, {})
            saved[language] = explanation
            row.explanations = json.dumps(saved, ensure_ascii=False)
            db.session.commit()
        return {'explanation': explanation, 'cached': False}

    return _ai_stream(ai_assistant.explain_stream(context.tool, context.evidence, language,
                                                  verified=context.source_kind in VERIFIED_AI_SOURCES), finish,
                      f'explanation, {context.tool}')


@app.route('/api/ai/contexts/<context_id>/chat', methods=['POST'])
@login_required
def api_ai_chat(context_id):
    from services import ai_assistant
    context = _owned_ai_context(context_id)
    if context is None:
        return jsonify(error='Not found'), 404
    message, error = _ai_message(request.get_json(silent=True))
    if error:
        return error
    if ai_assistant.shares_password(message):
        return _ai_local_reply(ai_assistant.password_reply(message, current_language()), f'chat, {context.tool}, password held back')
    history = _ai_json(context.chat, [])
    failure = reserve_request_quota('ai_assistant')
    if failure:
        return failure

    def finish(text):
        from models import AIContext
        answer = ai_assistant.plain(text)
        if not answer:
            raise ValueError('empty answer')
        row = db.session.get(AIContext, context_id)
        if row is not None:
            turns = _ai_json(row.chat, []) + [{'role': 'user', 'text': message}, {'role': 'assistant', 'text': answer}]
            row.chat = json.dumps(turns[-40:], ensure_ascii=False)
            db.session.commit()
        return {'answer': answer}

    leak_reply = ai_assistant.refusal('report', ai_assistant.reply_language(message, current_language()))
    return _ai_stream(ai_assistant.chat_stream(context.tool, context.evidence, history, message,
                                               verified=context.source_kind in VERIFIED_AI_SOURCES), finish,
                      f'chat, {context.tool}', leak_reply)


@app.route('/api/ai/assistant', methods=['POST'])
@login_required
def api_ai_general():
    from services import ai_assistant
    if not ai_assistant.enabled():
        return jsonify(error='The AI assistant is not available right now.'), 503
    if (request.content_length or 0) > 128 * 1024:
        return jsonify(error='This conversation is too long. Start a new one.'), 413
    data = request.get_json(silent=True)
    message, error = _ai_message(data)
    if error:
        return error
    history = data.get('history', [])
    if not isinstance(history, list):
        return jsonify(error='Invalid AI request'), 400
    if ai_assistant.shares_password(message):
        return _ai_local_reply(ai_assistant.password_reply(message, current_language()), 'general chat, password held back',
                               [{'tool': 'password'}])
    failure = reserve_request_quota('ai_assistant')
    if failure:
        return failure

    def finish(text):
        from services import ai_actions
        answer, named = ai_actions.split_reply(ai_assistant.plain(text))
        if not answer:
            raise ValueError('empty answer')
        # Buttons (#139, #141): a help guide for what already happened, items from the user's own message,
        # then tools the AI named.
        actions = ai_actions.combine(ai_actions.from_message(message), named, ai_actions.guide_for(message))
        return {'answer': answer, **({'actions': actions} if actions else {})}

    # Only the explicitly public address is exposed to AI; never leak the
    # internal contact routing address or any other environment secret.
    public_contact_email = os.getenv('CONTACT_PUBLIC_EMAIL', 'info@myscanners.com').strip()
    if not re.fullmatch(r'[^@\s<>,;]+@[^@\s<>,;]+\.[^@\s<>,;]+', public_contact_email):
        public_contact_email = None
    leak_reply = ai_assistant.refusal('general', ai_assistant.reply_language(message, current_language()))
    return _ai_stream(ai_assistant.general_stream(history, message, public_contact_email), finish, 'general chat',
                      leak_reply)


@app.route('/api/url-analysis/<int:scan_id>')
@login_required
def api_url_analysis(scan_id):
    app.logger.info(f'[INFO] URL analysis requested for scan #{scan_id} by {current_user.username}')
    scan = db.session.get(Scan, scan_id)
    if not scan or (scan.user_id != current_user.id and not current_user.is_admin):
        return jsonify({"error": "Not found"}), 404
    
    url = scan.url
    domain = urlparse(url).netloc
    app.logger.info(f'[INFO] Reading saved URL analysis for scan #{scan_id}')
    
    from services.url_scan_coverage import apply_url_coverage
    try:
        saved = json.loads(scan.raw_report or '{}')
    except (ValueError, TypeError):
        saved = {}
    use_saved = isinstance(saved, dict) and isinstance(saved.get('local_analysis'), dict) and isinstance(saved.get('deep_analysis'), dict)
    if not use_saved:
        return jsonify(error='Saved analysis is unavailable. Start a new URL scan to generate a report.'), 409
    local_analysis = apply_url_coverage(saved['local_analysis'])
    deep_analysis = apply_url_coverage(saved['deep_analysis'])
    from services.url_assessment import saved_assessment
    from services.url_report_view import plain_report
    aggregate = saved_assessment(saved, local_analysis, deep_analysis)
    app.logger.info(f'[SUCCESS] Saved URL analysis loaded for scan #{scan_id}')
    log_activity(current_user.username, 'url_analysis', f'Read saved URL report #{scan_id}')
    # تحليلات إضافية
    analysis = {
        "redirect_chain": [],
        "final_url": url,
        "cookies": [],
        "security_headers": local_analysis.get("security_headers", {}).get("headers", {}),
        "tech_stack": [],
        "whois": {},
        "geo": {},
        "similar_sites": [],
        "history_scans": [],
        # ميزات التحليل السريع
        "url_structure": local_analysis.get("structure", {}),
        "phishing_indicators": local_analysis.get("phishing", {}),
        "ssl_info": local_analysis.get("ssl", {}),
        "dns_records": local_analysis.get("dns", {}),
        "is_shortened": local_analysis.get("is_shortened", False),
        "security_score": local_analysis.get("security_score", 0),
        "aggregate_assessment": aggregate,
        "plain": plain_report(aggregate, local_analysis, deep_analysis, url),
        "assessment_status": aggregate["coverage"],
        "assessment_warning": "; ".join(aggregate["missing_checks"]),
        "verdict": aggregate["verdict"],
        "local_verdict": local_analysis.get("local_verdict", "unknown"),
        "recommendations": local_analysis.get("recommendations", []),
        "urlvet": local_analysis.get("urlvet", {}),
        # ميزات التحليل العميق
        "deep_analysis": {
            "page_content": deep_analysis.get("page_content", {}),
            "behavior": deep_analysis.get("behavior", {}),
            "whois_deep": deep_analysis.get("whois", {}),
            "osint": deep_analysis.get("osint", {}),
            "overall_risk_score": deep_analysis.get("overall_risk_score", 0),
            "deep_verdict": deep_analysis.get("verdict", "unknown"),
            "deep_recommendations": deep_analysis.get("recommendations", [])
        }
    }
    
    return jsonify(analysis)
# ================================================================
# URL Analyzer API (Direct URL Scan)
# ================================================================

@app.route('/api/url-analyze', methods=['POST'])
@login_required
def api_url_analyze():
    """Queue a URL scan; poll status_url and read the report at result_url."""
    data = request.get_json(silent=True)
    from services.url_scan_request import queue_url_scan
    return queue_url_scan(data.get('url') if isinstance(data, dict) else None)


# ================================================================
# Run
# ================================================================
if __name__ == '__main__':
    app.run(debug=app.config["DEBUG"])
