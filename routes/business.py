"""MyScanner İşletme (Business): the public page with pilot pre-registration, and the company workspace.

The workspace is website-only (never in the mobile app) and open to pilot
accounts. Every change is a CSRF-protected POST; domains are scoped to the
owner's workspace, so nobody can see or change another company's records.
"""
from flask import Blueprint, abort, current_app, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required

from services import business, business_page
from services.site_i18n import current_language

business_bp = Blueprint('business', __name__)
NOTICE = 'business_notice'
FREE_SOURCE = 'free-check'


def _text():
    lang = current_language()
    lang = lang if lang in business_page.CONTENT else 'en'
    return lang, business_page.CONTENT[lang]


@business_bp.route('/isletme', methods=['GET', 'POST'])
def landing():
    from services import pro_page
    lang, text = _text()
    if 'business_source' not in session or request.args.get('src') == FREE_SOURCE:
        session['business_source'] = pro_page.visit_source(request.args, request.referrer, request.host.split(':')[0])
    panel = business.pilot_allowed(current_user)
    if request.method == 'GET':
        website = business.normalize_website(request.args.get('website', '')[:253]) or ''
        return render_template('business.html', t=text, lang=lang, outcome=None, panel=panel, form={'website': website},
                               free_link=_free_text()[1]['landing_link'])
    form = {'email': request.form.get('email', ''), 'website': request.form.get('website', ''),
            'sector': request.form.get('sector', 'other')}
    if request.form.get('company_url'):  # honeypot: people never see this field
        return render_template('business.html', t=text, lang=lang, outcome='added', panel=panel, form={},
                               free_link=_free_text()[1]['landing_link'])
    email = business.normalize_email(form['email'])
    if email is None or request.form.get('consent') != 'yes':
        return render_template('business.html', t=text, lang=lang, outcome='invalid', panel=panel, form=form,
                               free_link=_free_text()[1]['landing_link']), 400
    outcome = business.pre_register(email, business.normalize_website(form['website']), form['sector'],
                                    session.get('business_source', 'direct'), lang,
                                    current_user.id if current_user.is_authenticated else None)
    return render_template('business.html', t=text, lang=lang, outcome=outcome, panel=panel, form={},
                           free_link=_free_text()[1]['landing_link'])


@business_bp.route('/business')
def english_alias():
    return redirect(url_for('business.landing', lang='en'))


def _access(owner_only=False):
    """(workspace, role, None) or (None, None, response). Members may look; only the owner changes things."""
    workspace, role = business.access(current_user)
    if workspace is None:
        session[NOTICE] = 'not_pilot'
        return None, None, redirect(url_for('business.landing') + '#notify')
    if owner_only and role != 'owner':
        abort(403)
    return workspace, role, None


@business_bp.route('/isletme/panel')
@login_required
def panel():
    lang, text = _text()
    workspace, role, blocked = _access()
    if blocked:
        return blocked
    from models import BusinessDomain, User
    from services.business_monitor import domain_view
    domains = BusinessDomain.query.filter_by(workspace_id=workspace.id).order_by(BusinessDomain.created_at).all()
    notice = session.pop(NOTICE, None)
    from services.business_lookalike import is_new, mine_lookalikes, open_lookalikes
    from services.business_uptime import view as uptime_view
    from services.business_compliance import view as kvkk_view
    from services.business_exposure import view as exposure_view
    from services.business_telegram import bot_username, chat_for
    views = [dict(business.serialize(d), monitor=domain_view(d, text) if d.verified_at else None,
                  lookalikes=open_lookalikes(d.id) if d.verified_at else [], lookalike_ran=d.lookalike_at is not None,
                  mine=mine_lookalikes(d.id) if d.verified_at else [],
                  uptime=uptime_view(d, text) if d.verified_at else None,
                  kvkk=kvkk_view(d.id, text) if d.verified_at else None,
                  exposure=exposure_view(d.id, text) if d.verified_at else None)
             for d in domains]
    from datetime import datetime, timezone
    today = datetime.now(timezone.utc).replace(tzinfo=None)
    new_names = {row.id for view in views for row in view['lookalikes'] if is_new(row, today)}
    from extensions import db
    owner = db.session.get(User, workspace.owner_id)
    response = render_template('business_panel.html', t=text, lang=lang, workspace=workspace, role=role,
                               domains=views, notice=notice, limit=business.DOMAINS_PER_WORKSPACE,
                               team=business.members(workspace), owner_email=getattr(owner, 'email', ''),
                               team_limit=business.MEMBERS_PER_WORKSPACE, new_names=new_names, today=today.date(),
                               telegram_bot=bot_username(), telegram_chat=chat_for(current_user.id), counted=_counted(lang),
                               prefill=business.normalize_website(request.args.get('domain', '')[:253]) or '',
                               brand_link=_brand_text()[1]['open'], incident_link=_incident_text()[1]['open'],
                               incident_button=_incident_text()[1]['look_button'])
    return response, 200, {'Cache-Control': 'private, no-store'}


def _back(notice, anchor=None):
    """Back to the panel with a notice, at the section the action came from (not the top of the page)."""
    session[NOTICE] = notice
    return redirect(url_for('business.panel') + (f'#{anchor}' if anchor else ''))


@business_bp.route('/isletme/panel/domains', methods=['POST'])
@login_required
def add_domain():
    workspace, _, blocked = _access(owner_only=True)
    if blocked:
        return blocked
    from services.auth_rate_limit import AuthRateLimited, consume_limit
    try:
        consume_limit('business-domain-add', str(current_user.id), 20, 3600)
        business.add_domain(workspace, request.form.get('domain', ''))
    except AuthRateLimited:
        return _back('error:rate_limited', 'domains')
    except business.BusinessError as error:
        return _back('error:' + str(error), 'domains')
    return _back('added_flash', 'domains')


@business_bp.route('/isletme/panel/domains/<int:domain_id>/verify', methods=['POST'])
@login_required
def verify_domain(domain_id):
    workspace, _, blocked = _access(owner_only=True)
    if blocked:
        return blocked
    domain = business.owned_domain(workspace, domain_id)
    if domain is None:
        abort(404)
    from services.auth_rate_limit import AuthRateLimited, consume_limit
    try:
        consume_limit('business-verify-hour', str(current_user.id), 20, 3600)
        consume_limit('business-verify-minute', str(current_user.id), 5, 60)
        business.verify_domain(domain)
    except AuthRateLimited:
        return _back('error:rate_limited', f'domain-{domain_id}')
    except business.BusinessError as error:
        return _back('error:' + str(error), f'domain-{domain_id}')
    return _back('verified_flash', f'domain-{domain_id}')


@business_bp.route('/isletme/panel/domains/<int:domain_id>/check', methods=['POST'])
@login_required
def check_now(domain_id):
    workspace, _, blocked = _access()
    if blocked:
        return blocked
    domain = business.owned_domain(workspace, domain_id)
    if domain is None or domain.verified_at is None:
        abort(404)
    from services.auth_rate_limit import AuthRateLimited, consume_limit
    try:
        consume_limit('business-check-day', str(current_user.id), 5, 86400)
    except AuthRateLimited:
        return _back('error:check_limit', f'domain-{domain_id}')
    try:
        from celery_app import celery, require_broker
        require_broker(celery)
        celery.send_task('business_check_now', args=[domain.id])
    except Exception:
        current_app.logger.exception('Business check could not be queued')
        return _back('error:check_unavailable', f'domain-{domain_id}')
    return _back('check_queued', f'domain-{domain_id}')


@business_bp.route('/isletme/panel/lookalikes/<int:lookalike_id>/dismiss', methods=['POST'])
@login_required
def dismiss_lookalike(lookalike_id):
    return _mark_lookalike(lookalike_id, 'dismissed', 'look_dismissed_flash')


@business_bp.route('/isletme/panel/lookalikes/<int:lookalike_id>/mine', methods=['POST'])
@login_required
def mine_lookalike(lookalike_id):
    return _mark_lookalike(lookalike_id, 'mine', 'look_mine_flash')


def _workspace_lookalike(workspace, lookalike_id):
    from models import BusinessDomain, BusinessLookalike
    return (BusinessLookalike.query.join(BusinessDomain, BusinessDomain.id == BusinessLookalike.domain_id)
            .filter(BusinessLookalike.id == lookalike_id, BusinessDomain.workspace_id == workspace.id).first())


@business_bp.route('/isletme/panel/lookalikes/<int:lookalike_id>/takedown')
@login_required
def takedown(lookalike_id):
    """Evidence and ready-to-send reports for one look-alike (owner and members may look; the fake is never opened)."""
    lang, text = _text()
    workspace, role, blocked = _access()
    if blocked:
        return blocked
    row = _workspace_lookalike(workspace, lookalike_id)
    if row is None:
        abort(404)
    from extensions import db
    from models import BusinessDomain, User
    from services import business_takedown
    from services.auth_rate_limit import AuthRateLimited, consume_limit
    try:
        consume_limit('business-takedown-hour', str(current_user.id), 30, 3600)
    except AuthRateLimited:
        return _back('error:rate_limited', 'domains')
    records = business_takedown.gather(row)
    domain = db.session.get(BusinessDomain, row.domain_id)
    owner = db.session.get(User, workspace.owner_id)
    items = business_takedown.reports(row, domain.domain, workspace.name, getattr(owner, 'email', ''), records, lang)
    page = render_template('business_takedown.html', t=text, lang=lang, row=row, domain=domain, role=role, items=items,
                           url='https://' + row.name + '/')
    return page, 200, {'Cache-Control': 'private, no-store', 'Referrer-Policy': 'no-referrer'}


@business_bp.route('/isletme/panel/lookalikes/<int:lookalike_id>/reported', methods=['POST'])
@login_required
def lookalike_reported(lookalike_id):
    workspace, _, blocked = _access(owner_only=True)
    if blocked:
        return blocked
    row = _workspace_lookalike(workspace, lookalike_id)
    if row is None:
        abort(404)
    from datetime import datetime, timezone
    from extensions import db
    row.reported_at = datetime.now(timezone.utc).replace(tzinfo=None)
    db.session.commit()
    return _back('td_reported_flash', f'domain-{row.domain_id}')


def _mark_lookalike(lookalike_id, status, notice):
    """Owner only; the name must belong to one of this workspace's domains (404 otherwise)."""
    workspace, _, blocked = _access(owner_only=True)
    if blocked:
        return blocked
    from extensions import db
    from models import BusinessDomain, BusinessLookalike
    row = (BusinessLookalike.query.join(BusinessDomain, BusinessDomain.id == BusinessLookalike.domain_id)
           .filter(BusinessLookalike.id == lookalike_id, BusinessDomain.workspace_id == workspace.id).first())
    if row is None:
        abort(404)
    row.status = status
    db.session.commit()
    return _back(notice, f'domain-{row.domain_id}')


@business_bp.route('/isletme/panel/settings', methods=['POST'])
@login_required
def save_settings():
    workspace, _, blocked = _access(owner_only=True)
    if blocked:
        return blocked
    lang = request.form.get('alert_lang')
    workspace.alert_lang = lang if lang in business_page.CONTENT else 'tr'
    workspace.instant_alerts = request.form.get('instant_alerts') == 'on'
    workspace.daily_digest = request.form.get('daily_digest') == 'on'
    name = ' '.join((request.form.get('company') or '').split())[:80]
    if name:  # the company name signs reports, emails and the monthly PDF; empty keeps the current one
        workspace.name = name
    from extensions import db
    db.session.commit()
    return _back('saved_flash', 'settings')


@business_bp.route('/isletme/panel/alerts/test', methods=['POST'])
@login_required
def test_alert():
    workspace, _, blocked = _access(owner_only=True)
    if blocked:
        return blocked
    from services.auth_rate_limit import AuthRateLimited, consume_limit
    try:
        consume_limit('business-test-alert', str(current_user.id), 3, 3600)
    except AuthRateLimited:
        return _back('error:test_limit', 'settings')
    try:
        from celery_app import celery, require_broker
        require_broker(celery)
        celery.send_task('business_test_alert', args=[workspace.id, current_user.id])
    except Exception:
        current_app.logger.exception('Business test alert could not be queued')
        return _back('error:check_unavailable', 'settings')
    return _back('test_queued', 'settings')


@business_bp.route('/isletme/panel/domains/<int:domain_id>/remove', methods=['POST'])
@login_required
def remove_domain(domain_id):
    workspace, _, blocked = _access(owner_only=True)
    if blocked:
        return blocked
    domain = business.owned_domain(workspace, domain_id)
    if domain is None:
        abort(404)
    business.remove_domain(domain)
    return _back('removed_flash', 'domains')


# ------------------------------------------------------------------ team

@business_bp.route('/isletme/panel/members', methods=['POST'])
@login_required
def invite_member():
    workspace, _, blocked = _access(owner_only=True)
    if blocked:
        return blocked
    from services.auth_rate_limit import AuthRateLimited, consume_limit
    try:
        consume_limit('business-invite-day', str(current_user.id), 20, 86400)
        member = business.invite(workspace, current_user, request.form.get('email', ''))
    except AuthRateLimited:
        return _back('error:invite_limit', 'team')
    except business.BusinessError as error:
        return _back('error:' + str(error), 'team')
    if member.accepted_at is not None:
        return _back('invited_flash', 'team')
    return _back('invited_flash' if _send_invitation(workspace, member) else 'invite_mail_failed', 'team')


def _send_invitation(workspace, member):
    import os
    from services.email_templates import action_email
    text = business_page.CONTENT.get(workspace.alert_lang) or business_page.CONTENT['tr']
    words = text['invite_mail']
    owner = current_user.email or current_user.username
    paragraphs = [p.format(owner=owner, workspace=workspace.name) for p in words['paragraphs']]
    link = os.getenv('BASE_URL', 'https://myscanners.com').rstrip('/') + url_for('business.accept_invitation', token=member.token)
    html, plain = action_email(words['title'], words['greeting'], paragraphs, words['button'], link, words['note'],
                               lang=text['lang'])
    try:
        from app import send_email
        return bool(send_email(member.email, words['subject'], plain, html))
    except Exception:
        current_app.logger.exception('Business invitation email failed')
        return False


@business_bp.route('/isletme/davet/<token>')
@login_required
def accept_invitation(token):
    lang, text = _text()
    outcome = business.accept(token, current_user)
    if outcome == 'accepted':
        response = _back('joined_flash')
        response.headers['Referrer-Policy'] = 'no-referrer'
        return response
    page = render_template('business_invite.html', t=text, lang=lang, message=text['invite_outcomes'][outcome])
    # The token is in the address: keep it out of caches and Referer headers.
    return page, 404 if outcome == 'invalid' else 403, {'Cache-Control': 'private, no-store', 'Referrer-Policy': 'no-referrer'}


@business_bp.route('/isletme/panel/members/<int:member_id>/remove', methods=['POST'])
@login_required
def remove_member(member_id):
    workspace, _, blocked = _access(owner_only=True)
    if blocked:
        return blocked
    from extensions import db
    from models import BusinessMember
    member = BusinessMember.query.filter_by(id=member_id, workspace_id=workspace.id).first()
    if member is None:
        abort(404)
    db.session.delete(member)
    db.session.commit()
    return _back('member_removed_flash', 'team')


# ------------------------------------------------------------------ Telegram

@business_bp.route('/isletme/panel/telegram/link', methods=['POST'])
@login_required
def telegram_link():
    """Owner or member: a one-time code, then straight to the bot (each person links their own chat)."""
    _, _, blocked = _access()
    if blocked:
        return blocked
    from services.auth_rate_limit import AuthRateLimited, consume_limit
    from services.business_telegram import start_link
    try:
        consume_limit('business-telegram-link', str(current_user.id), 10, 3600)
    except AuthRateLimited:
        return _back('error:rate_limited', 'telegram')
    link = start_link(current_user)
    if link is None:
        abort(404)
    return redirect(link)


@business_bp.route('/isletme/panel/telegram/unlink', methods=['POST'])
@login_required
def telegram_unlink():
    _, _, blocked = _access()
    if blocked:
        return blocked
    from services.business_telegram import unlink
    unlink(current_user.id)
    return _back('telegram_unlinked_flash', 'telegram')


# ------------------------------------------------------------------ monthly report

@business_bp.route('/isletme/panel/report.pdf')
@login_required
def monthly_report():
    workspace, _, blocked = _access()
    if blocked:
        return blocked
    from flask import send_file
    from services.auth_rate_limit import AuthRateLimited, consume_limit
    from services.business_report import generate_business_report
    try:
        consume_limit('business-report-hour', str(current_user.id), 10, 3600)
    except AuthRateLimited:
        return _back('error:report_limit', 'report')
    lang, _ = _text()
    pdf = generate_business_report(workspace, lang)
    response = send_file(pdf, mimetype='application/pdf', as_attachment=True,
                         download_name=f'myscanner-isletme-{workspace.id}.pdf')
    response.headers['Cache-Control'] = 'private, no-store'
    return response


# ------------------------------------------------------------------ free check

def _free_text():
    from services.business_free_check_page import CONTENT as FREE
    lang = current_language()
    lang = lang if lang in FREE else 'en'
    return lang, FREE[lang]


NO_STORE = {'Cache-Control': 'private, no-store'}


@business_bp.route('/isletme/ucretsiz-kontrol', methods=['GET', 'POST'])
def free_check():
    """The free check form. Starting a check needs a signed-in account with a verified email."""
    from services import business_free_check as free
    lang, text = _free_text()
    signed = current_user.is_authenticated
    allowed = business.pilot_allowed(current_user)
    value, error = request.args.get('domain', '')[:253], None
    if request.method == 'POST':
        if not signed:
            return redirect(url_for('login', next=url_for('business.free_check')))
        value = request.form.get('domain', '')[:253]
        error = 'verify' if not allowed else None
        if error is None:
            try:
                domain = free.normalize(value)
            except free.FreeCheckError as problem:
                error = str(problem)
        if error is None:
            error = _start_free_check(free, domain, lang)
            if not isinstance(error, str):
                return redirect(url_for('business.free_result', token=error.token))
    recent = free.recent(current_user.id) if signed else []
    page = render_template('business_free_check.html', t=text, lang=lang, signed=signed, allowed=allowed, value=value,
                           error=error, recent=recent, view='form')
    return page, 400 if error else 200, NO_STORE


def _start_free_check(free, domain, lang):
    """The new row, or an error code. A domain checked in the last day is answered at once and costs no check."""
    from services.auth_rate_limit import AuthRateLimited, consume_limit
    if free.reusable(domain) is None:
        try:
            from celery_app import celery, require_broker
            require_broker(celery)
        except Exception:
            current_app.logger.exception('Free check could not reach the queue')
            return 'unavailable'
        if not current_user.is_admin:
            try:
                consume_limit('business-free-check-day', str(current_user.id), free.PER_DAY, 86400)
            except AuthRateLimited:
                return 'limit'
            try:
                consume_limit('business-free-check-all', 'all', free.ALL_PER_DAY, 86400)
            except AuthRateLimited:
                return 'busy'
    row, queue = free.start(current_user, domain, lang)
    if queue:
        try:
            from tasks import business_free_check
            business_free_check.apply_async(args=[row.id])
        except Exception:
            current_app.logger.exception('Free check could not be queued')
            from extensions import db
            row.status = 'failed'
            db.session.commit()
            return 'unavailable'
    return row


def _free_row(token):
    from models import BusinessFreeCheck
    row = BusinessFreeCheck.query.filter_by(token=token[:32]).first()
    if row is None or row.user_id != current_user.id:
        abort(404)  # only the person who started it; nobody can guess or open another person's check
    return row


@business_bp.route('/isletme/ucretsiz-kontrol/<token>')
@login_required
def free_result(token):
    from services import business_free_check as free
    from services.business_report import verdict
    lang, text = _free_text()
    row = _free_row(token)
    state = free.state_of(row)
    results = free.results_of(row) if state == 'done' else {}
    score = free.score(results) if results else None
    page = render_template('business_free_check.html', t=text, lang=lang, view='result', row=row, state=state,
                           rows=free.rows(results, text) if results else [], score=score, tone=verdict(score)[0],
                           summary=free.summary(results, text) if results else '', todo=free.todo(results, text),
                           help_source=FREE_SOURCE, recent=[])
    return page, 200, NO_STORE


@business_bp.route('/isletme/ucretsiz-kontrol/<token>/durum')
@login_required
def free_status(token):
    from flask import jsonify
    from services import business_free_check as free
    return jsonify({'state': free.state_of(_free_row(token))}), 200, NO_STORE


@business_bp.route('/isletme/ucretsiz-kontrol/<token>/pdf')
@login_required
def free_pdf(token):
    from flask import send_file
    from services import business_free_check as free
    from services.business_free_check_report import generate
    row = _free_row(token)
    if free.state_of(row) != 'done':
        abort(404)
    lang, _ = _free_text()
    response = send_file(generate(row, lang), mimetype='application/pdf', as_attachment=True,
                         download_name=f'myscanner-free-check-{row.domain}.pdf')
    response.headers['Cache-Control'] = 'private, no-store'
    return response


BRAND_NOTICE = 'brand_notice'


def _brand_text():
    from services import business_brand_page
    lang = current_language()
    lang = lang if lang in business_brand_page.CONTENT else 'en'
    return lang, business_brand_page.CONTENT[lang]


@business_bp.route('/isletme/panel/marka')
@login_required
def brand():
    from services import business_brand
    lang, text = _brand_text()
    workspace, role, blocked = _access()
    if blocked:
        return blocked
    response = render_template('business_brand.html', t=text, lang=lang, workspace=workspace, role=role,
                               items=business_brand.items(workspace.id), notice=session.pop(BRAND_NOTICE, None),
                               per_kind=business_brand.PER_KIND, social_link=business_brand.social_link)
    return response, 200, {'Cache-Control': 'private, no-store'}


def _brand_back(notice, kind=None):
    session[BRAND_NOTICE] = notice
    return redirect(url_for('business.brand') + (f'#{kind}' if kind else ''))


@business_bp.route('/isletme/panel/marka', methods=['POST'])
@login_required
def brand_add():
    from services import business_brand
    from services.auth_rate_limit import AuthRateLimited, consume_limit
    workspace, _, blocked = _access(owner_only=True)
    if blocked:
        return blocked
    kind = request.form.get('kind', '')
    kind = kind if kind in business_brand.KINDS else None
    try:
        consume_limit('business-brand-add', str(current_user.id), 60, 3600)
        business_brand.add(workspace, kind, request.form.get('value', ''), request.form.get('platform', '')[:12])
    except AuthRateLimited:
        return _brand_back('error:rate_limited', kind)
    except business_brand.BrandError as error:
        return _brand_back('error:' + str(error), kind)
    return _brand_back('added_name' if kind == 'name' else 'added', kind)


@business_bp.route('/isletme/panel/marka/<int:item_id>/remove', methods=['POST'])
@login_required
def brand_remove(item_id):
    from services import business_brand
    workspace, _, blocked = _access(owner_only=True)
    if blocked:
        return blocked
    if not business_brand.remove(workspace, item_id):
        abort(404)
    return _brand_back('removed')


INCIDENT_NOTICE = 'incident_notice'


def _incident_text():
    from services import business_incident_page
    lang = current_language()
    lang = lang if lang in business_incident_page.CONTENT else 'en'
    return lang, business_incident_page.CONTENT[lang]


def _incident_back(notice, incident_id=None):
    session[INCIDENT_NOTICE] = notice
    if incident_id:
        return redirect(url_for('business.incident', incident_id=incident_id))
    return redirect(url_for('business.incidents'))


def _queue_evidence(incident):
    """Start collecting evidence in the worker. False when the queue is down (the row says 'failed' then)."""
    from extensions import db
    try:
        from tasks import business_incident_evidence
        business_incident_evidence.apply_async(args=[incident.id])
        incident.evidence_state = 'queued'
        db.session.commit()
        return True
    except Exception:
        db.session.rollback()
        incident.evidence_state = 'failed'
        db.session.commit()
        return False


@business_bp.route('/isletme/panel/olaylar')
@login_required
def incidents():
    from services import business_brand, business_incident
    lang, text = _incident_text()
    workspace, role, blocked = _access()
    if blocked:
        return blocked
    open_rows, closed_rows = business_incident.listing(workspace.id)
    response = render_template('business_incidents.html', t=text, lang=lang, workspace=workspace, role=role,
                               open_rows=open_rows, closed_rows=closed_rows[:50], notice=session.pop(INCIDENT_NOTICE, None),
                               ready=business_incident._primary(workspace.id) is not None,
                               step_number=business_incident.step_number, social_link=business_brand.social_link)
    return response, 200, {'Cache-Control': 'private, no-store'}


@business_bp.route('/isletme/panel/olaylar', methods=['POST'])
@login_required
def incident_add():
    from services import business_incident
    from services.auth_rate_limit import AuthRateLimited, consume_limit
    workspace, _, blocked = _access(owner_only=True)
    if blocked:
        return blocked
    kind = request.form.get('kind', '')
    try:
        consume_limit('business-incident-add', str(current_user.id), 30, 86400)
        if kind == 'site':
            row = business_incident.open_site(workspace, request.form.get('value', ''), request.form.get('note', ''))
        elif kind == 'social':
            row = business_incident.open_social(workspace, request.form.get('platform', '')[:12],
                                                request.form.get('value', ''), request.form.get('note', ''))
        else:
            return _incident_back('error:bad_kind')
    except AuthRateLimited:
        return _incident_back('error:rate_limited')
    except business_incident.IncidentError as error:
        return _incident_back('error:' + str(error))
    if row.kind == 'site' and row.evidence_at is None and row.evidence_state == 'queued':
        _queue_evidence(row)
        return _incident_back('opened', row.id)
    return _incident_back('opened_social' if row.kind == 'social' else 'exists', row.id)


@business_bp.route('/isletme/panel/lookalikes/<int:lookalike_id>/olay', methods=['POST'])
@login_required
def lookalike_incident(lookalike_id):
    from services import business_incident
    from services.auth_rate_limit import AuthRateLimited, consume_limit
    workspace, _, blocked = _access(owner_only=True)
    if blocked:
        return blocked
    lookalike = _workspace_lookalike(workspace, lookalike_id)
    if lookalike is None:
        abort(404)
    try:
        consume_limit('business-incident-add', str(current_user.id), 30, 86400)
        row = business_incident.open_from_lookalike(workspace, lookalike)
    except AuthRateLimited:
        return _incident_back('error:rate_limited')
    except business_incident.IncidentError as error:
        return _incident_back('error:' + str(error))
    if row.evidence_at is None and row.evidence_state == 'queued':
        _queue_evidence(row)
        return _incident_back('opened', row.id)
    return _incident_back('exists', row.id)


def _incident_or_404(workspace, incident_id):
    from services import business_incident
    row = business_incident.incident_for(workspace, incident_id)
    if row is None:
        abort(404)
    return row


@business_bp.route('/isletme/panel/olaylar/<int:incident_id>')
@login_required
def incident(incident_id):
    from extensions import db
    from models import BusinessDomain, User
    from services import business_brand, business_incident
    lang, text = _incident_text()
    workspace, role, blocked = _access()
    if blocked:
        return blocked
    row = _incident_or_404(workspace, incident_id)
    domain = db.session.get(BusinessDomain, row.domain_id)
    owner = db.session.get(User, workspace.owner_id)
    email = getattr(owner, 'email', '')
    items, social = [], None
    if row.kind == 'site' and row.evidence_at is not None:
        items = business_incident.reports(row, domain.domain, workspace.name, email, lang)
    elif row.kind == 'social':
        social = business_incident.social_report(row, domain.domain, workspace.name, lang)
    page = render_template('business_incident.html', t=text, lang=lang, workspace=workspace, role=role, row=row,
                           domain=domain, facts=business_incident.evidence_of(row), steps=business_incident.steps(row),
                           items=items, social=social, notice=session.pop(INCIDENT_NOTICE, None),
                           can_refresh=business_incident.can_refresh(row), social_link=business_brand.social_link)
    return page, 200, {'Cache-Control': 'private, no-store', 'Referrer-Policy': 'no-referrer'}


@business_bp.route('/isletme/panel/olaylar/<int:incident_id>/<action>', methods=['POST'])
@login_required
def incident_action(incident_id, action):
    from services import business_incident
    from services.auth_rate_limit import AuthRateLimited, consume_limit
    if action not in ('kanit', 'onayla', 'bildirildi', 'kaldirildi', 'yanlis'):
        abort(404)
    workspace, _, blocked = _access(owner_only=True)
    if blocked:
        return blocked
    row = _incident_or_404(workspace, incident_id)
    if action == 'kanit':
        if not business_incident.can_refresh(row):
            return _incident_back('error:rate_limited', row.id)
        try:
            consume_limit('business-incident-evidence', str(current_user.id), 10, 3600)
        except AuthRateLimited:
            return _incident_back('error:rate_limited', row.id)
        return _incident_back('refreshing' if _queue_evidence(row) else 'error:busy', row.id)
    if row.status != 'open':
        abort(409)
    if action == 'onayla':
        business_incident.confirm(row)
        return _incident_back('confirmed', row.id)
    if action == 'bildirildi':
        business_incident.mark_reported(row)
        return _incident_back('reported', row.id)
    if action == 'kaldirildi':
        business_incident.close_removed(row)
        return _incident_back('closed', row.id)
    business_incident.dismiss(row)
    return _incident_back('dismissed', row.id)


@business_bp.route('/isletme/panel/olaylar/<int:incident_id>/ekran.jpg')
@login_required
def incident_shot(incident_id):
    from flask import send_file
    from services import business_incident
    workspace, _, blocked = _access()
    if blocked:
        return blocked
    row = _incident_or_404(workspace, incident_id)
    path = business_incident.shot_path(workspace.id, row.shot) if row.shot else None
    if path is None or not path.is_file():
        abort(404)
    response = send_file(path, mimetype='image/jpeg', max_age=0)
    response.headers['Cache-Control'] = 'private, no-store'
    return response


@business_bp.route('/isletme/panel/olaylar/<int:incident_id>/pdf')
@login_required
def incident_pdf(incident_id):
    from flask import send_file
    from services.business_incident_report import generate
    lang, _ = _incident_text()
    workspace, _, blocked = _access()
    if blocked:
        return blocked
    row = _incident_or_404(workspace, incident_id)
    response = send_file(generate(row, workspace.name, lang), mimetype='application/pdf', as_attachment=True,
                         download_name=f'myscanner-incident-{row.id}.pdf')
    response.headers['Cache-Control'] = 'private, no-store'
    return response


@business_bp.route('/admin/business-brands')
@login_required
def admin_brands():
    if not current_user.is_admin:
        abort(404)
    from models import BusinessDomain, BusinessWorkspace
    from services import business_brand
    pending = business_brand.pending_names()
    decided = business_brand.recent_decisions()
    ids = {row.workspace_id for row in pending + decided}
    workspaces = {w.id: w for w in BusinessWorkspace.query.filter(BusinessWorkspace.id.in_(ids))} if ids else {}
    domains = {}
    for row in BusinessDomain.query.filter(BusinessDomain.workspace_id.in_(ids)).all() if ids else []:
        domains.setdefault(row.workspace_id, []).append(row)
    response = render_template('admin_business_brands.html', pending=pending, decided=decided, workspaces=workspaces,
                               domains=domains)
    return response, 200, {'Cache-Control': 'private, no-store'}


@business_bp.route('/admin/business-brands/<int:item_id>/<decision>', methods=['POST'])
@login_required
def admin_brand_decide(item_id, decision):
    if not current_user.is_admin:
        abort(404)
    if decision not in ('approve', 'reject'):
        abort(404)
    from services import business_brand
    if business_brand.decide(item_id, decision == 'approve') is None:
        abort(404)
    return redirect(url_for('business.admin_brands'))


@business_bp.route('/admin/business-leads')
@login_required
def admin_leads():
    if not current_user.is_admin:
        abort(404)
    lang, text = _text()
    from services.business_free_check import stats as free_stats
    from services.business_brand import pending_names
    return render_template('admin_business_leads.html', stats=business.lead_stats(), sectors=text['sectors'],
                           free=free_stats(), brands_waiting=len(pending_names()))


def _counted(lang):
    """Arabic nouns after a number change form ("منذ 3 أيام", "منذ 11 يومًا"); other languages stay as written."""
    from services.report_i18n import arabic_counts
    return arabic_counts if lang == 'ar' else (lambda text: text)
