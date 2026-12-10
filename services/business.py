"""MyScanner Business (İşletme): access, workspaces, domain ownership proof and setup-help requests.

Nothing is sold here: early access is free. Any account with a verified email opens a
workspace by itself (administrators too). A domain is monitored only after its owner proves
control with a DNS TXT record, so nobody can watch a company's domain without its consent.
"""
import os
import re
import secrets
from datetime import datetime, timezone

import dns.exception
import dns.resolver

from extensions import db
from services.target_verification import TargetProofError, normalize_origin

RECORD_PREFIX = '_myscanner.'
VALUE_PREFIX = 'myscanner-business='
DOMAINS_PER_WORKSPACE = 3  # pilot limit
SECTORS = ('eshop', 'agency', 'accounting', 'health', 'education', 'other')
EMAIL = re.compile(r'[^@\s]{1,64}@[^@\s]{1,189}\.[A-Za-z]{2,24}')


class BusinessError(ValueError):
    """A problem the user can fix. The message is a code; the page shows its text (business_page.CONTENT[lang]['errors'])."""


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def pilot_allowed(user, environ=None):
    """Who may own a workspace: every account with a verified email (early access is open to all), and administrators.

    Opening is safe without a manual approval: nothing is checked until the owner proves a domain is theirs
    with a DNS TXT record, and a workspace holds at most 3 domains and 5 people.
    """
    if not getattr(user, 'is_authenticated', False):
        return False
    if getattr(user, 'is_admin', False) or getattr(user, 'role', None) == 'admin':
        return True
    email = (getattr(user, 'email', '') or '').strip()
    return bool(email) and getattr(user, 'is_verified', False) is True


def _site_language():
    from flask import has_request_context
    if not has_request_context():
        return None
    from services.site_i18n import current_language
    return current_language()


def workspace_for(user, create=False):
    from models import BusinessWorkspace
    workspace = BusinessWorkspace.query.filter_by(owner_id=user.id).first()
    if workspace is None and create:
        name = (getattr(user, 'username', '') or 'MyScanner')[:80]
        workspace = BusinessWorkspace(owner_id=user.id, name=name, status='pilot')
        if _site_language() == 'ar':
            workspace.alert_lang = 'ar'  # someone using the Arabic site gets Arabic alerts; Turkish stays the default
        db.session.add(workspace)
        db.session.commit()
    return workspace


def normalize_domain(value):
    """A public site name from what a person types: 'https://www.Shop.com/' -> 'shop.com'."""
    if isinstance(value, str):
        value = value.strip()
        value = re.sub(r'^https?://', '', value, flags=re.I).split('/')[0].split('?')[0].split('#')[0]
    try:
        _, hostname = normalize_origin(value)
    except TargetProofError:
        raise BusinessError('bad_domain') from None
    return hostname[4:] if hostname.startswith('www.') and hostname.count('.') >= 2 else hostname


def record_name(domain):
    return RECORD_PREFIX + domain.domain


def record_value(domain):
    return VALUE_PREFIX + domain.token


def add_domain(workspace, value):
    from models import BusinessDomain
    name = normalize_domain(value)
    existing = BusinessDomain.query.filter_by(workspace_id=workspace.id, domain=name).first()
    if existing is not None:
        return existing
    if BusinessDomain.query.filter_by(workspace_id=workspace.id).count() >= DOMAINS_PER_WORKSPACE:
        raise BusinessError('limit')
    domain = BusinessDomain(workspace_id=workspace.id, domain=name, token=secrets.token_hex(16))
    db.session.add(domain)
    db.session.commit()
    return domain


def owned_domain(workspace, domain_id):
    from models import BusinessDomain
    if workspace is None:
        return None
    return BusinessDomain.query.filter_by(id=domain_id, workspace_id=workspace.id).first()


def lookup_txt(name):
    """TXT values at one exact name, bounded in time and size."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = 2
    resolver.lifetime = 4
    values = []
    for answer in resolver.resolve(name + '.', 'TXT', search=False, lifetime=4):
        raw = b''.join(answer.strings)
        if len(raw) <= 256:
            try:
                values.append(raw.decode('ascii'))
            except UnicodeDecodeError:
                continue
        if len(values) >= 32:
            break
    return values


def verify_domain(domain, lookup=None):
    """Mark the domain verified when its TXT record holds our value; DNS errors never verify."""
    expected = record_value(domain)
    try:
        values = (lookup or lookup_txt)(record_name(domain))
    except dns.resolver.NXDOMAIN:
        values = []
    except (dns.exception.DNSException, OSError):
        raise BusinessError('dns_unavailable') from None
    domain.last_checked_at = _now()
    if not any(isinstance(v, str) and secrets.compare_digest(v.strip(), expected) for v in values):
        db.session.commit()
        raise BusinessError('not_found_yet')
    first_time = domain.verified_at is None
    domain.verified_at = domain.last_checked_at
    db.session.commit()
    if first_time:
        _tell_admins(domain)
    return domain


def _tell_admins(domain):
    """Let the operator know a company proved a domain (Telegram, through the bulk worker). Never blocks the owner."""
    try:
        from celery_app import celery, require_broker
        require_broker(celery)
        celery.send_task('business_admin_notice', args=[domain.id])
    except Exception:
        pass


def remove_domain(domain):
    db.session.delete(domain)
    db.session.commit()


def serialize(domain):
    return {'id': domain.id, 'domain': domain.domain, 'verified': domain.verified_at is not None,
            'record_name': record_name(domain), 'record_value': record_value(domain),
            'verified_at': domain.verified_at, 'last_checked_at': domain.last_checked_at}


# ------------------------------------------------------------------ pre-registration (public page)

def normalize_email(value):
    value = (value or '').strip().lower()
    return value if len(value) <= 254 and EMAIL.fullmatch(value) else None


def normalize_website(value):
    value = (value or '').strip()
    if not value:
        return None
    try:
        return normalize_domain(value)
    except BusinessError:
        return None


def pre_register(email, website, sector, source, lang, user_id=None):
    """Add a pre-registration once. Returns 'added' or 'already'."""
    from models import BusinessLead
    if BusinessLead.query.filter_by(email=email).first():
        return 'already'
    db.session.add(BusinessLead(email=email, website=website, sector=sector if sector in SECTORS else 'other',
                                source=source, lang=lang, user_id=user_id))
    db.session.commit()
    return 'added'


def lead_stats():
    from sqlalchemy import func
    from models import BusinessLead
    rows = db.session.query(BusinessLead.sector, func.count()).group_by(BusinessLead.sector).all()
    latest = BusinessLead.query.order_by(BusinessLead.created_at.desc()).limit(50).all()
    return {'total': sum(count for _, count in rows), 'by_sector': sorted(rows, key=lambda row: -row[1]), 'latest': latest}


# ------------------------------------------------------------------ team

MEMBERS_PER_WORKSPACE = 4  # plus the owner: five people


def access(user, environ=None):
    """(workspace, 'owner' | 'member') for this account, or (None, None).

    An accepted invitation wins; otherwise every verified account owns a workspace of its own.
    """
    from models import BusinessMember, BusinessWorkspace
    if not getattr(user, 'is_authenticated', False):
        return None, None
    # A teammate who accepted an invitation works in that team's workspace (one workspace per person).
    member = (BusinessMember.query.filter(BusinessMember.user_id == user.id, BusinessMember.accepted_at.isnot(None))
              .order_by(BusinessMember.accepted_at).first())
    workspace = db.session.get(BusinessWorkspace, member.workspace_id) if member else None
    if workspace is not None:
        return workspace, 'member'
    if pilot_allowed(user, environ):
        return workspace_for(user, create=True), 'owner'
    return None, None


def invite(workspace, owner, value):
    """A pending invitation for an email. Raises BusinessError('bad_email' | 'self' | 'team_full')."""
    from models import BusinessMember
    email = normalize_email(value)
    if email is None:
        raise BusinessError('bad_email')
    if email == (owner.email or '').strip().lower():
        raise BusinessError('self')
    existing = BusinessMember.query.filter_by(workspace_id=workspace.id, email=email).first()
    if existing is not None:
        return existing
    if BusinessMember.query.filter_by(workspace_id=workspace.id).count() >= MEMBERS_PER_WORKSPACE:
        raise BusinessError('team_full')
    member = BusinessMember(workspace_id=workspace.id, email=email, token=secrets.token_urlsafe(32))
    db.session.add(member)
    db.session.commit()
    return member


def accept(token, user):
    """Accept an invitation while signed in with the invited, verified address. Returns an outcome code."""
    from models import BusinessMember
    if not isinstance(token, str) or not 20 <= len(token) <= 64:
        return 'invalid'
    member = BusinessMember.query.filter_by(token=token).first()
    if member is None:
        return 'invalid'
    if getattr(user, 'is_verified', False) is not True:
        return 'unverified'
    if (user.email or '').strip().lower() != member.email:
        return 'wrong_account'
    if member.accepted_at is None and _owns_domains(user):
        return 'own_workspace'  # joining would hide their own monitored domains: one workspace per person
    if member.accepted_at is None:
        member.user_id, member.accepted_at = user.id, _now()
        db.session.commit()
    elif member.user_id != user.id:
        return 'invalid'
    return 'accepted'


def verified_owner(user_id, domain):
    """True when this account owns, or is an accepted member of, a workspace with this domain (or its parent) verified."""
    from models import BusinessDomain, BusinessMember, BusinessWorkspace
    if not user_id or not isinstance(domain, str) or not domain:
        return False
    try:
        user_id = int(user_id)
        workspaces = {w.id for w in BusinessWorkspace.query.filter_by(owner_id=user_id).all()}
        workspaces |= {m.workspace_id for m in BusinessMember.query.filter(BusinessMember.user_id == user_id,
                                                                           BusinessMember.accepted_at.isnot(None)).all()}
        if not workspaces:
            return False
        domain = domain.lower().rstrip('.')
        names = [domain] + ['.'.join(domain.split('.')[i:]) for i in range(1, domain.count('.'))]
        return BusinessDomain.query.filter(BusinessDomain.workspace_id.in_(workspaces), BusinessDomain.domain.in_(names),
                                           BusinessDomain.verified_at.isnot(None)).first() is not None
    except Exception:
        return False  # never show takeover names when ownership can't be confirmed


def _owns_domains(user):
    from models import BusinessDomain, BusinessWorkspace
    own = BusinessWorkspace.query.filter_by(owner_id=user.id).first()
    return own is not None and BusinessDomain.query.filter_by(workspace_id=own.id).count() > 0


def members(workspace):
    from models import BusinessMember
    return BusinessMember.query.filter_by(workspace_id=workspace.id).order_by(BusinessMember.created_at).all()
