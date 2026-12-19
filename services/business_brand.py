"""MyScanner Business: the brand fingerprint of a company.

Four kinds of facts, entered by the workspace owner:
- name:   brand names and spellings ("Mağazam", "Magazam Home"). Each becomes a look-alike label
          (magazam, magazamhome) that the daily watch and the certificate search use, in addition to the
          watched domain's own name. A new name waits for an administrator before it is used, because it
          widens what the owner can see (look-alike names of that brand).
- domain: other official domains (a second shop, a campaign site). Look-alike names that match one are
          recorded as the owner's ("mine") instead of as imitations.
- phone:  customer-service and WhatsApp numbers.
- social: official accounts (Instagram, Facebook, TikTok, X, YouTube, LinkedIn, Telegram).
Phone numbers and accounts are kept for the customer check page, which tells a customer whether a number
or an account is the company's own.
"""
import re
import unicodedata
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

from extensions import db

KINDS = ('name', 'domain', 'phone', 'social')
PER_KIND = 10
PHONE_PLATFORMS = ('phone', 'whatsapp')
SOCIAL_HOSTS = {
    'instagram': ('instagram.com',),
    'facebook': ('facebook.com', 'fb.com'),
    'tiktok': ('tiktok.com',),
    'x': ('x.com', 'twitter.com'),
    'youtube': ('youtube.com',),
    'linkedin': ('linkedin.com',),
    'telegram': ('t.me', 'telegram.me'),
}
SOCIAL_LINKS = {
    'instagram': 'instagram.com/{}', 'facebook': 'facebook.com/{}', 'tiktok': 'tiktok.com/@{}', 'x': 'x.com/{}',
    'youtube': 'youtube.com/{}', 'linkedin': 'linkedin.com/{}', 'telegram': 't.me/{}',
}
HANDLE = re.compile(r'^[a-z0-9._-]{1,60}$')
LABEL = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
FOLD = str.maketrans('çğıöşüâîûÇĞİIÖŞÜÂÎÛ', 'cgiosuaiuCGIIOSUAIU')


class BrandError(ValueError):
    """A problem the owner can fix; the message is a code shown in their language."""


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ------------------------------------------------------------------ normalizing what the owner types

def name_label(text):
    """The look-alike label of a brand name: 'Mağazam Home' -> 'magazamhome'."""
    folded = unicodedata.normalize('NFKD', str(text or '').translate(FOLD).lower())
    return ''.join(ch for ch in folded if ch.isascii() and ch.isalnum())


def normalize_name(text):
    """(label, display) or BrandError: 4 to 30 letters or digits once spaces and signs are dropped."""
    display = ' '.join(str(text or '').split())[:40]
    if any(unicodedata.category(ch).startswith('C') for ch in display):
        raise BrandError('name_bad')
    label = name_label(display)
    if len(label) < 4:
        raise BrandError('name_short')
    if len(label) > 30 or not LABEL.match(label):
        raise BrandError('name_bad')
    return label, display


def normalize_domain(text):
    from services.business_free_check import FreeCheckError, normalize
    try:
        return normalize(str(text or '')[:253])
    except FreeCheckError:
        raise BrandError('domain_bad') from None


def normalize_phone(text):
    """'+905321234567' from '0532 123 45 67', '+90 (532) 123-45-67' or '00905321234567'; '4441234' kept as is."""
    raw = str(text or '').strip()
    if not raw or len(raw) > 30 or re.search(r'[^0-9+()\s.-]', raw):
        raise BrandError('phone_bad')
    plus = raw.startswith('+')
    digits = re.sub(r'\D', '', raw)
    if not plus and digits.startswith('00'):
        plus, digits = True, digits[2:]
    if not plus:
        if len(digits) == 7 and digits.startswith('444'):
            return digits  # a Turkish call-centre number has no area code
        if len(digits) == 11 and digits.startswith('0'):
            plus, digits = True, '90' + digits[1:]
        elif len(digits) == 10 and digits[0] in '2345789':
            plus, digits = True, '90' + digits
    if not plus or not 8 <= len(digits) <= 15 or digits.startswith('0'):
        raise BrandError('phone_bad')
    return '+' + digits


def normalize_social(platform, text):
    """A platform's account handle from a link or a name: ('instagram', 'magazam')."""
    if platform not in SOCIAL_HOSTS:
        raise BrandError('social_bad')
    raw = str(text or '').strip()
    if not raw or len(raw) > 200:
        raise BrandError('social_bad')
    if '/' in raw or raw.lower().startswith('http'):
        parts = urlsplit(raw if '://' in raw else 'https://' + raw)
        host = (parts.hostname or '').lower()
        for prefix in ('www.', 'm.', 'mobile.'):
            host = host[len(prefix):] if host.startswith(prefix) else host
        if host not in SOCIAL_HOSTS[platform]:
            raise BrandError('social_host')
        segments = [s for s in parts.path.lower().split('/') if s]
        if platform == 'facebook' and segments[:1] == ['profile.php']:
            handle = (parse_qs(parts.query).get('id') or [''])[0]
            segments = [handle] if handle.isdigit() else []
        if platform == 'linkedin' and len(segments) >= 2 and segments[0] in ('company', 'in', 'school'):
            return platform, _handle(segments[1], prefix=segments[0] + '/')
        if platform == 'youtube' and len(segments) >= 2 and segments[0] in ('channel', 'c', 'user'):
            return platform, _handle(segments[1], prefix=segments[0] + '/')
        if not segments:
            raise BrandError('social_bad')
        raw = segments[0]
    raw = raw.lower().lstrip('@')
    if platform == 'linkedin':
        return platform, _handle(raw, prefix='company/')
    if platform == 'youtube':
        return platform, _handle(raw, prefix='@')
    return platform, _handle(raw)


def _handle(value, prefix=''):
    value = value.lstrip('@')
    if not HANDLE.match(value):
        raise BrandError('social_bad')
    return prefix + value


def social_link(platform, value):
    """A plain address to show next to the account (not a live link)."""
    return SOCIAL_LINKS.get(platform, '{}').format(value)


# ------------------------------------------------------------------ the owner's changes

def items(workspace_id):
    from models import BusinessBrandItem
    rows = BusinessBrandItem.query.filter_by(workspace_id=workspace_id).order_by(BusinessBrandItem.created_at,
                                                                                  BusinessBrandItem.id).all()
    grouped = {kind: [] for kind in KINDS}
    for row in rows:
        grouped.setdefault(row.kind, []).append(row)
    return grouped


def add(workspace, kind, value, platform='', now=None):
    """Store one fact; returns the row. Brand names start 'pending'."""
    from models import BusinessBrandItem, BusinessDomain
    now = now or _now()
    display, status = None, 'approved'
    if kind == 'name':
        value, display = normalize_name(value)
        platform, status = '', 'pending'
    elif kind == 'domain':
        value, platform = normalize_domain(value), ''
        own = {row.domain for row in BusinessDomain.query.filter_by(workspace_id=workspace.id)}
        if value in own:
            raise BrandError('duplicate')
    elif kind == 'phone':
        platform = platform if platform in PHONE_PLATFORMS else 'phone'
        value = normalize_phone(value)
    elif kind == 'social':
        platform, value = normalize_social(platform, value)
    else:
        raise BrandError('bad_kind')
    query = BusinessBrandItem.query.filter_by(workspace_id=workspace.id, kind=kind)
    if query.count() >= PER_KIND:
        raise BrandError('limit')
    if query.filter_by(platform=platform, value=value).first() is not None:
        raise BrandError('duplicate')
    row = BusinessBrandItem(workspace_id=workspace.id, kind=kind, platform=platform, value=value, display=display,
                            status=status, created_at=now)
    db.session.add(row)
    if kind == 'domain':
        _claim_lookalikes(workspace.id, value)
    db.session.commit()
    return row


def _claim_lookalikes(workspace_id, name):
    """Open look-alike records of this workspace that are in fact the newly listed official domain become 'mine'."""
    from models import BusinessDomain, BusinessLookalike
    domain_ids = [row.id for row in BusinessDomain.query.filter_by(workspace_id=workspace_id)]
    if domain_ids:
        BusinessLookalike.query.filter(BusinessLookalike.domain_id.in_(domain_ids), BusinessLookalike.name == name,
                                       BusinessLookalike.status == 'open').update({'status': 'mine'},
                                                                                  synchronize_session=False)


def remove(workspace, item_id):
    from models import BusinessBrandItem
    row = BusinessBrandItem.query.filter_by(id=item_id, workspace_id=workspace.id).first()
    if row is None:
        return False
    db.session.delete(row)
    db.session.commit()
    return True


# ------------------------------------------------------------------ administrator review of brand names

def pending_names():
    from models import BusinessBrandItem
    return BusinessBrandItem.query.filter_by(kind='name', status='pending').order_by(BusinessBrandItem.created_at).all()


def recent_decisions(limit=20):
    from models import BusinessBrandItem
    return (BusinessBrandItem.query.filter(BusinessBrandItem.kind == 'name', BusinessBrandItem.decided_at.isnot(None))
            .order_by(BusinessBrandItem.decided_at.desc()).limit(limit).all())


def decide(item_id, approve, now=None):
    from models import BusinessBrandItem
    row = BusinessBrandItem.query.filter_by(id=item_id, kind='name').first()
    if row is None:
        return None
    row.status = 'approved' if approve else 'rejected'
    row.decided_at = now or _now()
    db.session.commit()
    return row


# ------------------------------------------------------------------ what the monitoring uses

def approved_labels(workspace_id):
    from models import BusinessBrandItem
    rows = BusinessBrandItem.query.filter_by(workspace_id=workspace_id, kind='name', status='approved').all()
    return sorted({row.value for row in rows})


def official_domains(workspace_id):
    from models import BusinessBrandItem
    return {row.value for row in BusinessBrandItem.query.filter_by(workspace_id=workspace_id, kind='domain')}


def primary_domain_id(workspace_id):
    """Brand names are watched once per workspace: on its first verified domain."""
    from models import BusinessDomain
    row = (BusinessDomain.query.filter(BusinessDomain.workspace_id == workspace_id, BusinessDomain.verified_at.isnot(None))
           .order_by(BusinessDomain.id).first())
    return row.id if row else None


def extra_labels(domain_row):
    """Approved brand labels to watch with this domain (only on the workspace's primary domain)."""
    from services.business_lookalike import brand_of
    if domain_row.verified_at is None or primary_domain_id(domain_row.workspace_id) != domain_row.id:
        return []
    own = brand_of(domain_row.domain)[0]
    return [label for label in approved_labels(domain_row.workspace_id) if label != own]


def official(workspace_id):
    """The verified domains, other official domains, phone numbers and accounts (for the customer check page)."""
    from models import BusinessBrandItem, BusinessDomain
    rows = BusinessBrandItem.query.filter_by(workspace_id=workspace_id).all()
    verified = [row.domain for row in BusinessDomain.query.filter(BusinessDomain.workspace_id == workspace_id,
                                                                  BusinessDomain.verified_at.isnot(None))]
    return {
        'domains': sorted(set(verified) | {r.value for r in rows if r.kind == 'domain'}),
        'phones': sorted(r.value for r in rows if r.kind == 'phone'),
        'social': sorted((r.platform, r.value) for r in rows if r.kind == 'social'),
    }
