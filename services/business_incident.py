"""MyScanner Business: the incident center.

An incident is one imitation the company follows until it is gone: a fake website (a look-alike domain from the
watch, or any address the owner adds) or a fake social account. Six steps:

1. found        - opened from the look-alike list or added by the owner;
2. evidence     - public facts (DNS, registration, hosting and abuse contacts, threat lists, the page title) and a
                  picture of the page taken by the isolated preview browser (never by the viewer's browser);
3. confirmed    - the company confirms it is fake (a report only works when it is true);
4. reported     - the company sends the ready-made reports from its own mail (we never send in its name);
5. followed     - every day: does the address still resolve and answer, and which threat lists block it;
6. closed       - after 7 days offline; then watched for 30 more days, and opened again if it comes back.

Social accounts are not fetched (the platforms' terms do not allow it): the owner's link is the evidence, the
report text and the in-app steps are ready, and the owner closes the incident when the account is gone.
"""
import json
import re
import secrets
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from urllib.parse import urlsplit

from extensions import db

OPEN_LIMIT = 30
CHECK_EVERY = timedelta(hours=23)
GONE_DAYS = timedelta(days=7)
WATCH_DAYS = timedelta(days=30)
EVIDENCE_AGAIN = timedelta(minutes=10)
SHOT_NAME = re.compile(r'^[0-9a-f]{32}$')
STEPS = ('found', 'evidence', 'confirmed', 'reported', 'followed', 'closed')


class IncidentError(ValueError):
    """A problem the owner can fix; the message is a code shown in their language."""


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ------------------------------------------------------------------ opening an incident

def _primary(workspace_id):
    from models import BusinessDomain
    return (BusinessDomain.query.filter(BusinessDomain.workspace_id == workspace_id, BusinessDomain.verified_at.isnot(None))
            .order_by(BusinessDomain.id).first())


def _own_names(workspace_id):
    from models import BusinessDomain
    from services.business_brand import official_domains
    return {row.domain for row in BusinessDomain.query.filter_by(workspace_id=workspace_id)} | official_domains(workspace_id)


def normalize_site(text):
    """(host, url) from what the owner typed: an address or a bare name. Private and odd addresses are refused."""
    from services.business import BusinessError, normalize_domain
    raw = str(text or '').strip()
    if not raw or len(raw) > 500 or any(ch.isspace() for ch in raw):
        raise IncidentError('site_bad')
    url = raw if '://' in raw else 'https://' + raw
    parts = urlsplit(url)
    if parts.scheme not in ('http', 'https') or not parts.hostname:
        raise IncidentError('site_bad')
    try:
        host = normalize_domain(parts.hostname)
    except BusinessError:
        raise IncidentError('site_bad') from None
    if '.' not in host:
        raise IncidentError('site_bad')
    path = parts.path or '/'
    return host, f'{parts.scheme}://{host}{path}' + (f'?{parts.query}' if parts.query else '')


def _check_room(workspace):
    from models import BusinessIncident
    domain = _primary(workspace.id)
    if domain is None:
        raise IncidentError('no_domain')  # incidents are for companies that proved a domain is theirs
    if BusinessIncident.query.filter_by(workspace_id=workspace.id, status='open').count() >= OPEN_LIMIT:
        raise IncidentError('limit')
    return domain


def open_site(workspace, text, note='', now=None):
    from models import BusinessIncident
    from services.url_tricks import split_host
    domain = _check_room(workspace)
    host, url = normalize_site(text)
    if split_host(host)[1] in _own_names(workspace.id) or host in _own_names(workspace.id):
        raise IncidentError('own')
    existing = BusinessIncident.query.filter_by(workspace_id=workspace.id, kind='site', target=host, status='open').first()
    if existing is not None:
        return existing
    row = BusinessIncident(workspace_id=workspace.id, domain_id=domain.id, kind='site', target=host, url=url[:500],
                           note=_note(note), created_at=now or _now(), evidence_state='queued')
    db.session.add(row)
    db.session.commit()
    return row


def open_from_lookalike(workspace, lookalike, now=None):
    """The look-alike's open incident, or a new one on the domain it imitates."""
    from models import BusinessIncident
    existing = BusinessIncident.query.filter_by(workspace_id=workspace.id, lookalike_id=lookalike.id, status='open').first()
    if existing is not None:
        return existing
    _check_room(workspace)
    row = BusinessIncident(workspace_id=workspace.id, domain_id=lookalike.domain_id, lookalike_id=lookalike.id, kind='site',
                           target=lookalike.name, url=f'https://{lookalike.name}/', created_at=now or _now(),
                           evidence_state='queued')
    db.session.add(row)
    db.session.commit()
    return row


def open_social(workspace, platform, text, note='', now=None):
    from models import BusinessBrandItem, BusinessIncident
    from services.business_brand import BrandError, normalize_social, social_link
    domain = _check_room(workspace)
    try:
        platform, handle = normalize_social(platform, text)
    except BrandError as error:
        raise IncidentError(str(error)) from None
    if BusinessBrandItem.query.filter_by(workspace_id=workspace.id, kind='social', platform=platform, value=handle).first():
        raise IncidentError('own')  # this is one of the company's own official accounts
    existing = BusinessIncident.query.filter_by(workspace_id=workspace.id, kind='social', platform=platform, target=handle,
                                                status='open').first()
    if existing is not None:
        return existing
    now = now or _now()
    row = BusinessIncident(workspace_id=workspace.id, domain_id=domain.id, kind='social', platform=platform, target=handle,
                           url='https://' + social_link(platform, handle), note=_note(note), created_at=now,
                           evidence_at=now, evidence_state='done')
    db.session.add(row)
    db.session.commit()
    return row


def _note(text):
    text = ' '.join(str(text or '').split())[:500]
    return ''.join(ch for ch in text if ch.isprintable()) or None


def incident_for(workspace, incident_id):
    from models import BusinessIncident
    return BusinessIncident.query.filter_by(id=incident_id, workspace_id=workspace.id).first()


def listing(workspace_id):
    from models import BusinessIncident
    rows = BusinessIncident.query.filter_by(workspace_id=workspace_id).order_by(BusinessIncident.created_at.desc()).all()
    return [r for r in rows if r.status == 'open'], [r for r in rows if r.status != 'open']


# ------------------------------------------------------------------ evidence (worker)

def _brand_label(incident):
    from models import BusinessDomain
    from services.business_lookalike import brand_of
    domain = db.session.get(BusinessDomain, incident.domain_id)
    return brand_of(domain.domain)[0] if domain else ''


def probe_shot(incident):
    """A picture of the page from the isolated preview browser, or None (also when the page is adult content)."""
    from services.url_screenshot import capture_screenshot, rendered_text
    from services.scam_content import adult_content
    name = secrets.token_hex(16)
    target = shot_path(incident.workspace_id, name)
    if not capture_screenshot(incident.url, f'incident:{incident.id}', target=target):
        return None
    try:
        text = rendered_text(incident.url)
        if text and adult_content(text):
            target.unlink(missing_ok=True)
            return None
    except Exception:
        pass
    return name


def _probes():
    from services import business_lookalike as look
    from services import business_takedown as takedown
    return {'resolve': look.probe_resolve, 'records': look.probe_records, 'registration': look.probe_registration,
            'inspect': look.probe_inspect, 'lists': look.probe_lists, 'abuse_domain': takedown.probe_domain,
            'abuse_ip': takedown.probe_ip, 'shot': probe_shot}


def collect_evidence(incident, probes=None, now=None):
    """Read the public facts of a site incident and keep a picture of the page. Never raises."""
    from services.url_tricks import split_host
    probes = {**_probes(), **(probes or {})}
    now = now or _now()
    if incident.kind != 'site':
        return incident
    host = incident.target
    registrable = split_host(host)[1] or host
    records = _safe(probes['records'], host) or {}
    addresses = list(records.get('A') or []) + list(records.get('AAAA') or [])
    registration = _safe(probes['registration'], registrable) or {}
    page = _safe(probes['inspect'], host, _brand_label(incident)) or {}
    host_ip = addresses[0][:45] if addresses else None
    network = (_safe(probes['abuse_ip'], host_ip) if host_ip else None) or {}
    registrar_desk = _safe(probes['abuse_domain'], registrable) or {}
    lists = _safe(probes['lists'], host)
    facts = {
        'resolves': bool(addresses), 'addresses': addresses[:5], 'ns': list(records.get('NS') or [])[:4],
        'registered': str(registration.get('created') or '')[:10] or None,
        'registrar': (registration.get('registrar') or None) if isinstance(registration.get('registrar'), str) else None,
        'abuse_registrar': registrar_desk.get('abuse'), 'host_ip': host_ip, 'host_org': network.get('org'),
        'abuse_host': network.get('abuse'), 'live': bool(page.get('live')),
        'title': (page.get('title') or '')[:200] or None, 'brand': bool(page.get('brand')), 'asks': bool(page.get('asks')),
        'lists': lists or [], 'collected_at': now.strftime('%Y-%m-%dT%H:%M:%SZ'),
    }
    shot = _safe(probes['shot'], incident) if addresses else None
    if shot and SHOT_NAME.match(shot):
        old = incident.shot
        incident.shot = shot
        if old and old != shot:
            path = shot_path(incident.workspace_id, old)
            if path is not None:
                path.unlink(missing_ok=True)
    incident.evidence = json.dumps(facts, ensure_ascii=False, sort_keys=True)
    incident.evidence_at = now
    incident.evidence_state = 'done'
    incident.live = facts['live']
    incident.listed = ','.join(facts['lists'])[:60] or None
    if incident.checked_at is None:
        incident.checked_at = now
    db.session.commit()
    return incident


def evidence_of(incident):
    try:
        facts = json.loads(incident.evidence or '{}')
    except ValueError:
        facts = {}
    return facts if isinstance(facts, dict) else {}


def can_refresh(incident, now=None):
    now = now or _now()
    return incident.kind == 'site' and (incident.evidence_at is None or now - incident.evidence_at >= EVIDENCE_AGAIN)


# ------------------------------------------------------------------ the owner's steps

def confirm(incident, now=None):
    incident.confirmed_at = incident.confirmed_at or (now or _now())
    db.session.commit()


def mark_reported(incident, now=None):
    now = now or _now()
    incident.confirmed_at = incident.confirmed_at or now  # reporting it means the company stands behind it
    incident.reported_at = now
    if incident.lookalike_id:
        from models import BusinessLookalike
        lookalike = db.session.get(BusinessLookalike, incident.lookalike_id)
        if lookalike is not None:
            lookalike.reported_at = now
    db.session.commit()


def close_removed(incident, now=None):
    """The owner saw a fake account removed (social accounts are not checked automatically)."""
    now = now or _now()
    incident.status, incident.closed_at = 'closed', now
    incident.watch_until = None if incident.kind == 'social' else now + WATCH_DAYS
    db.session.commit()


def dismiss(incident, now=None):
    incident.status, incident.closed_at, incident.watch_until = 'dismissed', now or _now(), None
    db.session.commit()


def steps(incident, now=None):
    """[(key, done, current)] for the six-step tracker."""
    done = {
        'found': True,
        'evidence': incident.evidence_at is not None,
        'confirmed': incident.confirmed_at is not None,
        'reported': incident.reported_at is not None,
        'followed': incident.status == 'closed' or incident.gone_since is not None,
        'closed': incident.status == 'closed',
    }
    current = next((key for key in STEPS if not done[key]), None)
    return [(key, done[key], key == current and incident.status == 'open') for key in STEPS]


def step_number(incident):
    """1 to 6: the first step not done yet (6 when all are)."""
    for number, (_, done, _) in enumerate(steps(incident), start=1):
        if not done:
            return number
    return 6


# ------------------------------------------------------------------ the daily follow-up (worker)

def due(now=None, limit=40):
    from models import BusinessIncident
    now = now or _now()
    rows = BusinessIncident.query.filter(BusinessIncident.kind == 'site').filter(
        (BusinessIncident.status == 'open') |
        ((BusinessIncident.status == 'closed') & (BusinessIncident.watch_until > now))).all()
    rows = [r for r in rows if r.checked_at is None or now - r.checked_at >= CHECK_EVERY]
    rows.sort(key=lambda r: r.checked_at or datetime.min)
    return rows[:limit]


def _event(incident, code, severity, now, **params):
    from models import BusinessEvent
    params = {'name': incident.target, **params}
    db.session.add(BusinessEvent(domain_id=incident.domain_id, created_at=now, code=code, severity=severity,
                                 params=json.dumps(params, ensure_ascii=False, sort_keys=True)))


def track(incident, probes=None, now=None):
    """One daily look at a site incident. Returns the event codes it raised."""
    probes = {**_probes(), **(probes or {})}
    now = now or _now()
    addresses = _safe(probes['resolve'], incident.target)
    if addresses is None:
        return []  # DNS did not answer: no conclusion today
    live = False
    if addresses:
        page = _safe(probes['inspect'], incident.target, _brand_label(incident))
        if page is None:
            return []
        live = bool(page.get('live'))
    incident.checked_at, incident.live = now, live
    raised = []
    if incident.status == 'closed':
        if live:  # it came back while we were watching
            incident.status, incident.closed_at, incident.watch_until, incident.gone_since = 'open', None, None, None
            incident.reopened_at, incident.reopen_count = now, (incident.reopen_count or 0) + 1
            _event(incident, 'incident_returned', 'bad', now)
            raised.append('incident_returned')
        db.session.commit()
        return raised
    if not live:
        incident.gone_since = incident.gone_since or now
        if now - incident.gone_since >= GONE_DAYS:
            incident.status, incident.closed_at, incident.watch_until = 'closed', now, now + WATCH_DAYS
            _event(incident, 'incident_closed', 'good', now)
            raised.append('incident_closed')
        db.session.commit()
        return raised
    incident.gone_since = None
    lists = _safe(probes['lists'], incident.target)
    if lists is not None:
        before = set((incident.listed or '').split(',')) - {''}
        added = [name for name in lists if name not in before]
        incident.listed = ','.join(lists)[:60] or None
        if added:
            _event(incident, 'incident_listed', 'good', now, lists=', '.join(added))
            raised.append('incident_listed')
    db.session.commit()
    return raised


# ------------------------------------------------------------------ reports

def reports(incident, own, company, email, lang='tr', now=None):
    """The ready-to-send reports of a site incident, made by the look-alike takedown writer from the evidence."""
    from services import business_takedown
    facts = evidence_of(incident)
    registered = None
    try:
        registered = datetime.fromisoformat(facts['registered']).date() if facts.get('registered') else None
    except ValueError:
        pass
    live = bool(incident.live if incident.live is not None else facts.get('live'))
    row = SimpleNamespace(name=incident.target, live=live,
                          risk='high' if live and (facts.get('brand') or facts.get('asks')) else 'medium',
                          registered=registered, title=facts.get('title'), first_seen=incident.created_at,
                          host_ip=facts.get('host_ip'), host_org=facts.get('host_org'),
                          abuse_registrar=facts.get('abuse_registrar'), abuse_host=facts.get('abuse_host'),
                          listed=incident.listed)
    records = {'NS': facts.get('ns') or []}
    return business_takedown.reports(row, own, company, email, records, lang, now)


SOCIAL_REPORT = {
    'tr': ('Sahte hesap / marka taklidi: {handle}',
           'Merhaba,\n\n{platform} üzerindeki {handle} hesabı şirketimizi taklit ediyor. Bu hesap bize ait değildir.\n\n'
           '- Sahte hesap: {link}\n- Resmi web sitemiz: {own}\n{official}'
           '- İlk fark edildiği tarih: {first_seen}\n\n'
           'Müşterilerimiz bu hesap üzerinden dolandırılabilir. Lütfen hesabı inceleyip kaldırın.\n\nSaygılarımızla,\n{company}\n'),
    'en': ('Fake account / brand impersonation: {handle}',
           'Hello,\n\nThe {platform} account {handle} impersonates our company. It does not belong to us.\n\n'
           '- Fake account: {link}\n- Our official website: {own}\n{official}'
           '- First noticed: {first_seen}\n\n'
           'Our customers may be defrauded through this account. Please review and remove it.\n\nRegards,\n{company}\n'),
}


def social_report(incident, own, company, lang='tr'):
    """(subject, body) for a fake-account report; the platform's own report button is used, not an email."""
    from services.business_brand import social_link
    from services.business_brand_page import PLATFORMS
    from models import BusinessBrandItem
    lang = 'tr' if lang == 'tr' else 'en'
    subject, body = SOCIAL_REPORT[lang]
    platform = PLATFORMS[lang].get(incident.platform, incident.platform)
    official = BusinessBrandItem.query.filter_by(workspace_id=incident.workspace_id, kind='social',
                                                 platform=incident.platform).first()
    line = ''
    if official is not None:
        line = ('- Resmi hesabımız: ' if lang == 'tr' else '- Our official account: ') + social_link(official.platform, official.value) + '\n'
    values = {'handle': incident.target, 'platform': platform, 'link': social_link(incident.platform, incident.target),
              'own': own, 'official': line, 'first_seen': incident.created_at.strftime('%d.%m.%Y'), 'company': company or own}
    return subject.format(**values), body.format(**values)


# ------------------------------------------------------------------ pictures of pages

def shot_dir():
    from services.url_screenshot import screenshot_dir
    return screenshot_dir() / 'incidents'  # its own folder: the 30-day preview clean-up does not reach it


def shot_path(workspace_id, name):
    if not SHOT_NAME.match(str(name or '')):
        return None
    return shot_dir() / f'{int(workspace_id)}-{name}.jpg'


def remove_shots(workspace_ids):
    directory = shot_dir()
    if not directory.is_dir():
        return
    for workspace_id in workspace_ids:
        for path in directory.glob(f'{int(workspace_id)}-*.jpg'):
            path.unlink(missing_ok=True)


def _safe(function, *args):
    try:
        return function(*args)
    except Exception:
        return None
