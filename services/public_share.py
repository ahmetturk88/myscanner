"""Public report links (share-link-v1).

A link is made only when the report's owner asks. It holds a random token; only the token's SHA-256 hash is
stored, so a database copy cannot open any link. The page shows a frozen copy of the report cut down to the
verdict, its reasons and checks, and the host name: never the full address (a path or query can hold a
personal token), never an email address, never who checked it. Links end after 30 days, can be stopped at
any time, and go with the report or the account.
"""
import hashlib
import json
import re
import secrets
from datetime import datetime, timedelta, timezone

POLICY = 'share-link-v1'
DAYS = 30
KINDS = ('url', 'domain', 'ip')
TONES = ('danger', 'caution', 'safe', 'unknown', 'info')
STATES = ('bad', 'warn', 'ok', 'info', 'na')
TOKEN_BYTES = 18          # 144 random bits
MAX_REASONS, MAX_CHECKS = 6, 24
HOST = re.compile(r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$'
                  r'|^\d{1,3}(?:\.\d{1,3}){3}$|^[0-9a-f:]{2,39}$')
_EMAIL = re.compile(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)+')
# An address in a sentence keeps only its host: "https://site.example/reset?t=…" becomes "site.example".
_ADDRESS = re.compile(r'(?:(?:h[tx]{2}ps?|ftp)://)?((?:[\w-]+\.)+[a-z][\w-]*)(?::\d+)?[/?#]\S*', re.I)
_SCHEME = re.compile(r'(?:h[tx]{2}ps?|ftp)://', re.I)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _source_key(source, number):
    return hashlib.sha256(f'{source}:{number}'.encode()).hexdigest()


def scrub(text, limit):
    """A sentence with no email address and no path or query: only host names are left."""
    if not isinstance(text, str):
        return ''
    text = _EMAIL.sub('[email]', text)
    text = _ADDRESS.sub(lambda m: m.group(1), text)
    text = _SCHEME.sub('', text)
    text = ' '.join(text.split())
    return text if len(text) <= limit else text[:limit - 1].rstrip() + '…'


def snapshot(plain, kind, host):
    """The cut-down copy kept for the public page, or None when the report has no verdict to show."""
    if not isinstance(plain, dict) or kind not in KINDS or not isinstance(plain.get('headline'), str):
        return None
    reasons = [{'tone': r['tone'] if r.get('tone') in STATES else 'info', 'title': scrub(r.get('title'), 120),
                'detail': scrub(r.get('detail'), 400)}
               for r in plain.get('reasons') or [] if isinstance(r, dict) and isinstance(r.get('title'), str)][:MAX_REASONS]
    checks = []
    for c in plain.get('checks') or []:
        if isinstance(c, dict) and isinstance(c.get('name'), str):
            item = {'name': scrub(c['name'], 80), 'state': c.get('state') if c.get('state') in STATES else 'na',
                    'result': scrub(c.get('result'), 80)}
            if isinstance(c.get('note'), str):
                item['note'] = scrub(c['note'], 160)
            checks.append(item)
    return {'policy': POLICY, 'kind': kind, 'host': host,
            'tone': plain.get('tone') if plain.get('tone') in TONES else 'unknown',
            'label': scrub(plain.get('label'), 40), 'headline': scrub(plain.get('headline'), 200),
            'summary': scrub(plain.get('summary'), 500), 'reasons': reasons, 'checks': checks[:MAX_CHECKS],
            'tally': scrub(plain.get('tally'), 120)}


def _host(value):
    host = (value or '').strip().lower().rstrip('.') if isinstance(value, str) else ''
    return host if HOST.match(host) else ''


def _url_report(user, number):
    """The plain report of one of the user's finished link scans, and its host."""
    from urllib.parse import urlsplit
    from extensions import db
    from models import Scan
    scan = db.session.get(Scan, number)
    if scan is None or scan.user_id != user.id or scan.status not in ('completed', 'partial'):
        return None, None, None
    try:
        saved = json.loads(scan.raw_report or '{}')
    except (TypeError, ValueError):
        return None, None, None
    if not (isinstance(saved, dict) and isinstance(saved.get('local_analysis'), dict) and isinstance(saved.get('deep_analysis'), dict)):
        return None, None, None
    from services.url_assessment import saved_assessment
    from services.url_report_view import plain_report
    from services.url_scan_coverage import apply_url_coverage
    local, deep = apply_url_coverage(saved['local_analysis']), apply_url_coverage(saved['deep_analysis'])
    plain = plain_report(saved_assessment(saved, local, deep), local, deep, scan.url)
    try:
        host = urlsplit(scan.url).hostname or ''
    except ValueError:
        host = ''
    return plain, _host(host), scan.date_posted


def _saved_report(user, number, kind):
    from extensions import db
    from models import SavedReport
    row = db.session.get(SavedReport, number)
    if row is None or row.user_id != user.id or row.kind != kind:
        return None, None, None
    try:
        plain = json.loads(row.plain)
    except (TypeError, ValueError):
        return None, None, None
    return plain, _host(row.target), row.created_at


class ShareRefused(ValueError):
    """The report can't be shared (not the user's, not finished, or not a link, domain or IP report)."""


def create(user, kind, number):
    """A new public link for one of the user's reports; any earlier link to it stops working. Returns (token, row)."""
    from extensions import db
    from models import ShareLink
    if kind not in KINDS or not isinstance(number, int) or isinstance(number, bool) or number <= 0:
        raise ShareRefused('This report can’t be shared.')
    source = 'scan' if kind == 'url' else 'saved'
    plain, host, checked = _url_report(user, number) if kind == 'url' else _saved_report(user, number, kind)
    copy = snapshot(plain, kind, host) if host else None
    if copy is None:
        raise ShareRefused('This report can’t be shared.')
    copy['checked_at'] = checked.strftime('%Y-%m-%d') if isinstance(checked, datetime) else ''
    key = _source_key(source, number)
    now = _now()
    ShareLink.query.filter_by(user_id=user.id, source_key=key, revoked_at=None).update({'revoked_at': now}, synchronize_session=False)
    token = secrets.token_urlsafe(TOKEN_BYTES)
    row = ShareLink(user_id=user.id, token_hash=token_hash(token), source_key=key, kind=kind, host=host,
                    snapshot=json.dumps(copy, ensure_ascii=False), created_at=now, expires_at=now + timedelta(days=DAYS))
    db.session.add(row)
    db.session.commit()
    return token, row


def find(token):
    """The live link for a token from the address bar, or None (unknown, stopped or expired)."""
    if not isinstance(token, str) or not re.fullmatch(r'[A-Za-z0-9_-]{20,40}', token):
        return None
    from models import ShareLink
    row = ShareLink.query.filter_by(token_hash=token_hash(token)).first()
    if row is None or row.revoked_at is not None or row.expires_at <= _now():
        return None
    return row


def revoke(user, link_id):
    from extensions import db
    from models import ShareLink
    row = db.session.get(ShareLink, link_id)
    if row is None or row.user_id != user.id:
        return False
    if row.revoked_at is None:
        row.revoked_at = _now()
        db.session.commit()
    return True


def live(user):
    """The user's working links, newest first (never their tokens: those are not kept)."""
    from models import ShareLink
    rows = (ShareLink.query.filter(ShareLink.user_id == user.id, ShareLink.revoked_at.is_(None), ShareLink.expires_at > _now())
            .order_by(ShareLink.created_at.desc()).limit(50).all())
    return [describe(row) for row in rows]


def describe(row):
    return {'id': row.id, 'kind': row.kind, 'host': row.host, 'created_at': row.created_at.isoformat() + 'Z',
            'expires_at': row.expires_at.isoformat() + 'Z'}


def forget(user_id, source, numbers=None):
    """Remove the links to reports that were deleted (all of the user's links of that source when numbers is None)."""
    from models import ShareLink
    query = ShareLink.query.filter_by(user_id=user_id)
    if numbers is not None:
        keys = [_source_key(source, n) for n in numbers]
        if not keys:
            return
        query = query.filter(ShareLink.source_key.in_(keys))
    elif source == 'scan':
        query = query.filter_by(kind='url')
    else:
        query = query.filter(ShareLink.kind != 'url')
    query.delete(synchronize_session=False)


def prune():
    """Drop links that ended more than a day ago. Returns how many went."""
    from extensions import db
    from models import ShareLink
    cutoff = _now() - timedelta(days=1)
    count = ShareLink.query.filter((ShareLink.expires_at < cutoff) | (ShareLink.revoked_at < cutoff)).delete(synchronize_session=False)
    db.session.commit()
    return count


def public_view(row, lang):
    """The frozen report in the reader's language."""
    try:
        copy = json.loads(row.snapshot)
    except (TypeError, ValueError):
        return None
    if lang in ('tr', 'ar'):
        from services.report_i18n import translate_plain
        copy = translate_plain(copy, lang)
    copy['expires_at'] = row.expires_at.strftime('%Y-%m-%d')
    return copy
