"""Every finished check in the person's history, whatever the tool.

The link and website scanners keep full reports in `Scan`. Every other tool saves its plain-language result here
when it finishes (services/ai_receipts.with_ai_receipt for the quick tools, services/evidence_jobs for the queued
ones, the message check itself), so the history shows each check with its kind, what was checked and the verdict.

Never saved: password checks (not even that one was made). A message check keeps its verdict, reasons and advice,
never the message, the AI's own words about it or the phone numbers in it. Reports are deleted with the account,
one by one by their owner, and after a year.
"""
import hashlib
import json

KINDS = {  # kind: the label shown next to each report
    'link': 'Link', 'site': 'Website', 'email': 'Email address', 'ip': 'IP address', 'domain': 'Domain',
    'qr': 'QR code', 'ssl': 'SSL certificate', 'file': 'File', 'message': 'Message', 'subdomains': 'Subdomains',
    'subdomain': 'Subdomain',
}
# The receipt and job names each tool already uses, mapped to the kind shown in the history.
FROM_TOOL = {'email': 'email', 'ip': 'ip', 'domain': 'domain', 'qr': 'qr', 'ssl': 'ssl', 'file_scan': 'file',
             'site': 'site', 'subdomain_discovery': 'subdomains', 'subdomain_inspection': 'subdomain', 'message': 'message'}
NEVER = {'password'}
TONES = ('danger', 'caution', 'safe', 'unknown', 'info')
VERDICT = {'danger': 'high_risk', 'caution': 'suspicious', 'safe': 'harmless', 'unknown': 'unknown', 'info': 'unknown'}
PRIVATE_KEYS = {'ai_summary', 'ai_reasons'}  # the AI's own description of a message can quote it
MAX_JSON = 64 * 1024
KEEP_DAYS = 365


def target_of(plain):
    url = plain.get('url') if isinstance(plain.get('url'), dict) else {}
    parts = [url.get(k) if isinstance(url.get(k), str) else '' for k in ('prefix', 'host', 'rest')]
    rest = '' if parts[2].startswith(' · ') else parts[2]
    return (parts[0] + parts[1] + rest).strip()[:300]


def clean(plain, kind):
    """The plain result as it is kept: nothing outside the summary, and no AI words about a message."""
    if not isinstance(plain, dict) or not isinstance(plain.get('headline'), str):
        return None
    kept = {k: v for k, v in plain.items() if k not in PRIVATE_KEYS}
    if kind == 'message':
        kept['share_text'] = ''
    text = json.dumps(kept, ensure_ascii=False)
    return text if len(text) <= MAX_JSON else None


def save(user_id, tool, plain, source_key=None):
    """Store one finished check; never raises. Returns the row or None."""
    kind = FROM_TOOL.get(tool)
    if tool in NEVER or kind is None or not user_id:
        return None
    try:
        from extensions import db
        from models import SavedReport
        text = clean(plain, kind)
        if text is None:
            return None
        tone = plain.get('tone') if plain.get('tone') in TONES else 'unknown'
        target = target_of(plain) if kind != 'message' else ''
        key = hashlib.sha256(source_key.encode()).hexdigest() if source_key else None
        row = SavedReport.query.filter_by(user_id=int(user_id), source_key=key).first() if key else None
        if row is None:
            row = SavedReport(user_id=int(user_id), kind=kind, source_key=key)
            db.session.add(row)
        row.target, row.tone, row.plain = target, tone, text
        db.session.commit()
        return row
    except Exception:
        try:
            from extensions import db
            db.session.rollback()
        except Exception:
            pass
        return None


def scan_kind(scan):
    return 'site' if (scan.result or '').startswith('Site analysis') else 'link'


def recent(user, limit=15, kind=None):
    """Newest checks first, from every tool: [{ref, kind, kind_label, target, verdict, date, href}]."""
    from models import SavedReport, Scan
    rows = []
    if kind in (None, 'link', 'site'):
        query = Scan.query if user.is_admin else Scan.query.filter_by(user_id=user.id)
        for scan in query.order_by(Scan.date_posted.desc()).limit(limit).all():
            found = scan_kind(scan)
            if kind and found != kind:
                continue
            rows.append({'ref': f'scan-{scan.id}', 'id': scan.id, 'kind': found, 'kind_label': KINDS[found],
                         'target': scan.url, 'verdict': scan.verdict or 'unknown', 'when': scan.date_posted,
                         'href': f'/result/{scan.id}'})
    if kind is None or kind in KINDS and kind not in ('link',):
        query = SavedReport.query.filter_by(user_id=user.id)
        if kind:
            query = query.filter_by(kind=kind)
        for report in query.order_by(SavedReport.created_at.desc()).limit(limit).all():
            rows.append({'ref': f'report-{report.id}', 'id': report.id, 'kind': report.kind,
                         'kind_label': KINDS.get(report.kind, 'Check'), 'target': report.target or KINDS.get(report.kind, ''),
                         'verdict': VERDICT.get(report.tone, 'unknown'), 'when': report.created_at,
                         'href': f'/reports/saved/{report.id}'})
    rows.sort(key=lambda r: r['when'], reverse=True)
    out = []
    for row in rows[:limit]:
        when = row.pop('when')
        row['date'] = when.strftime('%Y-%m-%d %H:%M:%S')
        out.append(row)
    return out


def load(user, report_id):
    """(row, plain) for the owner (or an admin), else (None, None)."""
    from extensions import db
    from models import SavedReport
    row = db.session.get(SavedReport, report_id)
    if row is None or (row.user_id != user.id and not user.is_admin):
        return None, None
    try:
        plain = json.loads(row.plain)
    except ValueError:
        return None, None
    return row, plain if isinstance(plain, dict) else None


def delete(user, report_id):
    from extensions import db
    from models import SavedReport
    row = db.session.get(SavedReport, report_id)
    if row is None or row.user_id != user.id:
        return False
    db.session.delete(row)
    db.session.commit()
    return True


def prune(days=KEEP_DAYS):
    from datetime import datetime, timedelta, timezone
    from extensions import db
    from models import SavedReport
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)
    removed = SavedReport.query.filter(SavedReport.created_at < cutoff).delete(synchronize_session=False)
    db.session.commit()
    return removed
