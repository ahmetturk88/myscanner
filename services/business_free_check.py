"""MyScanner İşletme free check: a short first look at any company domain, for a signed-in person.

Four public checks, the same ones verified domains get every day:
1. Look-alike names: how many names that imitate the brand are registered, how many answer as a website,
   and how many of those show the brand or ask for a password or card. Only COUNTS are kept and shown:
   anyone can type any domain here, so the names themselves go only to an owner who proves the domain
   is theirs in the workspace (the same rule as the rest of İşletme).
2. Email protection (SPF and DMARC).
3. The SSL certificate.
4. When the domain registration ends.

Nothing is submitted to the checked sites and no attack test is run. A domain checked by anyone in the
last day is answered from that result, so repeated checks cost no new DNS lookups.
"""
import json
import secrets
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from extensions import db
from services import business_lookalike as look
from services import business_monitor as monitor
from services.url_tricks import split_host

CANDIDATES = 400          # generated names checked in DNS, most likely first
INSPECT = 12              # registered names whose home page is read once (live? brand? password or card?)
RECORDS = 20              # registered names compared with the domain's own DNS ("might be yours")
PER_DAY = 3               # free checks a person may start in a day
ALL_PER_DAY = 300         # all free checks in a day, to keep DNS use polite
REUSE = timedelta(hours=24)
STALE = timedelta(minutes=10)  # a check still unfinished after this has failed (lost worker, broker restart)
CHECKS = ('lookalikes', 'mail', 'tls', 'registration')
PROBES = {'mail': monitor.probe_mail, 'tls': monitor.probe_tls, 'registration': monitor.probe_registration}


class FreeCheckError(ValueError):
    """A code the page turns into text: bad_domain, shared."""


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def normalize(value):
    """The registrable domain a person means: 'https://shop.magazam.com.tr/x' -> 'magazam.com.tr'."""
    from services.business import BusinessError, normalize_domain
    try:
        host = normalize_domain(value)
    except BusinessError:
        raise FreeCheckError('bad_domain') from None
    _, registrable, shared = split_host(host)
    if shared:
        raise FreeCheckError('shared')  # a page on a shared platform (blogspot, github.io…) is not a company domain
    if '.' not in registrable:
        raise FreeCheckError('bad_domain')
    return registrable


# ------------------------------------------------------------------ the checks

def count_lookalikes(domain, probes=None):
    """Counts only, never names: registered, live, dangerous (brand or password/card), maybe_yours, checked."""
    probes = {**look.PROBES, **(probes or {})}
    label, _ = look.brand_of(domain)
    names = look.candidates(domain)[:CANDIDATES]
    try:
        names += sorted(n for n in probes['ct'](label) if n != domain and n not in names and look.resembles(n, label))
    except Exception:
        pass  # the certificate index is a bonus
    with ThreadPoolExecutor(max_workers=16) as pool:
        answers = list(pool.map(lambda n: look._safe(probes['resolve'], n), names))
    answered = [a for a in answers if a is not None]
    if not names or len(answered) < len(names) / 2:
        return monitor.result('na')  # DNS was too unreliable to conclude anything
    registered = [name for name, addresses in zip(names, answers) if addresses]
    own_records = look._safe(probes['records'], domain)
    maybe_yours = set()
    for name in registered[:RECORDS]:
        hint, _ = look.ownership_hint(own_records, look._safe(probes['records'], name))
        if hint:
            maybe_yours.add(name)
    others = [name for name in registered if name not in maybe_yours]
    with ThreadPoolExecutor(max_workers=6) as pool:
        pages = list(pool.map(lambda n: look._safe(probes['inspect'], n, label) or {}, others[:INSPECT]))
    live = sum(1 for page in pages if page.get('live'))
    dangerous = sum(1 for page in pages if page.get('live') and (page.get('brand') or page.get('asks')))
    state = 'bad' if dangerous else 'warn' if others else 'ok'
    return monitor.result(state, registered=len(registered), maybe_yours=len(maybe_yours), live=live, dangerous=dangerous,
                          inspected=len(pages), checked=len(names))


def run(domain, probes=None):
    """All four checks of one domain; a check that cannot run is 'na', never 'ok'."""
    probes = {**PROBES, **(probes or {})}

    def attempt(key, reader):
        try:
            return reader(probes[key](domain))
        except Exception:
            return monitor.result('na')

    results = {'mail': attempt('mail', monitor.read_mail), 'tls': attempt('tls', monitor.read_tls),
               'registration': attempt('registration', monitor.read_registration)}
    try:
        results['lookalikes'] = count_lookalikes(domain, probes.get('lookalike'))
    except Exception:
        results['lookalikes'] = monitor.result('na')
    for key in ('tls', 'registration'):
        results[key].pop('fingerprint', None)
    return {key: results[key] for key in CHECKS}


DEDUCTIONS = {('lookalikes', 'bad'): 30, ('lookalikes', 'warn'): 10, ('mail', 'bad'): 20, ('mail', 'warn'): 10,
              ('tls', 'bad'): 30, ('tls', 'warn'): 10, ('registration', 'bad'): 25, ('registration', 'warn'): 10}


def problems(results):
    return [key for key in CHECKS if (results.get(key) or {}).get('state') in ('warn', 'bad')]


def score(results):
    """100 minus what the problems cost; None when fewer than three checks answered."""
    states = {key: (results.get(key) or {}).get('state') for key in CHECKS}
    if sum(1 for state in states.values() if state in ('ok', 'warn', 'bad')) < 3:
        return None
    return max(0, 100 - sum(DEDUCTIONS.get((key, state), 0) for key, state in states.items()))


def _fill(template, **values):
    try:
        return template.format(**values)
    except (KeyError, IndexError, ValueError):
        return ''


def rows(results, text):
    """What the page and the PDF show for each check: name, state, its label and plain sentences."""
    shown = []
    for key in CHECKS:
        facts = results.get(key) or {}
        state = facts.get('state') if facts.get('state') in ('ok', 'warn', 'bad') else 'na'
        lines = []
        if key == 'lookalikes':
            if state == 'na':
                lines.append(text['look_na'])
            elif not facts.get('registered'):
                lines.append(_fill(text['look_ok'], checked=facts.get('checked', 0)))
            else:
                lines.append(_fill(text['look_found'], registered=facts['registered'], checked=facts.get('checked', 0)))
                if facts.get('inspected'):
                    lines.append(_fill(text['look_live'], inspected=facts['inspected'], live=facts.get('live', 0)))
                if facts.get('dangerous'):
                    lines.append(_fill(text['look_dangerous'], dangerous=facts['dangerous']))
                if facts.get('maybe_yours'):
                    lines.append(_fill(text['look_mine'], n=facts['maybe_yours']))
                lines.append(text['look_hidden'])
        elif key == 'mail':
            if state == 'na':
                lines.append(text['mail_na'])
            else:
                lines.append(text['mail_' + state])
                dmarc = facts.get('dmarc') or 'missing'
                lines.append(_fill(text['mail_facts'], spf=text['yes'] if facts.get('spf') else text['no'],
                                   dmarc=text['dmarc'].get(dmarc, str(dmarc)[:20])))
        elif key == 'tls':
            line = text['tls_' + state] if state in ('bad', 'na') or facts.get('days') is not None else ''
            lines.append(_fill(line, days=facts.get('days')) if line else text['states'][state])
        else:
            if state == 'na' or facts.get('days') is None:
                lines.append(text['reg_na'])
            else:
                lines.append(_fill(text['reg_' + state], days=facts['days'], expires=facts.get('expires') or ''))
        shown.append({'key': key, 'name': text['names'][key], 'state': state, 'label': text['states'][state],
                      'lines': [line for line in lines if line]})
    return shown


def summary(results, text):
    """One sentence: how many problems, or none, saying so when some checks could not run."""
    count = len(problems(results))
    if count == 1:
        return text['summary_one']
    if count:
        return _fill(text['summary_problems'], n=count)
    partial = any((results.get(key) or {}).get('state') not in ('ok', 'warn', 'bad') for key in CHECKS)
    return text['summary_partial'] if partial else text['summary_ok']


def todo(results, text):
    return [text['todo'][key] for key in problems(results)]


# ------------------------------------------------------------------ rows

def recent(user_id, limit=5):
    from models import BusinessFreeCheck
    return (BusinessFreeCheck.query.filter_by(user_id=user_id).order_by(BusinessFreeCheck.created_at.desc())
            .limit(limit).all())


def reusable(domain, now=None):
    """A finished check of the same domain from the last day, by anyone (only counts and public facts are kept)."""
    from models import BusinessFreeCheck
    now = now or _now()
    return (BusinessFreeCheck.query.filter(BusinessFreeCheck.domain == domain, BusinessFreeCheck.status == 'done',
                                           BusinessFreeCheck.finished_at >= now - REUSE)
            .order_by(BusinessFreeCheck.finished_at.desc()).first())


def start(user, domain, lang, now=None):
    """(row, queue?) — a new row for this person; answered at once from a recent check when there is one."""
    from models import BusinessFreeCheck
    now = now or _now()
    row = BusinessFreeCheck(token=secrets.token_urlsafe(18), user_id=user.id, domain=domain, lang=lang, created_at=now)
    earlier = reusable(domain, now)
    if earlier is not None:
        row.status, row.result, row.finished_at, row.reused = 'done', earlier.result, earlier.finished_at, True
    db.session.add(row)
    db.session.commit()
    return row, earlier is None


def state_of(row, now=None):
    """queued, running, done or failed; an unfinished check older than STALE counts as failed."""
    if row.status in ('queued', 'running') and (now or _now()) - row.created_at > STALE:
        return 'failed'
    return row.status


def finish(row_id, probes=None, now=None):
    """The worker's part: run the checks and keep the result on the row."""
    from models import BusinessFreeCheck
    row = db.session.get(BusinessFreeCheck, int(row_id))
    if row is None or row.status != 'queued':
        return None
    row.status = 'running'
    db.session.commit()
    try:
        results = run(row.domain, probes)
    except Exception:
        row.status = 'failed'
        db.session.commit()
        raise
    row.result = json.dumps(results, ensure_ascii=False, sort_keys=True)
    row.status, row.finished_at = 'done', now or _now()
    db.session.commit()
    return results


def results_of(row):
    try:
        data = json.loads(row.result or '{}')
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def stats():
    """Totals for the administrators' leads page: never who checked what."""
    from sqlalchemy import distinct, func
    from models import BusinessFreeCheck
    query = db.session.query(func.count(BusinessFreeCheck.id), func.count(distinct(BusinessFreeCheck.user_id)),
                             func.count(distinct(BusinessFreeCheck.domain)))
    total, people, domains = query.one()
    week = BusinessFreeCheck.query.filter(BusinessFreeCheck.created_at >= _now() - timedelta(days=7)).count()
    return {'total': total, 'people': people, 'domains': domains, 'week': week}
