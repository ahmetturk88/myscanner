"""Malicious page memory, in shadow mode: recognise a known phishing kit on a new address before any list has it.

Scam kits are copied onto hundreds of throwaway addresses; the threat lists catch each address only after someone
reports it. When a list (USOM, URLhaus, Google Web Risk, a verified phishing database) confirms a page, and that page
is a kit (it asks for a password or details, or carries scam wording), we remember two fingerprints of it:

- `text`: a 64-bit SimHash of its visible words (numbers blanked out), so a copy with small edits still matches;
- `dom`: a short hash of its layout (the sequence of tags and form fields), which a copied kit keeps exactly.

Only those numbers and the listed site's domain are kept: never the page's text, never who scanned it.

A later scan whose page matches a remembered one (same layout and nearly the same words, or nearly identical words)
is recorded for review on /admin/page-memory. SHADOW MODE: nothing here changes a verdict or a report yet.

A fingerprint also seen on a long-established site (5+ years old or a top-50,000 site) is retired at once: a stock
page (a hosting provider's "suspended" page, a copied real login page) proves nothing.
"""
import hashlib
import re
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

MIN_WORDS = 40          # fewer visible words: too little to recognise a page by
MIN_TAGS = 25
TEXT_NEAR = 3           # differing bits (of 64) for "the same words"
KIT_NEAR = 14           # with the same layout, the words may differ more (another brand, another language)
LEARN_FROM = ('usom_listed', 'urlhaus_match', 'verified_phishing')  # plus web_risk_*: lists that confirm this address
NOT_THE_PAGE = frozenset({'host_blocked_phishing', 'host_blocked_malware', 'shortener_blocked', 'carried_listed', 'chain_listed'})
KEEP_DAYS = 180         # a memory not seen again for this long is forgotten
MATCH_DAYS = 90
MAX_LOADED = 50000
RELOAD_EVERY = 300

_cache = {'at': None, 'rows': []}


def _signed(value):
    return value - (1 << 64) if value >= (1 << 63) else value


def simhash(words):
    """64-bit SimHash of a word list, over overlapping 3-word phrases."""
    if len(words) < MIN_WORDS:
        return None
    weights = [0] * 64
    for at in range(len(words) - 2):
        value = int.from_bytes(hashlib.blake2b(' '.join(words[at:at + 3]).encode('utf-8', 'replace'), digest_size=8).digest(), 'big')
        for bit in range(64):
            weights[bit] += 1 if value >> bit & 1 else -1
    return _signed(sum(1 << bit for bit in range(64) if weights[bit] > 0))


def page_print(soup, visible):
    """{'text', 'dom'} for a parsed page, or None when it has too little to recognise it by."""
    words = re.sub(r'\d+', '0', (visible or '').lower())
    words = re.findall(r'\w+', words)[:5000]
    text = simhash(words)
    dom = None
    try:
        body = soup.body or soup
        tags = []
        for tag in body.find_all(True):
            if tag.name == 'input':
                tags.append('input/' + str(tag.get('type') or 'text').lower()[:20])
            else:
                tags.append(tag.name)
            if len(tags) >= 4000:
                break
        if len(tags) >= MIN_TAGS:
            dom = hashlib.sha256('|'.join(tags).encode()).hexdigest()[:16]
    except Exception:
        dom = None
    if text is None and dom is None:
        return None
    return {'text': text, 'dom': dom}


def distance(first, second):
    return bin((first ^ second) & ((1 << 64) - 1)).count('1')


def compare(found, row_text, row_dom):
    """('kit'|'text', distance) when a page matches a remembered one, else None."""
    text = found.get('text') if isinstance(found.get('text'), int) else None
    dom = found.get('dom') if isinstance(found.get('dom'), str) else None
    if text is None or row_text is None:
        return None  # a layout alone is shared by every site on the same template
    apart = distance(text, row_text)
    if dom and row_dom and dom == row_dom and apart <= KIT_NEAR:
        return 'kit', apart
    if apart <= TEXT_NEAR:
        return 'text', apart
    return None


def _registrable(url):
    from services.url_tricks import split_host
    try:
        host = (urlsplit(url).hostname or '').lower().rstrip('.') if isinstance(url, str) else ''
    except ValueError:
        return ''
    return split_host(host)[1] if host else ''


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _memories():
    from models import PageMemory
    if _cache['at'] is None or time.monotonic() - _cache['at'] > RELOAD_EVERY:
        rows = PageMemory.query.filter(PageMemory.retired.is_(None)).order_by(PageMemory.last_seen.desc()) \
            .with_entities(PageMemory.id, PageMemory.text_print, PageMemory.dom_print, PageMemory.domain).limit(MAX_LOADED).all()
        _cache.update(at=time.monotonic(), rows=[tuple(r) for r in rows])
    return _cache['rows']


def forget_cache():
    _cache.update(at=None, rows=[])  # monotonic time can be near 0 on a fresh machine


def best_match(found):
    best = None
    for memory_id, text, dom, domain in _memories():
        hit = compare(found, text, dom)
        if hit and (best is None or (hit[0] == 'kit', -hit[1]) > (best[1] == 'kit', -best[2])):
            best = (memory_id, hit[0], hit[1], domain)
    return best


def observe(scan_id, url, local, deep, aggregate):
    """Learn from a confirmed page, retire a stock page, or record a shadow match. Never raises into the scan."""
    from extensions import db
    from models import PageMemory, PageMemoryMatch
    from services.url_assessment import ESTABLISHED_DAYS, TOP_RANK, age_days
    local, deep, aggregate = _mapping(local), _mapping(deep), _mapping(aggregate)
    page = _mapping(deep.get('page_content'))
    found = _mapping(page.get('page_print'))
    if not found or page.get('error') or page.get('download'):
        return None
    final = _mapping(deep.get('behavior')).get('final_url')
    final = final if isinstance(final, str) and final else url
    domain, start = _registrable(final), _registrable(url)
    if not domain:
        return None
    provider = _mapping(local.get('urlvet')) or _mapping(deep.get('urlvet'))
    age = age_days(local, deep, provider)
    rank = provider.get('rank') if isinstance(provider.get('rank'), int) and not isinstance(provider.get('rank'), bool) else None
    established = (age is not None and age >= ESTABLISHED_DAYS) or (rank is not None and 0 < rank <= TOP_RANK)
    codes = {r.get('code') for r in aggregate.get('reasons') or [] if isinstance(r, dict)}
    verdict = aggregate.get('verdict') if isinstance(aggregate.get('verdict'), str) else 'unknown'
    hit = best_match(found)
    if established:
        if hit and hit[3] != domain:
            PageMemory.query.filter_by(id=hit[0]).update({'retired': domain[:253]}, synchronize_session=False)
            db.session.commit()
            forget_cache()
            return 'retired'
        return None
    listed = [c for c in codes if c in LEARN_FROM or (isinstance(c, str) and c.startswith('web_risk_'))]
    kit = page.get('has_password_field') is True or page.get('has_login_form') is True or bool(page.get('scam_signals')) \
        or any(len(_mapping(f).get('inputs') or []) >= 2 for f in page.get('forms') or [])
    if verdict == 'malicious' and listed and kit and domain == start and not NOT_THE_PAGE & codes:
        if hit:
            PageMemory.query.filter_by(id=hit[0]).update({'hits': PageMemory.hits + 1, 'last_seen': _now()}, synchronize_session=False)
        else:
            db.session.add(PageMemory(text_print=found.get('text'), dom_print=found.get('dom'), domain=domain[:253],
                                      source=sorted(listed)[0][:30]))
        db.session.commit()
        forget_cache()
        return 'learned'
    if hit and verdict != 'malicious' and hit[3] != domain and isinstance(scan_id, int):
        if PageMemoryMatch.query.filter_by(scan_id=scan_id).first():
            return None
        db.session.add(PageMemoryMatch(scan_id=scan_id, memory_id=hit[0], scanner_verdict=verdict[:20], how=hit[1], distance=hit[2]))
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()
            return None
        return 'matched'
    return None


def observe_safely(scan_id, url, local, deep):
    """Called after a scan is saved: shadow mode must never delay, change or fail it."""
    try:
        from services.url_assessment import assess_url
        return observe(scan_id, url, local, deep, assess_url(local, deep))
    except Exception:
        try:
            from extensions import db
            db.session.rollback()
        except Exception:
            pass
        return None


def prune(now=None):
    from extensions import db
    from models import PageMemory, PageMemoryMatch
    now = now or _now()
    old = PageMemory.query.filter(PageMemory.last_seen < now - timedelta(days=KEEP_DAYS)).delete(synchronize_session=False)
    old += PageMemoryMatch.query.filter(PageMemoryMatch.created_at < now - timedelta(days=MATCH_DAYS)).delete(synchronize_session=False)
    db.session.commit()
    forget_cache()
    return old


def stats(days=30, limit=50):
    from extensions import db
    from models import PageMemory, PageMemoryMatch, Scan
    since = _now() - timedelta(days=days)
    matches = PageMemoryMatch.query.filter(PageMemoryMatch.created_at >= since).order_by(PageMemoryMatch.created_at.desc()).all()
    verdicts = {}
    for row in matches:
        verdicts[row.scanner_verdict] = verdicts.get(row.scanner_verdict, 0) + 1
    latest = matches[:limit]
    memories = {m.id: m for m in PageMemory.query.filter(PageMemory.id.in_([r.memory_id for r in latest]))} if latest else {}
    urls = {s.id: s.url for s in db.session.query(Scan.id, Scan.url).filter(Scan.id.in_([r.scan_id for r in latest]))} if latest else {}
    from services.url_judge import address
    rows = [{'scan_id': r.scan_id, 'host': address(urls.get(r.scan_id, '')).split('/', 1)[0] or '(deleted)',
             'scanner': r.scanner_verdict, 'how': r.how, 'distance': r.distance, 'when': r.created_at,
             'like': memories[r.memory_id].domain if r.memory_id in memories else '(forgotten)',
             'source': memories[r.memory_id].source if r.memory_id in memories else '',
             'retired': memories[r.memory_id].retired if r.memory_id in memories else None} for r in latest]
    retired = PageMemory.query.filter(PageMemory.retired.isnot(None)).order_by(PageMemory.last_seen.desc()).limit(20).all()
    return {'days': days, 'active': PageMemory.query.filter(PageMemory.retired.is_(None)).count(),
            'retired_count': PageMemory.query.filter(PageMemory.retired.isnot(None)).count(),
            'learned': PageMemory.query.filter(PageMemory.created_at >= since).count(),
            'total': len(matches), 'verdicts': sorted(verdicts.items(), key=lambda item: -item[1]), 'matches': rows,
            'retired': [{'domain': m.domain, 'seen_on': m.retired, 'source': m.source} for m in retired]}
