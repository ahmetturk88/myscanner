"""Is this website who it says it is? (site-trust-v1)

The same evidence the URL scanner uses, for the website check and QR links:
Google Web Risk and our own daily copies of USOM and URLhaus (nothing is sent
anywhere) on the start and final address, a brand's name on someone else's
domain, the domain's age, and scam content on the page (gambling, prizes, fields
that ask for a card or phone number). Nothing here opens the site again: the page
text and form fields come from the read-only fetch in web_assessment.
"""
import concurrent.futures
import logging
from datetime import datetime, timezone
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)
NEW_DOMAIN_DAYS = 90  # the link check's "new site" line too: scam sites keep a domain for a few months
WHOIS_TIMEOUT = 6


def _registrable(url):
    from services.url_tricks import split_host
    try:
        host = (urlsplit(url).hostname or '').lower().rstrip('.')
    except ValueError:
        return ''
    return split_host(host)[1] if host else ''


def domain_age(url):
    """{'status': 'completed' | 'unavailable', 'age_days', 'created'} from WHOIS."""
    domain = _registrable(url)
    if not domain:
        return {'status': 'unavailable', 'reason': 'No registrable domain'}
    try:
        import whois
        record = whois.whois(domain, timeout=WHOIS_TIMEOUT)
        created = record.creation_date[0] if isinstance(record.creation_date, list) else record.creation_date
        if not isinstance(created, datetime):
            return {'status': 'unavailable', 'domain': domain, 'reason': 'Registration date not published'}
        created = created if created.tzinfo else created.replace(tzinfo=timezone.utc)
        return {'status': 'completed', 'domain': domain, 'created': created.date().isoformat(),
                'age_days': max(0, (datetime.now(timezone.utc) - created).days)}
    except Exception as error:  # registries differ and many ccTLDs publish no dates
        logger.info('Domain age unavailable: %s', type(error).__name__)
        return {'status': 'unavailable', 'domain': domain, 'reason': 'Registration lookup failed'}


def start_age_lookup(url):
    """Look the age up in the background while the page is fetched; returns a future."""
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future = pool.submit(domain_age, url)
    pool.shutdown(wait=False)
    return future


def reputation(urls, lookup=None):
    """Google Web Risk for each distinct address: matched wins, then unavailable, then not_found."""
    if lookup is None:
        import requests
        from services.web_risk import check_web_risk
        session = requests.Session()
        lookup = lambda url: check_web_risk(url, session)  # noqa: E731
    results = []
    for url in dict.fromkeys(u for u in urls if u):
        try:
            from services.web_risk import validated_observation
            results.append((url, validated_observation(lookup(url))))
        except Exception:
            results.append((url, {'status': 'unavailable', 'threat_types': []}))
    matched = [(u, r) for u, r in results if r.get('status') == 'matched']
    if matched:
        return {'status': 'matched', 'url': matched[0][0], 'threat_types': list(matched[0][1].get('threat_types') or [])}
    statuses = [r.get('status') for _, r in results]
    if 'unavailable' in statuses:
        return {'status': 'unavailable', 'threat_types': []}
    if statuses and all(s == 'not_configured' for s in statuses):
        return {'status': 'not_configured', 'threat_types': []}
    return {'status': 'not_found' if statuses and all(s == 'not_found' for s in statuses) else 'unavailable', 'threat_types': []}


def threat_lists(urls):
    """{'usom': status, 'urlhaus': status} from our local copies: matched wins, then unavailable, then not_found."""
    from services import urlhaus_feed, usom
    urls = list(dict.fromkeys(u for u in urls if isinstance(u, str) and u))
    found = {}
    for name, lookup in (('usom', usom.check), ('urlhaus', urlhaus_feed.check)):
        statuses = []
        for url in urls:
            try:
                statuses.append((lookup(url) or {}).get('status'))
            except Exception:
                statuses.append('unavailable')
        found[name] = ('matched' if 'matched' in statuses else 'not_found' if statuses and all(s == 'not_found' for s in statuses)
                       else 'unavailable')
    return found


def assess(start_url, final_url, page_text, inputs, password_form, age_future=None, lookup=None, title=None):
    """(evidence, findings) for one website. findings use web_assessment's (code, severity, title, detail)."""
    from services.file_links import impersonation
    from services.scam_content import gambling_site, scam_signals
    findings = []

    def finding(code, severity, title, detail):
        findings.append({'code': code, 'severity': severity, 'title': title, 'detail': detail})

    risk = reputation([start_url, final_url], lookup)
    if risk['status'] == 'matched':
        finding('web_risk_listed', 'warning', 'Google lists this site as dangerous',
                'Google Web Risk reports it for ' + ', '.join(t.lower().replace('_', ' ') for t in risk['threat_types']) + '.')
    lists = threat_lists([start_url, final_url])
    if lists['usom'] == 'matched':
        finding('usom_listed', 'warning', 'USOM lists this site as dangerous',
                'Türkiye’s national cyber security centre (USOM) confirmed it as a phishing or malware site.')
    if lists['urlhaus'] == 'matched':
        finding('urlhaus_listed', 'warning', 'URLhaus lists this address as spreading malware',
                'URLhaus, a public list run by abuse.ch, recorded malware downloads from this exact address.')
    brand = impersonation(final_url) or impersonation(start_url)
    if brand:
        finding('lookalike_brand', 'warning', 'The address copies ' + brand,
                f'It uses the name {brand}, but it isn’t one of {brand}’s sites.')
    try:
        age = age_future.result(timeout=WHOIS_TIMEOUT + 2) if age_future else domain_age(final_url or start_url)
    except Exception:
        age = {'status': 'unavailable', 'reason': 'Registration lookup timed out'}
    signals = scam_signals(page_text, inputs) if page_text is not None else []
    if page_text is not None and gambling_site(page_text, final_url, start_url):
        signals.append('gambling')
    from services.domain_reputation import official_brand
    official = official_brand((urlsplit(final_url or start_url).hostname or '').lower())
    if official:
        signals = []  # a brand's own site: campaigns and gifts there are its own (turkcell.com.tr), not a scam page
    young = age.get('status') == 'completed' and age.get('age_days', 9999) < NEW_DOMAIN_DAYS
    claimed = None if official or brand else _claimed(title, page_text, final_url or start_url)
    findings.extend(content_findings(signals, age, young, brand, password_form, claimed))
    evidence = {'policy': 'site-trust-v3', 'web_risk': risk, 'lists': lists, 'brand': brand, 'official_brand': official, 'domain_age': age,
                'scam_signals': sorted(set(signals)), 'page_brand': _shown(claimed, findings)}
    return evidence, findings


# A page that calls itself a well-known company on someone else's address, and promises prizes or shows fake
# comments (or asks for a password), is a fake page (page-brand-v1). A shop that sells that company's goods
# names it too, so the name alone says nothing.
CLAIM_SIGNALS = {'prize_offer', 'fake_comments'}


def _claimed(title, text, url):
    from services.url_tricks import brand_claimed
    try:
        return brand_claimed(title, text, url)
    except Exception:
        return None


def _shown(claimed, findings):
    from services.url_tricks import display
    return display(claimed) if claimed and any(f['code'] == 'page_claims_brand' for f in findings) else None


def content_findings(signals, age, young, brand, password_form, claimed=None):
    """Findings for what the page says: new site, gambling, prizes, fake comments, card fields, a borrowed brand."""
    from services.url_tricks import display
    out = []

    def finding(code, severity, title, detail):
        out.append({'code': code, 'severity': severity, 'title': title, 'detail': detail})

    asks = password_form or 'collects_phone_or_card' in signals
    pretends = bool(claimed) and (bool(set(signals) & CLAIM_SIGNALS) or password_form)
    if pretends:
        name = display(claimed)
        finding('page_claims_brand', 'warning', f'The page pretends to be {name}',
                f'It shows {name}’s name, but this site doesn’t belong to {name}. Fake prize and sign-in pages do this.')
    if young:
        # A new shop is normal; a new site that asks for a password or a card is how scams look.
        finding('new_domain', 'warning' if asks or brand or pretends else 'info', 'The site is brand new',
                f'Its domain was registered {age["age_days"]} days ago. Scam shops and fake login pages rarely live longer than a few months.')
    if 'gambling' in signals:
        finding('gambling_site', 'warning', 'An online gambling site',
                'Casino or betting content. We didn’t verify a licence; unlicensed betting is illegal in Turkey and deposits are often never paid out.')
    if 'prize_offer' in signals:
        finding('prize_offer', 'warning', 'It promises a prize or a gift',
                'Prize and free-gift pages are a common way to collect card details.')
    if 'fake_comments' in signals:
        finding('fake_comments', 'warning', 'It shows fake comments',
                'The page imitates social media comments to look trustworthy.')
    if 'collects_phone_or_card' in signals and (young or brand or pretends):
        finding('collects_card', 'warning', 'It asks for a card or phone number',
                'A new or copied site asking for these details is a common scam.')
    return out


def add_rendered(report, text):
    """Judge the page again with the text the preview browser drew (site-trust-v3).

    Many scam pages (and every Wix site) are drawn by JavaScript, so the read-only fetch sees an almost
    empty page: a fake prize page then looked clean. The preview browser already opened the page for the
    screenshot, so its text costs nothing more. Only adds findings; never removes one. Returns True if it did."""
    from services.scam_content import gambling_site, scam_signals
    trust = report.get('trust') if isinstance(report, dict) else None
    if not isinstance(text, str) or not text.strip() or not isinstance(trust, dict) or trust.get('official_brand'):
        return False
    http = report.get('http') if isinstance(report.get('http'), dict) else {}
    start = report.get('url') if isinstance(report.get('url'), str) else ''
    final = http.get('final_url') if isinstance(http.get('final_url'), str) else start
    text = text[:200000]
    before = set(trust.get('scam_signals') or [])
    signals = before | set(scam_signals(text, []))
    if gambling_site(text, final, start):
        signals.add('gambling')
    age = trust.get('domain_age') if isinstance(trust.get('domain_age'), dict) else {}
    young = age.get('status') == 'completed' and isinstance(age.get('age_days'), int) and age['age_days'] < NEW_DOMAIN_DAYS
    brand = trust.get('brand') or None
    password_form = any(f.get('code') in ('external_password_form', 'password_http') for f in report.get('findings') or [])
    claimed = None if brand else _claimed(text.split('\n', 1)[0][:200], text, final or start)
    fresh = content_findings(signals, age, young, brand, password_form, claimed)
    findings = report.setdefault('findings', [])
    have = {f.get('code'): f for f in findings if isinstance(f, dict)}
    added = False
    for item in fresh:
        old = have.get(item['code'])
        if old is None:
            findings.append(item)
            added = True
        elif old.get('severity') == 'info' and item['severity'] == 'warning':
            old.update(severity='warning')  # a new site that turns out to ask for a card
            added = True
    trust['scam_signals'] = sorted(signals)
    trust['page_brand'] = trust.get('page_brand') or _shown(claimed, fresh)
    trust['rendered_text'] = True
    if not added:
        return False
    if trust['page_brand']:
        report['verdict'] = 'malicious'
    elif report.get('verdict') != 'malicious' and any(f.get('severity') == 'warning' for f in findings):
        report['verdict'] = 'suspicious'
    stats = report.get('stats') if isinstance(report.get('stats'), dict) else None
    if stats is not None:
        stats.update(warning_count=sum(f.get('severity') == 'warning' for f in findings), observation_count=len(findings))
    return True
