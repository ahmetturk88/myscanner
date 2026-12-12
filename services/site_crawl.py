"""Walk a website the way a careful visitor would, and check what it links to (site-crawl-v1).

The website check reads more than the home page: it follows the site's own links
(same registrable domain, up to MAX_PAGES pages, two clicks deep), honours
robots.txt, and never submits a form, runs a script or logs in. Then it checks what
it found:

* every outside site it links to: a brand's name on someone else's domain, betting,
  and Google Web Risk for the most suspicious ones;
* pages of its own: a hidden login page in a phishing-kit folder, betting spam that
  hacked sites carry, Google Web Risk;
* our own daily copies of USOM and URLhaus for its pages and every outside link, and
  URLhaus for malware spread from the site itself in the past 90 days (nothing is sent anywhere);
* signs that the site was hacked, from the HTML already read (site_compromise);
* files it offers for download (apps, programs, archives): ClamAV;
* for an online shop: the details a real Turkish shop publishes (phone, address,
  company number, return policy, ETBİS) and the ones fake shops show (bank transfer
  only, WhatsApp only, huge discounts).

Every request goes through PublicHTTPSession, so private addresses stay unreachable.
"""
import logging
import re
import time
from collections import deque
from urllib.parse import urldefrag, urljoin, urlsplit

import requests
from bs4 import BeautifulSoup

logger = logging.getLogger(__name__)

MAX_PAGES = 25
MAX_DEPTH = 2
MAX_PENDING = 300
BUDGET_SECONDS = 45
PAGE_LIMIT = 1024 * 1024
TEXT_LIMIT = 300_000
MAX_EXTERNAL_HOSTS = 200
MAX_DOWNLOADS = 3
DOWNLOAD_LIMIT = 15 * 1024 * 1024
WEB_RISK_EXTERNAL = 10
WEB_RISK_INTERNAL = 3
# Pages where a shop says who it is: read them before product pages, which a small budget never gets past.
POLICY_PAGE = re.compile(r'iletisim|hakkimizda|hakkinda|kurumsal|kvkk|gizlilik|cerez|iade|degisim|mesafeli|satis-sozlesmesi|sozlesme|'
                         r'odeme|yardim|sss|contact|about|privacy|return|refund|terms|impressum', re.I)
REFUSED_IN_A_ROW = 4  # unanswered pages in a row: the site is blocking readers, so stop instead of hammering it
PAUSE = 0.15  # between requests: a visitor, not a load test
USER_AGENT = 'MyScanner/1.0 (read-only website check; +https://myscanners.com)'
# Our people are in Turkey and the server is not: ask for the Turkish page, or a shop like
# trendyol.com sends the German one (it went to /de from the server).
ACCEPT_LANGUAGE = 'tr-TR,tr;q=0.9,en;q=0.6'
LANGUAGES = {'de': 'German', 'en': 'English', 'ar': 'Arabic', 'ru': 'Russian', 'fr': 'French', 'nl': 'Dutch', 'es': 'Spanish', 'it': 'Italian'}
DOWNLOAD_EXTENSIONS = {'apk', 'xapk', 'apks', 'exe', 'msi', 'scr', 'bat', 'cmd', 'jar', 'dmg', 'pkg', 'zip', 'rar', '7z', 'iso'}
PROGRAMS = DOWNLOAD_EXTENSIONS - {'zip', 'rar', '7z', 'iso'}

# Online shop words (Turkish and English), and the details a real Turkish shop publishes.
# Prices alone aren't a shop: news and finance pages are full of "1.250 TL". A shop also has a cart.
SHOP_ACTION = re.compile(r'sepete ekle|sepetim|add to cart|checkout|ödemeye geç|alışverişe devam|kargo bedava|ücretsiz kargo|'
                         r'in den warenkorb|warenkorb|kasse', re.I)
SHOP = re.compile(SHOP_ACTION.pattern + r'|\b\d{1,3}(?:[.,]\d{3})*(?:,\d{2})?\s?(?:₺|TL|€|EUR)\b|₺\s?\d', re.I)
# Product data shops publish for search engines (schema.org JSON-LD): present in the HTML even when
# prices and buttons are drawn by scripts.
SHOP_SCHEMA = re.compile(r'"@type"\s*:\s*"(?:Product|Offer|AggregateOffer|OnlineStore|Store)"')
PHONE = re.compile(r'(?:\+90|0)\s?\(?(?:[2-5]\d{2})\)?[\s.-]?\d{3}[\s.-]?\d{2}[\s.-]?\d{2}|\b0?850[\s.-]?\d{3}[\s.-]?\d{2}[\s.-]?\d{2}')
ADDRESS = re.compile(r'\b(?:mah(?:allesi)?\.?|cad(?:desi)?\.?|sok(?:ak|ağı)?\.?|bulvarı)\s', re.I)
COMPANY_ID = re.compile(r'mersis|vergi\s*(?:no|numarası|dairesi)|\bvkn\b|ticaret sicil', re.I)
RETURNS = re.compile(r'iade|cayma hakkı|iptal ve iade|return policy|refund policy', re.I)
ETBIS = re.compile(r'etbis', re.I)
BANK_TRANSFER = re.compile(r'havale|\beft\b|\biban\b', re.I)
CARD_PAYMENT = re.compile(r'kredi kartı|banka kartı|3d secure|iyzico|paytr|shopier|param\b|masterpass|visa|mastercard|troy', re.I)
# A discount, not any big percentage ("enflasyon %75" is news): the word indirim or off must follow.
BIG_DISCOUNT = re.compile(r'(?:%\s?[7-9]\d|\b[7-9]\d\s?%)\s*(?:\'?(?:ye|ya|e|a)\s+varan\s+)?(?:indirim|off)', re.I)


LIST_NAMES = {'usom': 'USOM', 'urlhaus': 'URLhaus'}
# Platforms where anyone can upload files: URLhaus lists malware their users host, which says nothing about the platform.
FILE_PLATFORMS = {'github.com', 'githubusercontent.com', 'gitlab.com', 'bitbucket.org', 'sourceforge.net', 'google.com',
                  'googleusercontent.com', 'dropbox.com', 'dropboxusercontent.com', 'discordapp.com', 'discord.com', 'mediafire.com',
                  'live.com', '1drv.ms', 'sharepoint.com', 'archive.org', 'pastebin.com', 'catbox.moe', 'mega.nz', 'yandex.ru',
                  'yandex.com.tr', 'box.com', 'wetransfer.com', 'telegram.org', 'amazonaws.com', 'cloudfront.net',
                  'firebasestorage.googleapis.com', 'googleapis.com', 'blogspot.com', 'wordpress.com', 'weebly.com', 'wixsite.com'}
# site-compromise-v1 signs: (title, sentence). Observations (info) until the server evaluation shows no false alarms.
HACK_SIGNS = {
    'hidden_spam_links': ('Hidden spam links',
                          '{url} has links to betting or pharmacy sites hidden from visitors. Hacked sites carry these to sell search ranking.'),
    'foreign_spam_title': ('Spam pages in another language',
                           '{url} has a title in Japanese or Chinese characters that the site doesn’t use. Hacked sites carry spam pages like this.'),
    'obfuscated_script': ('Scrambled code on its pages',
                          'A script on {url} hides what it does. Injected code often looks like this, but some sites scramble their own code.'),
    'cryptominer': ('Code that mines cryptocurrency',
                    '{url} loads {name}, a script that uses visitors’ computers to mine cryptocurrency.'),
    'card_skimmer': ('Code that may copy card details',
                     'A script on {url} reads card fields and sends data to {host}. Card-stealing code works like this.'),
    'code_after_page': ('Code added after the page',
                        'On {url}, a script sits after the end of the page. Injected code often ends up there.'),
    'cloaking': ('It shows search engines something else',
                 '{url} showed Google’s crawler spam or another site that visitors don’t see. Hacked sites hide spam this way.'),
    'search_redirect': ('It may send search visitors elsewhere',
                        'A script on {url} redirects visitors who arrive from a search engine. Hacked sites do this to send traffic to spam.'),
}


LIBRARY_NAMES = {'jquery': 'jQuery', 'jquery-ui': 'jQuery UI', 'jquery-migrate': 'jQuery Migrate', 'bootstrap': 'Bootstrap',
                 'angularjs': 'AngularJS', 'vue': 'Vue', 'react': 'React', 'lodash': 'Lodash', 'moment.js': 'Moment.js',
                 'handlebars': 'Handlebars', 'tinyMCE': 'TinyMCE', 'ckeditor': 'CKEditor', 'dompurify': 'DOMPurify'}


def display_library(name):
    return LIBRARY_NAMES.get(name, name)[:40]


def _registrable(url):
    from services.url_tricks import split_host
    try:
        host = (urlsplit(url).hostname or '').lower().rstrip('.')
    except ValueError:
        return ''
    return split_host(host)[1] if host else ''


GOOGLEBOT = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'
BROWSER = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36'
CLOAK_SECONDS = 12


def _cloaking(session, url, deadline):
    """[signs] from three reads of the start page: as us, as Google's crawler, and as a visitor from a Google search.

    Hacked sites show spam only to search engines, or send only search visitors away, so the owner never sees it.
    Only spam and the destination site are compared, never the rest of the page (sites legitimately serve
    search engines a lighter page). Our server is not Google's, so a site that checks Google's addresses
    won't show itself: no sign is not proof of none."""
    from services.scam_content import gambling_site
    from services.site_compromise import SPAM
    from services.web_assessment import response_chain
    seen = {}
    for name, headers in (('plain', {}), ('bot', {'User-Agent': GOOGLEBOT}),
                          ('search', {'User-Agent': BROWSER, 'Referer': 'https://www.google.com/'})):
        if time.monotonic() >= deadline:
            return []
        try:
            response, chain, _ = response_chain(session, url, deadline, headers=headers)
        except Exception:
            return []
        if response is None:
            return []
        try:
            text = ''
            if 'html' in response.headers.get('Content-Type', '').lower() and response.status_code < 400:
                soup = BeautifulSoup(response.content[:PAGE_LIMIT], 'html.parser')
                text = ((soup.title.get_text(' ', strip=True) if soup.title else '') + ' ' + soup.get_text(' ', strip=True))[:200_000]
        finally:
            response.close()
        final = chain[-1]['url']
        seen[name] = {'site': _registrable(final), 'final': final,
                      'spam': len(SPAM.findall(text)) + (5 if gambling_site(text, final) else 0)}
    plain, bot, search = seen['plain'], seen['bot'], seen['search']
    signs = []
    if bot['site'] != plain['site'] or (bot['spam'] >= 5 and plain['spam'] == 0):
        signs.append({'code': 'cloaking', 'host': (urlsplit(bot['final']).hostname or '')[:100]})
    if search['site'] != plain['site']:
        signs.append({'code': 'search_redirect', 'host': (urlsplit(search['final']).hostname or '')[:100]})
    return signs


def _robots(session, origin, deadline):
    """A parser for the site's robots.txt, or None when it has none."""
    from urllib import robotparser
    from services.web_assessment import response_chain
    try:
        response, _, _ = response_chain(session, origin + '/robots.txt', deadline)
    except Exception:
        return None
    if response is None:
        return None
    try:
        if response.status_code != 200 or 'html' in response.headers.get('Content-Type', '').lower():
            return None
        parser = robotparser.RobotFileParser()
        parser.parse(response.text[:128 * 1024].splitlines())
        return parser
    finally:
        response.close()


def crawl(start_url, budget=BUDGET_SECONDS, max_pages=MAX_PAGES, pause=PAUSE):
    """Pages, outside links, downloads and contact links of one site. Never raises for a site problem."""
    from services.safe_http import PublicHTTPSession, TargetResolutionError, UnsafeTargetError, normalize_url
    from services.scam_content import gambling_site, scam_signals
    from services.web_assessment import response_chain
    deadline = time.monotonic() + budget
    site = _registrable(start_url)
    parts = urlsplit(start_url)
    origin = f'{parts.scheme}://{parts.netloc}'
    result = {'policy': 'site-crawl-v1', 'pages': [], 'external': {}, 'downloads': [], 'scripts': [], 'skipped_by_robots': 0,
              'contacts': {'phone_links': 0, 'email_links': 0, 'whatsapp_links': 0}, 'stopped': None}
    texts, seen, finals = [], set(), set()
    queue = deque([(start_url, 0)])
    scheduled = {start_url}
    with PublicHTTPSession(response_limit=PAGE_LIMIT, deadline=deadline) as session:
        session.headers.update({'User-Agent': USER_AGENT, 'Accept-Language': ACCEPT_LANGUAGE})
        robots = _robots(session, origin, deadline)
        result['cloaking'] = _cloaking(session, start_url, min(deadline, time.monotonic() + CLOAK_SECONDS))
        while queue:
            if len(result['pages']) >= max_pages:
                result['stopped'] = 'page_limit'
                break
            if time.monotonic() >= deadline - 1:
                result['stopped'] = 'time_budget'
                break
            url, depth = queue.popleft()
            url = urldefrag(url)[0]
            # One visit per path: /search?wb=1,2,3… and /search?wc=4,5… are the same page again.
            path_key = urlsplit(url)._replace(query='').geturl()
            if url in seen or path_key in seen:
                continue
            seen.update((url, path_key))
            if robots is not None and not robots.can_fetch(USER_AGENT, url):
                result['skipped_by_robots'] += 1
                continue
            page = {'url': url[:500], 'depth': depth}
            result['pages'].append(page)
            if len(result['pages']) > 1 and pause:
                time.sleep(pause)
            if len(result['pages']) > REFUSED_IN_A_ROW and all(p.get('status') == 'unavailable' for p in result['pages'][-REFUSED_IN_A_ROW - 1:-1]):
                result['pages'].pop()
                result['stopped'] = 'site_refused'
                break
            try:
                response, chain, reason = response_chain(session, url, deadline)
            except (UnsafeTargetError, TargetResolutionError):
                page['status'] = 'blocked'
                continue
            except requests.RequestException:
                page['status'] = 'unavailable'
                continue
            if response is None:
                page.update(status='unavailable', reason=reason)
                continue
            try:
                final = chain[-1]['url']
                # Two links that redirect to one page (/, /index.php, /home) are one page: list it once.
                final_key = urlsplit(urldefrag(final)[0])._replace(query='').geturl()
                if final != url and (final_key in finals or urldefrag(final)[0] in seen):
                    result['pages'].pop()
                    continue
                finals.add(final_key)
                seen.add(urldefrag(final)[0])
                page.update(url=final[:500], status_code=response.status_code)
                if _registrable(final) != site:
                    page['status'] = 'left_site'
                    continue
                if 'html' not in response.headers.get('Content-Type', '').lower() or response.status_code >= 400:
                    page['status'] = 'not_a_page'
                    continue
                html = response.content[:PAGE_LIMIT]
                soup = BeautifulSoup(html, 'html.parser')
            finally:
                response.close()
            page['status'] = 'read'
            from services.site_compromise import page_signs
            signs = page_signs(soup, html.decode('utf-8', 'replace'), final)  # site-compromise-v1; nothing of the page is kept
            if signs:
                page['hack'] = signs
            text = soup.get_text(' ', strip=True)[:TEXT_LIMIT // 4]
            title = soup.title.get_text(' ', strip=True)[:200] if soup.title else ''
            inputs = [(i.get('type', 'text'), i.get('name', ''), i.get('placeholder', '')) for i in soup.find_all('input', limit=200)]
            if 'language' not in result:
                # The language the site showed us (<html lang="de">); a server outside Turkey can get another country's version.
                lang = str((soup.html or {}).get('lang') or '').strip().lower()[:12] if soup.html else ''
                result['language'] = lang.split('-')[0] if re.fullmatch(r'[a-z]{2}(?:-[a-z0-9]{2,8})?', lang) else ''
            page.update(title=title, password_form=any(str(k).lower() == 'password' for k, _, _ in inputs),
                        signals=sorted(set(scam_signals(text, inputs)) | ({'gambling'} if gambling_site(f'{title} {text}', final) else set())))
            schema = ' '.join(tag.get_text() for tag in soup.find_all('script', attrs={'type': 'application/ld+json'}, limit=20))[:200_000]
            if SHOP_SCHEMA.search(schema):
                result['shop_schema_pages'] = result.get('shop_schema_pages', 0) + 1
            for tag in soup.find_all('script', src=True, limit=100):  # addresses only; no script is downloaded
                try:
                    source = urljoin(final, str(tag.get('src')))[:500]
                except ValueError:
                    continue
                if source not in result['scripts'] and len(result['scripts']) < 300:
                    result['scripts'].append(source)
            if sum(len(t) for t in texts) < TEXT_LIMIT:
                texts.append(f'{title} {text}')
            for anchor in soup.find_all(['a', 'area'], href=True, limit=600):
                href = str(anchor.get('href') or '').strip()
                lower = href.lower()
                if lower.startswith('tel:'):
                    result['contacts']['phone_links'] += 1
                    continue
                if lower.startswith('mailto:'):
                    result['contacts']['email_links'] += 1
                    continue
                try:
                    link = urldefrag(normalize_url(urljoin(final, href)))[0]
                except Exception:
                    continue
                host = (urlsplit(link).hostname or '').lower()
                if host in ('wa.me', 'api.whatsapp.com', 'whatsapp.com', 'web.whatsapp.com'):
                    result['contacts']['whatsapp_links'] += 1
                    continue
                path = urlsplit(link).path.lower()
                extension = path.rsplit('.', 1)[-1] if '.' in path.rsplit('/', 1)[-1] else ''
                if extension in DOWNLOAD_EXTENSIONS:
                    if link not in [d['url'] for d in result['downloads']] and len(result['downloads']) < 20:
                        result['downloads'].append({'url': link, 'extension': extension, 'found_on': final[:500]})
                elif _registrable(link) == site:
                    if depth < MAX_DEPTH and link not in seen and link not in scheduled:
                        if len(queue) < MAX_PENDING:
                            scheduled.add(link)
                            if POLICY_PAGE.search(urlsplit(link).path):
                                queue.appendleft((link, depth + 1))
                            else:
                                queue.append((link, depth + 1))
                        else:
                            result['stopped'] = 'queue_limit'
                elif len(result['external']) < MAX_EXTERNAL_HOSTS or host in result['external']:
                    links = result['external'].setdefault(host, [])
                    if link not in links and len(links) < 3:
                        links.append(link)
    result['pages_read'] = sum(p.get('status') == 'read' for p in result['pages'])
    result['text'] = ' '.join(texts)[:TEXT_LIMIT]  # used by assess(); dropped before the report is saved
    return result


MAX_OUTSIDE_LISTED = 60


def outside_sites(lookalikes, betting, others, listed):
    """The sites its pages link to, each with one address to check: listed and look-alike ones first."""
    flagged = {item['host'] for item in listed}
    rows = ([{'host': x['host'], 'url': x['url'], 'kind': 'listed'} for x in listed]
            + [{'host': x['host'], 'url': x['url'], 'kind': 'lookalike'} for x in lookalikes if x['host'] not in flagged]
            + [{'host': x['host'], 'url': x['url'], 'kind': 'betting'} for x in betting if x['host'] not in flagged]
            + [{'host': x['host'], 'url': x['url'], 'kind': 'other'} for x in others if x['host'] not in flagged])
    return [dict(row, url=row['url'][:500]) for row in rows[:MAX_OUTSIDE_LISTED]]


def shop_signals(text, contacts, age_days=None, schema_pages=0):
    """What an online shop shows about itself. None when the site doesn't look like a shop."""
    if (len(SHOP.findall(text)) < 3 or not SHOP_ACTION.search(text)) and not schema_pages:
        return None
    card = bool(CARD_PAYMENT.search(text))
    shop = {'phone': bool(PHONE.search(text)) or contacts.get('phone_links', 0) > 0,
            'address': bool(ADDRESS.search(text)),
            'company_id': bool(COMPANY_ID.search(text)),
            'returns': bool(RETURNS.search(text)),
            'etbis': bool(ETBIS.search(text)),
            'card_payment': card,
            'bank_transfer_only': bool(BANK_TRANSFER.search(text)) and not card,
            'whatsapp_only': contacts.get('whatsapp_links', 0) > 0 and not contacts.get('phone_links') and not PHONE.search(text),
            'big_discounts': len(BIG_DISCOUNT.findall(text)) >= 2}
    missing = [k for k in ('phone', 'address', 'company_id', 'returns', 'etbis') if not shop[k]]
    red = [k for k in ('bank_transfer_only', 'whatsapp_only', 'big_discounts') if shop[k]]
    young = age_days is not None and age_days < 180
    shop.update(missing=missing, red_flags=red,
                fake_signs=len(red) >= 2 or (young and (len(missing) >= 3 or bool(red))) or (len(missing) >= 4 and bool(red)))
    return shop


def _download(url, scan=None):
    """ClamAV's answer for one downloadable file, without saving it."""
    from services.safe_http import PublicHTTPSession
    if scan is None:
        from services.clamav_client import scan_bytes as scan
    try:
        with PublicHTTPSession(response_limit=DOWNLOAD_LIMIT, deadline=time.monotonic() + 20) as session:
            session.headers['User-Agent'] = USER_AGENT
            response = session.get(url, timeout=(3, 10))
            try:
                if response.status_code != 200:
                    return {'status': 'unavailable'}
                return scan(response.content or b'')
            finally:
                response.close()
    except Exception:
        return {'status': 'unavailable'}


def assess(found, age_days=None, lookup=None, scan=None):
    """(evidence, findings) from a crawl. Findings use web_assessment's (code, severity, title, detail)."""
    from services.file_links import impersonation
    from services.web_risk import validated_observation
    from services.scam_content import gambling_site
    from services.url_tricks import kit_path
    from services.site_posture import privacy_notice
    findings = []

    def finding(code, severity, title, detail):
        findings.append({'code': code, 'severity': severity, 'title': title, 'detail': detail})

    if lookup is None:
        from services.web_risk import check_web_risk
        session = requests.Session()
        lookup = lambda url: check_web_risk(url, session)  # noqa: E731

    # Outside links: names that copy a brand, betting sites, then Google for the most suspicious ones.
    lookalikes, betting, others = [], [], []
    from services.domain_reputation import official_brand
    first = next((p['url'] for p in found['pages'] if p.get('url')), '')
    own = official_brand((urlsplit(first).hostname or '').lower()) if first else None
    for host, links in found['external'].items():
        brand = impersonation(links[0])
        if brand and brand == own:
            brand = None  # a brand's own site linking to its other domains (akbanklab.com, turkcell.li…)
        if brand:
            lookalikes.append({'host': host, 'brand': brand, 'url': links[0]})
        elif gambling_site('', links[0]):
            betting.append({'host': host, 'url': links[0]})
        else:
            others.append({'host': host, 'url': links[0]})
    listed, statuses = [], []
    for item in (lookalikes + betting + others)[:WEB_RISK_EXTERNAL]:
        try:
            answer = validated_observation(lookup(item['url']))
        except Exception:
            answer = {'status': 'unavailable'}
        statuses.append(answer.get('status'))
        if answer.get('status') == 'matched':
            listed.append({'host': item['host'], 'url': item['url'], 'threat_types': list(answer.get('threat_types') or [])})
    # Its own pages, after the home page (site_trust already looked the start address up).
    pages = [p for p in found['pages'] if p.get('status') == 'read']
    listed_pages = []
    for page in pages[1:1 + WEB_RISK_INTERNAL]:
        try:
            answer = validated_observation(lookup(page['url']))
        except Exception:
            answer = {'status': 'unavailable'}
        statuses.append(answer.get('status'))
        if answer.get('status') == 'matched':
            listed_pages.append(page['url'])
    # Our own copies of USOM and URLhaus: every outside link and every page, nothing is sent anywhere.
    from services.site_trust import threat_lists
    local = []
    for host, links in found['external'].items():
        answer = threat_lists(links)
        hit = [LIST_NAMES[n] for n, v in answer.items() if v == 'matched']
        local.append('unavailable' if not hit and 'unavailable' in answer.values() else 'checked')
        if hit and host not in [item['host'] for item in listed]:
            listed.append({'host': host, 'url': links[0], 'threat_types': [], 'sources': hit})
    for page in pages[1:]:
        hit = [LIST_NAMES[n] for n, v in threat_lists([page['url']]).items() if v == 'matched']
        if hit and page['url'] not in listed_pages:
            listed_pages.append(page['url'])
    site_host = (urlsplit(pages[0]['url']).hostname or '').lower() if pages else ''
    malware_host = 'unavailable'
    if site_host:
        from services import urlhaus_feed
        from services.domain_reputation import official_brand
        try:
            malware_host = urlhaus_feed.check_host(site_host).get('status', 'unavailable')
        except Exception:
            malware_host = 'unavailable'
        if malware_host == 'matched' and (official_brand(site_host) or _registrable(pages[0]['url']) in FILE_PLATFORMS):
            malware_host = 'official'  # a brand's own platform or a file host (github.com…) holds other people's files
    from services import js_libraries, site_compromise
    hacked = site_compromise.findings(pages)
    for sign in found.get('cloaking') or []:
        if isinstance(sign, dict) and sign.get('code') in HACK_SIGNS and sign['code'] not in hacked:
            hacked[sign['code']] = {'url': pages[0]['url'] if pages else '', 'facts': sign, 'pages': 1}
    try:
        libraries = js_libraries.check(found.get('scripts') or [])
    except Exception:
        libraries = {'status': 'unavailable', 'found': []}
    hidden_logins = [p['url'] for p in pages if p.get('password_form') and kit_path(p['url'])]
    gambling_pages = [p['url'] for p in pages if 'gambling' in (p.get('signals') or [])]
    downloads = []
    for item in found['downloads'][:MAX_DOWNLOADS]:
        answer = _download(item['url'], scan)
        downloads.append({**item, 'antivirus': {k: answer.get(k) for k in ('status', 'kind', 'signature') if k in answer}})
    infected = [d for d in downloads if d['antivirus'].get('status') == 'found' and d['antivirus'].get('kind') == 'malware']
    shop = shop_signals(found.get('text') or '', found['contacts'], age_days, found.get('shop_schema_pages', 0))
    language = found.get('language') or ''
    foreign = bool(language) and language != 'tr'
    if shop and foreign:
        # The Turkish details (MERSİS, ETBİS, a Turkish address) aren't on another country's pages: no judgement.
        shop = {'language': language, 'not_judged': True}

    if listed_pages:
        finding('crawl_page_listed', 'warning', 'Google lists pages of this site as dangerous',
                f'{len(listed_pages)} of its pages are on phishing or malware lists, for example {listed_pages[0]}.')
    if listed:
        finding('crawl_link_listed', 'warning', 'It links to dangerous sites',
                f'{len(listed)} of the sites it links to are on phishing or malware lists, for example {listed[0]["host"]}.')
    if malware_host == 'matched':
        finding('crawl_malware_host', 'warning', 'It spread malware recently',
                'URLhaus, a public list run by abuse.ch, recorded links spreading malware on this site in the past 90 days. This is usually a sign of a hacked site.')
    if libraries['found']:
        first = libraries['found'][0]
        more = len(libraries['found']) - 1
        finding('crawl_old_library', 'info', 'It uses code with known security flaws',
                f'{display_library(first["library"])} {first["version"]} has publicly known security flaws'
                + (f', and {more} more libraries too.' if more > 1 else ', and 1 more library too.' if more == 1 else '.')
                + ' If it is your site, update them.')
    for code, (title, sentence) in HACK_SIGNS.items():
        if code in hacked:
            item = hacked[code]
            facts = item['facts']
            finding('crawl_' + code, 'info', title, sentence.format(url=item['url'], name=facts.get('name', ''), host=facts.get('host', '')))
    if infected:
        finding('crawl_malware_download', 'warning', 'It offers malware for download',
                f'Antivirus found {infected[0]["antivirus"].get("signature") or "malware"} in {infected[0]["url"]}.')
    if hidden_logins:
        finding('crawl_hidden_login', 'warning', 'A hidden login page',
                f'{hidden_logins[0]} asks for a password from a folder phishing kits use. Hacked sites carry these.')
    if lookalikes:
        finding('crawl_lookalike_links', 'warning', 'It links to copies of well-known sites',
                f'{lookalikes[0]["host"]} uses the name {lookalikes[0]["brand"]} but isn’t its site.')
    if gambling_pages and (len(gambling_pages) < len(pages) or len(pages) == 1):
        # Betting pages on a site that isn't a betting site are usually spam planted on a hacked site.
        finding('crawl_gambling_pages', 'warning', 'Betting content on its pages',
                f'{len(gambling_pages)} of its pages show casino or betting content. Hacked sites often carry betting spam; we didn’t verify how it got there.')
    if betting:
        finding('crawl_betting_links', 'info', 'It links to betting sites',
                f'It links to {len(betting)} betting sites, for example {betting[0]["host"]}.')
    if foreign:
        finding('crawl_foreign_version', 'info', 'We were shown another country’s version',
                f'Our server is outside Turkey, so the site showed its {LANGUAGES.get(language, language.upper())} pages. What you see in Turkey may differ.')
    if shop and shop.get('fake_signs'):
        finding('fake_shop_signs', 'warning', 'It looks like a fake shop',
                'It sells online but hides who runs it, or asks for bank transfer only. Fake shops take the money and send nothing.')
    if any(d['extension'] in PROGRAMS for d in found['downloads']) and not infected:
        finding('crawl_offers_programs', 'info', 'It offers programs for download',
                'Download links were observed. Antivirus coverage applies only to the per-file results shown below; unavailable checks do not establish safety. Install apps only from the maker’s official site.')
    risk_status = ('matched' if listed or listed_pages else 'unavailable' if 'unavailable' in statuses
                   else 'not_configured' if statuses and all(s == 'not_configured' for s in statuses) else 'checked')
    evidence = {'policy': 'site-crawl-v1', 'pages_read': found.get('pages_read', 0), 'pages': found['pages'],
                'outside_sites': outside_sites(lookalikes, betting, others, listed),
                'external_sites': len(found['external']), 'links_checked': len(statuses) - len(pages[1:1 + WEB_RISK_INTERNAL]),
                'web_risk': risk_status, 'local_lists': 'unavailable' if 'unavailable' in local else 'checked',
                'malware_host': malware_host, 'libraries': libraries, 'cloaking': found.get('cloaking') or [], 'hack_signs': {c: {'url': v['url'], 'pages': v['pages']} for c, v in hacked.items()},
                'listed_links': listed, 'listed_pages': listed_pages, 'lookalike_links': lookalikes[:10],
                'betting_links': betting[:10], 'hidden_logins': hidden_logins[:5], 'gambling_pages': gambling_pages[:10],
                'downloads': downloads, 'downloads_found': len(found['downloads']), 'shop': shop,
                'contacts': found['contacts'], 'language': language, 'privacy_notice': privacy_notice(found.get('text') or ''), 'skipped_by_robots': found['skipped_by_robots'], 'stopped': found['stopped']}
    return evidence, findings
