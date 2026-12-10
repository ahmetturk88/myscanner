"""Signs that a website was hacked, read from the pages the website check already fetched (site-compromise-v1).

What scanners like Sucuri SiteCheck look for, from static HTML only: nothing is run, nothing extra is
requested and no page content is stored (only which sign, on which page, and a host or a name).

* spam links hidden from visitors (betting, pharmacy) that hacked sites carry to sell search ranking;
* page titles in a script the site doesn't use (the "Japanese keyword hack");
* scripts that hide what they do (eval of encoded text);
* cryptocurrency miners;
* scripts that read card fields and send them to another site (card skimmers);
* code added after the end of the page;
* redirects only for visitors who come from a search engine.

Every sign is an observation (info) until the evaluation on the server shows it raises no false alarms:
some honest sites scramble their own code or hide a menu.
"""
import re
from urllib.parse import urlsplit

POLICY = 'site-compromise-v1'
SCRIPT_LIMIT = 200_000      # characters of inline script read per page
MAX_SCRIPTS = 60

HIDDEN = re.compile(r'display\s*:\s*none|visibility\s*:\s*hidden|(?:left|top|text-indent)\s*:\s*-\d{3,}\s*px|'
                    r'font-size\s*:\s*0(?:px)?\s*(?:;|$)|(?:height|width)\s*:\s*[01]px[^"]*overflow\s*:\s*hidden', re.I)
SPAM = re.compile(r'casino|bahis|\bbet|slot|poker|rulet|kumar|deneme bonusu|jackpot|togel|gacor|viagra|cialis|levitra|'
                  r'pharmacy|eczane|escort|porn|replica|payday|kamagra', re.I)
CJK = re.compile(r'[぀-ヿ一-鿿가-힯]')
OBFUSCATED = re.compile(r'eval\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode|function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e)'
                        r'|document\.write\s*\(\s*(?:unescape|atob)\s*\(', re.I)
HEX_ESCAPES = re.compile(r'(?:\\x[0-9a-fA-F]{2}){200,}')
CHAR_CODES = re.compile(r'fromCharCode\s*\(\s*(?:\d{2,3}\s*,\s*){50,}')
# Browser miners: names from public reporting (Coinhive and its successors); they were sold as scripts sites paste in.
MINERS = {'coinhive': 'Coinhive', 'coin-hive': 'Coinhive', 'authedmine': 'Coinhive', 'coinimp': 'CoinImp',
          'cryptoloot': 'CryptoLoot', 'crypto-loot': 'CryptoLoot', 'webminepool': 'WebMinePool', 'jsecoin': 'JSEcoin',
          'minero.cc': 'Minero', 'deepminer': 'deepMiner', 'monerominer': 'MoneroMiner', 'coinhave': 'CoinHave'}
MINER = re.compile('|'.join(re.escape(k) for k in MINERS) + r'|CoinHive\.Anonymous|CRLT\.Anonymous', re.I)
CARD_FIELD = re.compile(r'cc_?num|card_?number|cardnumber|cc-number|billing\[cc|\bcvv\b|\bcvc\b|card\[number\]|payment\[cc', re.I)
SEND = re.compile(r'new\s+Image\s*\(|sendBeacon|new\s+WebSocket\s*\(|XMLHttpRequest|\bfetch\s*\(', re.I)
ENCODE = re.compile(r'\bbtoa\s*\(|\batob\s*\(|base64', re.I)
URL_IN_CODE = re.compile(r'''["'`](?:https?:)?//([a-z0-9.-]+\.[a-z]{2,})''', re.I)
# Where honest checkout code sends card data or loads from: payment providers, and the big script hosts.
PAYMENT_HOSTS = re.compile(r'(?:^|\.)(?:stripe\.com|stripe\.network|iyzipay\.com|iyzico\.com|paytr\.com|paypal\.com|paypalobjects\.com|'
                           r'braintreegateway\.com|braintree-api\.com|adyen\.com|adyenpayments\.com|checkout\.com|squareup\.com|'
                           r'param\.com\.tr|masterpass\.com\.tr|shopier\.com|sipay\.com\.tr|craftgate\.io|garantibbva\.com\.tr|'
                           r'google\.com|gstatic\.com|googleapis\.com|googletagmanager\.com|google-analytics\.com|'
                           r'cloudflare\.com|jsdelivr\.net|unpkg\.com|facebook\.net|facebook\.com|apple\.com|w3\.org)$', re.I)
SEARCH_REFERRER = re.compile(r'document\.referrer[^;]{0,120}(?:google|bing|yandex|yahoo|duckduckgo)', re.I)
LOCATION = re.compile(r'(?:window|document|top|self)\.location(?:\.href)?\s*=|location\.replace\s*\(', re.I)


def _registrable(host):
    from services.url_tricks import split_host
    try:
        return split_host((host or '').lower().rstrip('.'))[1] or ''
    except Exception:
        return ''


DANGEROUS_TEXT = re.compile(r'<\s*(?:script|iframe)|eval\s*\(|document\.write|location\s*=|location\.replace', re.I)


def _hides_code(call):
    """Whether a fromCharCode(...) call spells code or an address, not plain text like '<a href="mailto:...'."""
    numbers = [int(n) for n in re.findall(r'\d{2,3}', call)]
    text = ''.join(chr(n) for n in numbers if 9 <= n < 0x110000)
    if DANGEROUS_TEXT.search(text):
        return True
    if 'mailto:' in text.lower() or text.lower().lstrip().startswith('<a href'):
        return False
    return bool(re.search(r'https?://', text, re.I))


def _after_page(html, site):
    """The outside host (or 'inline') of code after </html> that the page itself doesn't use; '' when there is none.

    Sloppy templates put their own analytics after </html> (seen on a big Turkish news site), so only code from a
    host the page loads nowhere else, an outside frame, or scrambled inline code counts."""
    from bs4 import BeautifulSoup
    lower = html.lower()
    end = lower.rfind('</html>')
    if end == -1 or not re.search(r'<\s*(?:script|iframe)\b', lower[end + 7:]):
        return ''
    before, tail = lower[:end], BeautifulSoup(html[end + 7:end + 7 + 50_000], 'html.parser')
    for tag in tail.find_all(['script', 'iframe'], limit=20):
        source = str(tag.get('src') or '').strip()
        if not source:
            text = tag.get_text()[:20000]
            if tag.name == 'script' and (OBFUSCATED.search(text) or HEX_ESCAPES.search(text) or MINER.search(text)):
                return 'inline'
            continue
        host = (urlsplit(source if '//' in source else 'https://' + site + '/' + source).hostname or '').lower()
        if not host or _registrable(host) == site:
            continue
        if tag.name == 'iframe' or _registrable(host) not in before:
            return host[:100]
    return ''


def page_signs(soup, html, page_url):
    """[{'code', ...facts}] for one fetched page. Never raises for odd HTML."""
    try:
        return _signs(soup, html or '', page_url)
    except Exception:
        return []


def _signs(soup, html, page_url):
    site = _registrable(urlsplit(page_url).hostname or '')
    signs = []

    # Spam links hidden from visitors.
    hidden = 0
    for element in soup.find_all(style=HIDDEN, limit=200):
        for anchor in element.find_all('a', href=True, limit=100):
            href = str(anchor.get('href') or '')
            host = (urlsplit(href).hostname or '').lower() if href.lower().startswith(('http:', 'https:', '//')) else ''
            if host and _registrable(host) != site and (SPAM.search(href) or SPAM.search(anchor.get_text(' ', strip=True))):
                hidden += 1
    if hidden >= 2:
        signs.append({'code': 'hidden_spam_links', 'count': hidden})

    # A title in a script the page itself doesn't use.
    lang = str((soup.html or {}).get('lang') or '').lower()[:2] if soup.html else ''
    title = soup.title.get_text(' ', strip=True) if soup.title else ''
    if lang not in ('ja', 'zh', 'ko') and len(CJK.findall(title)) >= 5:
        body = soup.body.get_text(' ', strip=True)[:20000] if soup.body else ''
        if len(CJK.findall(body)) < len(body) / 4:  # the page itself isn't written in it
            signs.append({'code': 'foreign_spam_title'})

    # Inline scripts and script addresses.
    inline, sources = [], []
    for tag in soup.find_all('script', limit=MAX_SCRIPTS * 4):
        if tag.get('src'):
            sources.append(str(tag.get('src')))
        elif sum(len(t) for t in inline) < SCRIPT_LIMIT:
            inline.append(tag.get_text()[:SCRIPT_LIMIT])
    code = '\n'.join(inline)[:SCRIPT_LIMIT]

    for pattern, kind in ((OBFUSCATED, 'eval'), (HEX_ESCAPES, 'hex'), (CHAR_CODES, 'char_codes')):
        match = pattern.search(code)
        if match and kind == 'char_codes' and not _hides_code(match.group(0)):
            continue  # character codes that spell plain text, like an email link hidden from spam robots
        if match:  # which pattern, and its first 40 characters: enough to recognise it, nothing of the page
            signs.append({'code': 'obfuscated_script', 'pattern': kind, 'sample': match.group(0)[:40]})
            break

    miner = MINER.search(code) or next((m for m in (MINER.search(s) for s in sources) if m), None)
    if miner:
        word = miner.group(0).lower()
        name = next((v for k, v in MINERS.items() if k in word), 'Coinhive' if 'coinhive' in word else 'CryptoLoot')
        signs.append({'code': 'cryptominer', 'name': name})

    if CARD_FIELD.search(code) and SEND.search(code) and ENCODE.search(code):
        outside = [h.lower() for h in URL_IN_CODE.findall(code) if _registrable(h) and _registrable(h) != site]
        outside = [h for h in outside if not PAYMENT_HOSTS.search(h)]
        if outside:
            signs.append({'code': 'card_skimmer', 'host': outside[0][:100]})

    after = _after_page(html, site)
    if after:
        signs.append({'code': 'code_after_page', 'host': after})

    if SEARCH_REFERRER.search(code) and LOCATION.search(code):
        signs.append({'code': 'search_redirect'})
    return signs


def findings(pages):
    """[(code, page url, facts)] for the site: the first page that showed each sign, and how many did."""
    first = {}
    for page in pages:
        for sign in page.get('hack') or []:
            if not isinstance(sign, dict) or not isinstance(sign.get('code'), str):
                continue
            item = first.setdefault(sign['code'], {'url': page.get('url', ''), 'facts': sign, 'pages': 0})
            item['pages'] += 1
    return first
