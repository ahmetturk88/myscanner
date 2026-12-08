"""The icons of the brands scam pages copy most, to recognise a fake page by its look (url-evidence-v20).

Scam kits copy a bank's or a cargo company's whole page, icon included, onto addresses that never say the brand's
name (secure-login-24.xyz). The page's text and address then look harmless, but its icon is still Garanti's.

The tip-worker visits each brand's own site once a week and keeps a fingerprint of its icons in the shared cache:
the SHA-256 of the file, and a 64-bit "difference hash" of the picture, which stays the same when the icon is
re-saved, resized or converted. No icon or logo is stored or published, only those numbers. A scan fetches the
page's own icon (one small request) and compares it.

A plain icon (one colour, a dot) is never compared by its picture, only by its exact file: such pictures look alike
across unrelated sites. A picture that matches two brands' icons is never used for either.
"""
import hashlib
import io
import json
import os
import tempfile
import time
from pathlib import Path
from urllib.parse import urljoin, urlsplit

# Each brand's own sites (keys of url_tricks.BRANDS), the pages whose icons a fake copies.
BRAND_HOMES = {
    'garanti': ['https://www.garantibbva.com.tr/'],
    'akbank': ['https://www.akbank.com/'],
    'isbank': ['https://www.isbank.com.tr/'],
    'ziraat': ['https://www.ziraatbank.com.tr/'],
    'yapikredi': ['https://www.yapikredi.com.tr/'],
    'halkbank': ['https://www.halkbank.com.tr/'],
    'vakifbank': ['https://www.vakifbank.com.tr/'],
    'denizbank': ['https://www.denizbank.com/'],
    'qnb': ['https://www.qnb.com.tr/'],
    'enpara': ['https://www.enpara.com/'],
    'papara': ['https://www.papara.com/'],
    'ininal': ['https://www.ininal.com/'],
    'turkcell': ['https://www.turkcell.com.tr/'],
    'vodafone': ['https://www.vodafone.com.tr/'],
    'turktelekom': ['https://www.turktelekom.com.tr/'],
    'edevlet': ['https://www.turkiye.gov.tr/'],
    'ptt': ['https://www.ptt.gov.tr/'],
    'yurticikargo': ['https://www.yurticikargo.com/'],
    'araskargo': ['https://www.araskargo.com.tr/'],
    'mngkargo': ['https://www.mngkargo.com.tr/'],
    'suratkargo': ['https://www.suratkargo.com.tr/'],
    'trendyol': ['https://www.trendyol.com/'],
    'hepsiburada': ['https://www.hepsiburada.com/'],
    'sahibinden': ['https://www.sahibinden.com/'],
    'turkishairlines': ['https://www.turkishairlines.com/'],
    'paypal': ['https://www.paypal.com/'],
    'apple': ['https://www.apple.com/', 'https://www.icloud.com/'],
    'microsoft': ['https://www.microsoft.com/', 'https://login.microsoftonline.com/', 'https://outlook.live.com/'],
    'google': ['https://accounts.google.com/', 'https://mail.google.com/'],
    'netflix': ['https://www.netflix.com/'],
    'amazon': ['https://www.amazon.com.tr/'],
    'facebook': ['https://www.facebook.com/'],
    'instagram': ['https://www.instagram.com/'],
    'whatsapp': ['https://web.whatsapp.com/', 'https://www.whatsapp.com/'],
    'binance': ['https://www.binance.com/'],
    'dhl': ['https://www.dhl.com/'],
    'steam': ['https://store.steampowered.com/', 'https://steamcommunity.com/'],
}
MAX_PAGE_BYTES = 2 * 1024 * 1024
MAX_ICON_BYTES = 256 * 1024
MAX_PIXELS = 1024 * 1024
MAX_KEPT = 12            # fingerprints kept per brand: a brand's old icon still counts for a while after it changes
NEAR = 4                 # differing bits (of 64) still called the same picture
PLAIN = 12.0             # below this spread of grey levels a picture is too plain to compare
MAX_AGE = 30 * 86400     # an older copy is not used
RELEARN_EVERY = 6.5 * 86400
BROWSER = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) '
                         'Chrome/131.0 Safari/537.36', 'Accept-Language': 'tr-TR,tr;q=0.9,en;q=0.8'}

_loaded = {'mtime': None, 'brands': {}}


def store_path():
    configured = os.environ.get('BRAND_ICONS_PATH')
    return Path(configured) if configured else Path(__file__).resolve().parents[1] / 'cache' / 'brand-icons.json'


def fingerprint(data):
    """{'sha256', 'dhash'} of an icon file; dhash is None for a plain picture or one Pillow can't read (SVG)."""
    if not isinstance(data, (bytes, bytearray)) or not data or len(data) > MAX_ICON_BYTES:
        return None
    found = {'sha256': hashlib.sha256(data).hexdigest(), 'dhash': None}
    try:
        from PIL import Image, ImageStat
        with Image.open(io.BytesIO(data)) as image:
            width, height = image.size
            if width < 8 or height < 8 or width * height > MAX_PIXELS:
                return found
            image.load()
            picture = image.convert('RGBA')
        flat = Image.new('RGBA', picture.size, (255, 255, 255, 255))
        flat.alpha_composite(picture)  # a transparent icon is seen on white, as a browser tab shows it
        grey = flat.convert('L')
        if ImageStat.Stat(grey.resize((32, 32))).stddev[0] < PLAIN:
            return found
        small = grey.resize((9, 8), Image.LANCZOS).tobytes()  # 72 grey levels, row by row
        bits = 0
        for row in range(8):
            for col in range(8):
                bits = (bits << 1) | (small[row * 9 + col] > small[row * 9 + col + 1])
        found['dhash'] = bits
    except Exception:
        pass  # not a picture Pillow knows: the exact file still counts
    return found


def icon_links(html, base):
    """Absolute addresses of the icons a page names, then its default /favicon.ico."""
    links = []
    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(html or '', 'html.parser')
        for tag in soup.find_all('link', href=True):
            rel = tag.get('rel') or []
            rel = ' '.join(rel).lower() if isinstance(rel, list) else str(rel).lower()
            if 'icon' in rel:
                links.append(urljoin(base, tag['href'].strip()))
    except Exception:
        pass
    try:
        parts = urlsplit(base)
        links.append(f'{parts.scheme}://{parts.netloc}/favicon.ico')
    except ValueError:
        pass
    seen, out = set(), []
    for link in links:
        if link.startswith(('http://', 'https://', 'data:')) and link not in seen:
            seen.add(link)
            out.append(link)
    return out[:6]


def fetch(session, url, limit=MAX_ICON_BYTES, timeout=8):
    """The bytes at an address, or None: never more than `limit`, never an error."""
    if url.startswith('data:'):
        import base64
        head, _, body = url.partition(',')
        if ';base64' not in head or len(body) > limit * 2:
            return None
        try:
            return base64.b64decode(body, validate=False)[:limit + 1]
        except ValueError:
            return None
    try:
        with session.get(url, timeout=timeout, stream=True) as response:
            if response.status_code != 200:
                return None
            data = bytearray()
            for chunk in response.iter_content(32 * 1024):
                data.extend(chunk)
                if len(data) > limit:
                    return None
            return bytes(data)
    except Exception:
        return None  # a private address, a slow or broken server: no icon, never a failed scan


def page_icon(session, html, base, timeout=5):
    """The fingerprint of the first icon of a page that could be read, with where it came from."""
    for link in icon_links(html, base)[:2]:
        found = fingerprint(fetch(session, link, timeout=timeout))
        if found:
            try:
                found['host'] = (urlsplit(link).hostname or '').lower() if not link.startswith('data:') else ''
            except ValueError:
                found['host'] = ''
            return found
    return None


def learn(session=None, pause=1.0):
    """Visit each brand's sites and store the fingerprints of their icons. Returns how many brands have one."""
    from services.safe_http import PublicHTTPSession
    http = session or PublicHTTPSession(response_limit=MAX_PAGE_BYTES)
    if session is None:
        http.headers.update(BROWSER)  # public addresses only, even when a brand's page links elsewhere
    old = _read(store_path()) or {}
    brands = {}
    for brand, homes in BRAND_HOMES.items():
        prints = []
        for home in homes:
            page = fetch(http, home, limit=MAX_PAGE_BYTES, timeout=20)
            html = page.decode('utf-8', errors='replace') if page else ''
            for link in icon_links(html, home)[:4]:
                found = fingerprint(fetch(http, link))
                if found:
                    prints.append(found)
            time.sleep(pause)
        previous = old.get(brand) or {}
        shas = list(dict.fromkeys([p['sha256'] for p in prints] + list(previous.get('sha256') or [])))[:MAX_KEPT]
        dhashes = list(dict.fromkeys([p['dhash'] for p in prints if p['dhash'] is not None]
                                     + [d for d in previous.get('dhash') or [] if isinstance(d, int)]))[:MAX_KEPT]
        if shas or dhashes:
            brands[brand] = {'sha256': shas, 'dhash': dhashes}
    # A picture two brands share (a stock icon) proves neither.
    for brand, entry in brands.items():
        others = [d for b, e in brands.items() if b != brand for d in e['dhash']]
        entry['dhash'] = [d for d in entry['dhash'] if all(bin(d ^ o).count('1') > NEAR for o in others)]
    if not brands:
        raise RuntimeError('no brand icon could be read')  # never mark an empty copy as fresh
    target = store_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('w', delete=False, dir=target.parent, prefix='.brand-icons-', encoding='utf-8') as out:
        json.dump({'updated': int(time.time()), 'brands': brands}, out)
        temporary = out.name
    os.replace(temporary, target)
    return len(brands)


def fresh(now=None):
    """True when the stored fingerprints were learned less than a week ago."""
    try:
        age = (time.time() if now is None else now) - store_path().stat().st_mtime
    except OSError:
        return False
    return age < RELEARN_EVERY


def _read(path):
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    brands = data.get('brands') if isinstance(data, dict) else None
    return brands if isinstance(brands, dict) else None


def _current():
    path = store_path()
    try:
        stat = path.stat()
    except OSError:
        return {}
    if time.time() - stat.st_mtime > MAX_AGE:
        return {}
    if _loaded['mtime'] != stat.st_mtime:
        _loaded.update(mtime=stat.st_mtime, brands=_read(path) or {})
    return _loaded['brands']


def match(found):
    """The one brand whose icon this is, or None."""
    if not isinstance(found, dict):
        return None
    brands = _current()
    exact = [b for b, e in brands.items() if found.get('sha256') in (e.get('sha256') or [])]
    if len(exact) == 1:
        return exact[0]
    picture = found.get('dhash')
    if not isinstance(picture, int) or isinstance(picture, bool):
        return None
    near = [b for b, e in brands.items()
            if any(isinstance(d, int) and bin(picture ^ d).count('1') <= NEAR for d in e.get('dhash') or [])]
    return near[0] if len(near) == 1 else None
