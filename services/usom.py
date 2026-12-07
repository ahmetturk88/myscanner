"""Türkiye's official list of harmful addresses: the Cyber Security Directorate (Siber Güvenlik Başkanlığı, which
took over USOM, TR-CERT) publishes the domains, links and IP addresses it has confirmed as phishing or malware.
Since June 2026 the list is only served by its API (https://siberguvenlik.gov.tr/api/); the old url-list.txt is gone.

The tip-worker downloads the whole list once a day into the shared cache volume; every scan reads it from there (no
request per scan, so nobody learns what our users check). A match is a confirmed threat, like URLhaus or Google Web Risk.

Matching never reaches past what was listed: an entry for one site on a shared host (someone.github.io) never flags
the host itself, and an entry with a path flags only that path and below it.
"""
import json
import os
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

SOURCE_URL = 'https://siberguvenlik.gov.tr/api/address/index'
PER_PAGE = 9999           # the most the API gives per page (about 51 pages for today's ~510,000 addresses)
MAX_PAGES = 250           # never loops forever if the API misbehaves
MAX_PAGE_BYTES = 16 * 1024 * 1024
PAUSE = 0.5               # seconds between pages, to go easy on their server
MAX_AGE_DAYS = 7          # an older copy is not used: a stale list must not stand in for a fresh one
TIMEOUT = (10, 90)
HEADERS = {'User-Agent': 'MyScanner threat list', 'Accept': 'application/json'}

_lock = threading.Lock()
_loaded = {'mtime': None, 'hosts': frozenset(), 'paths': frozenset()}


def list_path():
    configured = os.environ.get('USOM_LIST_PATH')
    return Path(configured) if configured else Path(__file__).resolve().parents[1] / 'cache' / 'usom-list.txt'


def _entry(line):
    """('host', None) or ('host', '/path'), lower-case, without scheme, port or 'www.'; None for junk."""
    line = line.strip().split('#', 1)[0].strip()
    if not line or ' ' in line:
        return None
    if '://' not in line:
        line = 'http://' + line
    try:
        parts = urlparse(line)
        host = (parts.hostname or '').lower().rstrip('.')
    except ValueError:
        return None
    if not host or '.' not in host or len(host) > 253:
        return None
    host = host[4:] if host.startswith('www.') else host
    path = parts.path.rstrip('/') if parts.path not in ('', '/') else None
    return host, (path.lower()[:300] if path else None)


def parse(text):
    """(hosts, paths): hosts listed whole, and 'host/path' prefixes listed alone."""
    hosts, paths = set(), set()
    for line in text.splitlines():
        found = _entry(line)
        if not found:
            continue
        host, path = found
        if path:
            paths.add(host + path)
        else:
            hosts.add(host)
    return hosts, paths


def _page(http, number):
    """One page of the API as a dict, or ValueError when it is not the list."""
    params = {'per-page': PER_PAGE}
    if number is not None:
        params['page'] = number
    with http.get(SOURCE_URL, params=params, timeout=TIMEOUT, stream=True, headers=HEADERS) as response:
        response.raise_for_status()
        data = bytearray()
        for chunk in response.iter_content(256 * 1024):
            data.extend(chunk)
            if len(data) > MAX_PAGE_BYTES:
                raise ValueError('a page of the list is larger than expected')
    try:
        body = json.loads(bytes(data))
    except ValueError:
        raise ValueError('the list API did not answer with JSON') from None
    if not isinstance(body, dict) or not isinstance(body.get('models'), list):
        raise ValueError('the list API changed format')
    return body


def _addresses(body):
    return [m['url'] for m in body['models'] if isinstance(m, dict) and isinstance(m.get('url'), str)]


def download(session=None, pause=PAUSE):
    """Every listed address, page by page."""
    import requests
    http = session or requests
    first = _page(http, None)
    pages = int(first.get('pageCount') or 0)
    if pages > MAX_PAGES:
        raise ValueError('the list has more pages than expected')
    found = _addresses(first)
    index, offset = 1, 0
    while index < pages:
        time.sleep(pause)
        body = _page(http, index + offset)
        got = body.get('page')
        if index == 1 and offset == 0 and got == 0:
            offset = 1  # the API counts the pages it is asked for from 1 (and the pages it answers with from 0)
            continue
        if got != index:
            raise ValueError('the list API returned pages out of order')
        found.extend(_addresses(body))
        index += 1
    return found


def refresh(session=None, pause=PAUSE):
    """Download the list and replace the cached copy atomically. Returns how many entries it holds."""
    hosts, paths = parse('\n'.join(download(session, pause)))
    if len(hosts) + len(paths) < 100:
        raise ValueError('the list looks empty or changed format')  # never replace a good copy with a broken one
    target = list_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('w', delete=False, dir=target.parent, prefix='.usom-', encoding='utf-8') as out:
        out.write('\n'.join(sorted(hosts) + sorted(paths)))
        temporary = out.name
    os.replace(temporary, target)
    return len(hosts) + len(paths)


def _current():
    """The cached list, read again only when the file changed. None when there is no fresh copy."""
    path = list_path()
    try:
        stat = path.stat()
    except OSError:
        return None
    if time.time() - stat.st_mtime > MAX_AGE_DAYS * 86400:
        return None
    with _lock:
        if _loaded['mtime'] != stat.st_mtime:
            hosts, paths = parse(path.read_text(encoding='utf-8', errors='replace'))
            _loaded.update(mtime=stat.st_mtime, hosts=frozenset(hosts), paths=frozenset(paths))
        return _loaded


def check(url):
    """{'status': 'matched'|'not_found'|'unavailable', 'entry': what matched}."""
    from services.source_switches import source_enabled
    if not source_enabled('usom'):
        return {'status': 'unavailable', 'reason': 'disabled_by_operator'}
    listed = _current()
    if listed is None:
        return {'status': 'unavailable'}
    found = _entry(url if isinstance(url, str) else '')
    if not found:
        return {'status': 'not_found'}
    host, path = found
    from services.url_tricks import split_host
    try:
        _, registrable, _ = split_host(host)
    except Exception:
        registrable = host
    # The host itself, or the site it belongs to (never past a shared host's own sites).
    for candidate in dict.fromkeys([host, (registrable or '').lower()]):
        if candidate and candidate in listed['hosts']:
            return {'status': 'matched', 'entry': candidate}
    if path:
        segments = [s for s in path.split('/') if s]
        for end in range(len(segments), 0, -1):
            prefix = host + '/' + '/'.join(segments[:end])
            if prefix in listed['paths']:
                return {'status': 'matched', 'entry': prefix}
    return {'status': 'not_found'}


