"""USOM's list of harmful addresses: Türkiye's national cyber incident response centre (TR-CERT) publishes the
domains and links it has confirmed as phishing or malware (https://www.usom.gov.tr/url-list.txt).

The tip-worker downloads it once a day into the shared cache volume; every scan reads it from there (no request to
USOM per scan, so nobody learns what our users check). A match is a confirmed threat, like URLhaus or Google Web Risk.

Matching never reaches past what was listed: an entry for one site on a shared host (someone.github.io) never flags
the host itself, and an entry with a path flags only that path and below it.
"""
import os
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

SOURCE_URL = 'https://www.usom.gov.tr/url-list.txt'
MAX_BYTES = 40 * 1024 * 1024
MAX_AGE_DAYS = 7          # an older copy is not used: a stale list must not stand in for a fresh one
TIMEOUT = (10, 90)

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


def refresh(session=None):
    """Download the list and replace the cached copy atomically. Returns how many entries it holds."""
    import requests
    http = session or requests
    with http.get(SOURCE_URL, timeout=TIMEOUT, stream=True, headers={'User-Agent': 'MyScanner threat list'}) as response:
        response.raise_for_status()
        data = bytearray()
        for chunk in response.iter_content(256 * 1024):
            data.extend(chunk)
            if len(data) > MAX_BYTES:
                raise ValueError('USOM list is larger than expected')
    text = data.decode('utf-8', errors='replace')
    hosts, paths = parse(text)
    if len(hosts) + len(paths) < 100:
        raise ValueError('USOM list looks empty or changed format')  # never replace a good copy with a broken one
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


