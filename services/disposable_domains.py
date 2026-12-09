"""Throwaway (temporary inbox) email domains: our short hand-made list plus a daily copy of the open
disposable-email-domains list (https://github.com/disposable-email-domains/disposable-email-domains, CC0 1.0).

The tip-worker downloads the list once a day into the shared cache volume; every check reads it from there, so no
address or domain is sent anywhere. A missing or stale copy falls back to the hand-made list alone. Absence from
the list proves nothing: new throwaway services appear every week.
"""
import os
import tempfile
import threading
import time
from pathlib import Path

SOURCE_URL = 'https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf'
MAX_BYTES = 4 * 1024 * 1024
MAX_AGE_DAYS = 14         # the list changes slowly; an older copy is not used
MIN_ENTRIES = 1000        # a real copy holds about 10,000 domains
TIMEOUT = (10, 60)
HEADERS = {'User-Agent': 'MyScanner threat list'}

_lock = threading.Lock()
_loaded = {'mtime': None, 'domains': frozenset()}


def list_path():
    configured = os.environ.get('DISPOSABLE_LIST_PATH')
    return Path(configured) if configured else Path(__file__).resolve().parents[1] / 'cache' / 'disposable-domains.txt'


def parse(text):
    domains = set()
    for line in text.splitlines():
        line = line.split('#', 1)[0].strip().lower().rstrip('.')
        if line and ' ' not in line and '.' in line and len(line) <= 253 and '/' not in line and '@' not in line:
            domains.add(line)
    return domains


def refresh(session=None):
    """Download the list and replace the cached copy atomically. Returns how many domains it holds."""
    import requests
    from constants import FREE_DOMAINS
    http = session or requests
    with http.get(SOURCE_URL, timeout=TIMEOUT, stream=True, headers=HEADERS, allow_redirects=False) as response:
        response.raise_for_status()
        data = bytearray()
        for chunk in response.iter_content(256 * 1024):
            data.extend(chunk)
            if len(data) > MAX_BYTES:
                raise ValueError('the list is larger than expected')
    domains = parse(bytes(data).decode('utf-8', 'replace')) - set(FREE_DOMAINS)  # never a real mail provider
    if len(domains) < MIN_ENTRIES:
        raise ValueError('the list looks empty or changed format')  # never replace a good copy with a broken one
    target = list_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('w', delete=False, dir=target.parent, prefix='.disposable-', encoding='utf-8') as out:
        out.write('\n'.join(sorted(domains)))
        temporary = out.name
    os.replace(temporary, target)
    return len(domains)


def _downloaded():
    path = list_path()
    try:
        stat = path.stat()
    except OSError:
        return frozenset()
    if time.time() - stat.st_mtime > MAX_AGE_DAYS * 86400:
        return frozenset()
    with _lock:
        if _loaded['mtime'] != stat.st_mtime:
            _loaded.update(mtime=stat.st_mtime, domains=frozenset(parse(path.read_text(encoding='utf-8', errors='replace'))))
        return _loaded['domains']


def is_disposable(domain):
    """True when the domain, or a domain it belongs to (inbox.mailinator.com), hands out throwaway inboxes."""
    from constants import DISPOSABLE_DOMAINS, FREE_DOMAINS
    domain = domain.lower().rstrip('.') if isinstance(domain, str) else ''
    if not domain or domain in FREE_DOMAINS:
        return False
    try:
        downloaded = _downloaded()
    except Exception:
        downloaded = frozenset()
    labels = domain.split('.')
    return any(candidate in DISPOSABLE_DOMAINS or candidate in downloaded
               for candidate in ('.'.join(labels[i:]) for i in range(len(labels) - 1)))
