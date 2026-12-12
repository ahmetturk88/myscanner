"""Our own copy of URLhaus's list of malware links (abuse.ch), so a link is checked against it instantly, without asking
URLhaus each time, and a slow or unreachable URLhaus API no longer leaves a scan without this source.

The bulk-worker (the only worker that holds the URLhaus key besides the scanners) downloads the full dump once a day
(every link spreading malware now or added in the past 90 days) and the recent export (the past 30 days) three times
in between, merged into the full one. abuse.ch allows each file to be downloaded at most 4 times its size a day,
partial and failed downloads included, so every attempt is recorded and none is repeated early, even after a restart.
The key is part of the download address, so that address is never logged, never put in an error and never kept.

Only an 8-byte fingerprint of each link is kept (a sorted file of numbers, a few MB), and a link matches only when it
is the same link: same host, path and query, whatever its scheme. Each link's host is kept the same way, so the domain
lookup can tell that a site served malware links recently (check_host); a host key has no "/", a link key always has. URLhaus's own lookup still runs for each scan, since
it also knows older links; this copy answers for it when it does not.
"""
import bisect
import csv
import hashlib
import io
import os
import tempfile
import threading
import time
import zipfile
from array import array
from pathlib import Path
from urllib.parse import urlsplit

EXPORT_URL = 'https://urlhaus-api.abuse.ch/v2/files/exports/{key}/{name}'
EXPORTS = {'full': 'full.csv.zip', 'recent': 'recent.csv'}
FULL_EVERY = 20 * 3600    # the full dump once a day
RECENT_EVERY = 6 * 3600   # the recent export in between
MAX_DOWNLOAD_BYTES = 96 * 1024 * 1024
MAX_CSV_BYTES = 512 * 1024 * 1024
MAX_AGE = 30 * 3600       # an older copy is not used: a stale list must not stand in for a fresh one
TIMEOUT = (10, 120)
MAGIC = b'UHF1'
MIN_ENTRIES = {'full': 1000, 'recent': 100}

_lock = threading.Lock()
_loaded = {'mtime': None, 'hashes': array('q')}


class FeedError(Exception):
    """A download that failed; its message never holds the download address (it carries the key)."""


def list_path():
    configured = os.environ.get('URLHAUS_FEED_PATH')
    return Path(configured) if configured else Path(__file__).resolve().parents[1] / 'cache' / 'urlhaus-feed.bin'


def link_key(url):
    """host[:port]/path?query, lower-case host, no scheme, default ports and fragment dropped; None for junk."""
    if not isinstance(url, str):
        return None
    try:
        parts = urlsplit(url.strip())
        host = (parts.hostname or '').lower().rstrip('.')
        port = parts.port
    except ValueError:
        return None
    if not host:
        return None
    if ':' in host:
        host = f'[{host}]'
    netloc = host if port in (None, 80, 443) else f'{host}:{port}'
    return netloc + (parts.path or '/') + ('?' + parts.query if parts.query else '')


def host_key(host):
    """'host:' + the lower-case host, never confused with a link key (those always carry a '/')."""
    host = (host or '').lower().rstrip('.') if isinstance(host, str) else ''
    return 'host:' + host if host and '/' not in host else None


def fingerprint(key):
    return int.from_bytes(hashlib.sha256(key.encode('utf-8', 'surrogatepass')).digest()[:8], 'big', signed=True)


def _auth_key():
    path = os.environ.get('URLHAUS_AUTH_KEY_FILE', '')
    if path:
        try:
            with open(path, encoding='utf-8') as secret:
                key = secret.read(4096).strip()
        except (OSError, UnicodeError):
            raise FeedError('the URLhaus key could not be read') from None
    else:
        key = os.environ.get('URLHAUS_AUTH_KEY', '').strip()
    if not key or len(key) > 4095 or any(not (c.isalnum() or c in '-_') for c in key):
        raise FeedError('no usable URLhaus key')
    return key


def _download(session, kind):
    import requests
    http = session or requests
    url = EXPORT_URL.format(key=_auth_key(), name=EXPORTS[kind])
    try:
        with http.get(url, timeout=TIMEOUT, stream=True, allow_redirects=False,
                      headers={'User-Agent': 'MyScanner threat list'}) as response:
            status = response.status_code
            if status != 200:
                raise FeedError(f'URLhaus answered {status}')
            data = bytearray()
            for chunk in response.iter_content(256 * 1024):
                data.extend(chunk)
                if len(data) > MAX_DOWNLOAD_BYTES:
                    raise FeedError('the URLhaus export is larger than expected')
    except FeedError:
        raise
    except Exception as error:
        raise FeedError(f'download failed ({type(error).__name__})') from None  # never the address
    return bytes(data)


def _lines(data):
    if not data.startswith(b'PK'):
        yield from io.StringIO(data.decode('utf-8', errors='replace'), newline='')
        return
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise FeedError('the URLhaus export is not a zip file') from None
    members = [m for m in archive.infolist() if not m.is_dir()]  # one CSV file, today named csv.txt
    if len(members) != 1 or members[0].file_size > MAX_CSV_BYTES:
        raise FeedError('the URLhaus export changed format')
    with archive.open(members[0]) as raw:
        yield from io.TextIOWrapper(raw, encoding='utf-8', errors='replace', newline='')


def parse(data):
    """Sorted fingerprints of every link in an export (the zipped full dump or the plain recent one)."""
    column = 2  # id, dateadded, url, url_status, last_online, threat, tags, urlhaus_link, reporter
    found = set()
    read = 0
    for line in _lines(data):
        read += len(line)
        if read > MAX_CSV_BYTES:
            raise FeedError('the URLhaus export is larger than expected')
        if line.startswith('#'):
            names = [n.strip() for n in line.lstrip('#').split(',')]
            if 'url' in names and 'url_status' in names:
                column = names.index('url')
            continue
        if line.lstrip().startswith(('<', '{')):
            raise FeedError('the URLhaus export changed format')
        for row in csv.reader([line]):
            key = link_key(row[column]) if len(row) > column else None
            if key:
                found.add(fingerprint(key))
                host = host_key(key.split('/', 1)[0].rsplit(':', 1)[0] if not key.startswith('[') else None)
                if host:
                    found.add(fingerprint(host))
    return array('q', sorted(found))


def _full_path():
    return list_path().with_name(list_path().stem + '-full.bin')


def _state_path():
    return list_path().with_name(list_path().stem + '-attempts.json')


def _read(path):
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if not data.startswith(MAGIC) or (len(data) - len(MAGIC)) % 8:
        return None
    hashes = array('q')
    hashes.frombytes(data[len(MAGIC):])
    return hashes


def _write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('wb', delete=False, dir=path.parent, prefix='.urlhaus-') as out:
        out.write(data)
        temporary = out.name
    os.replace(temporary, path)


def _age(path, now):
    try:
        return now - path.stat().st_mtime
    except OSError:
        return None


def due(now=None):
    """'full', 'recent' or None: what to download now, never a file tried within its own interval."""
    import json
    now = time.time() if now is None else now
    try:
        attempts = json.loads(_state_path().read_text())
    except (OSError, ValueError):
        attempts = {}
    attempts = attempts if isinstance(attempts, dict) else {}
    tried = {k: v for k, v in attempts.items() if isinstance(v, (int, float))}
    full_age = _age(_full_path(), now)
    if (full_age is None or full_age > FULL_EVERY) and now - tried.get('full', 0) > RECENT_EVERY:
        return 'full'
    if now - max(tried.get('recent', 0), tried.get('full', 0)) > RECENT_EVERY:
        return 'recent'
    return None


def refresh(session=None, kind=None):
    """Download what is due (or `kind`) and replace our copy atomically: {'kind', 'entries'} or {'skipped'}."""
    import json
    now = time.time()
    kind = kind or due(now)
    if kind is None:
        return {'skipped': 'up_to_date'}
    state = _state_path()
    try:
        attempts = json.loads(state.read_text())
        attempts = attempts if isinstance(attempts, dict) else {}
    except (OSError, ValueError):
        attempts = {}
    attempts[kind] = now  # recorded first: a failed or partial download counts against the daily limit too
    _write(state, json.dumps(attempts).encode())
    hashes = parse(_download(session, kind))
    if len(hashes) < MIN_ENTRIES[kind]:
        raise FeedError('the URLhaus export looks empty')  # never replace a good copy with a broken one
    if kind == 'full':
        _write(_full_path(), MAGIC + hashes.tobytes())
    else:
        base = _read(_full_path()) or array('q')
        hashes = array('q', sorted(set(base) | set(hashes)))
    _write(list_path(), MAGIC + hashes.tobytes())
    return {'kind': kind, 'entries': len(hashes)}


def _current():
    """The fingerprints, read again only when the file changed. None when there is no fresh copy."""
    path = list_path()
    try:
        stat = path.stat()
    except OSError:
        return None
    if time.time() - stat.st_mtime > MAX_AGE:
        return None
    with _lock:
        if _loaded['mtime'] != stat.st_mtime:
            hashes = _read(path)
            if hashes is None:
                return None
            _loaded.update(mtime=stat.st_mtime, hashes=hashes)
        return _loaded['hashes']


def check(url):
    """{'status': 'matched'|'not_found'|'unavailable'} for one link."""
    from services.source_switches import source_enabled
    if not source_enabled('urlhaus'):
        return {'status': 'unavailable', 'reason': 'disabled_by_operator'}
    hashes = _current()
    if hashes is None:
        return {'status': 'unavailable'}
    key = link_key(url)
    if not key:
        return {'status': 'not_found'}
    wanted = fingerprint(key)
    at = bisect.bisect_left(hashes, wanted)
    return {'status': 'matched' if at < len(hashes) and hashes[at] == wanted else 'not_found'}


# urlhaus-host-v1: URLhaus lists links, not domains. A link on a platform where anyone can upload files (github.com,
# drive.google.com…), on a known brand's own domain, or on a name reserved for examples (RFC 2606/6761) says nothing about
# the domain's owner, so a host match there is 'shared', never 'matched'.
FILE_PLATFORMS = {'github.com', 'githubusercontent.com', 'gitlab.com', 'bitbucket.org', 'sourceforge.net', 'google.com',
                  'googleusercontent.com', 'dropbox.com', 'dropboxusercontent.com', 'discordapp.com', 'discord.com', 'mediafire.com',
                  'live.com', '1drv.ms', 'sharepoint.com', 'archive.org', 'pastebin.com', 'catbox.moe', 'mega.nz', 'yandex.ru',
                  'yandex.com.tr', 'box.com', 'wetransfer.com', 'telegram.org', 'amazonaws.com', 'cloudfront.net',
                  'firebasestorage.googleapis.com', 'googleapis.com', 'blogspot.com', 'wordpress.com', 'weebly.com', 'wixsite.com'}
RESERVED_DOMAINS = {'example.com', 'example.net', 'example.org'}
RESERVED_ENDINGS = {'test', 'example', 'invalid', 'localhost', 'local'}


def shared_host(host):
    """True when a URLhaus link on this host can't be blamed on the host's owner (see urlhaus-host-v1)."""
    from services.domain_reputation import official_brand
    from services.url_tricks import split_host
    host = (host or '').lower().rstrip('.') if isinstance(host, str) else ''
    if not host or host.rsplit('.', 1)[-1] in RESERVED_ENDINGS:
        return bool(host)
    _, registrable, on_platform = split_host(host)
    if registrable in RESERVED_DOMAINS:
        return True
    return not on_platform and (registrable in FILE_PLATFORMS or bool(official_brand(host)))


def check_host(host):
    """{'status': 'matched'|'shared'|'not_found'|'unavailable'}: whether URLhaus listed malware links on this host (or www.).

    'shared': it did, but on a file platform, a brand's own domain or an example name (urlhaus-host-v1)."""
    from services.source_switches import source_enabled
    if not source_enabled('urlhaus'):
        return {'status': 'unavailable', 'reason': 'disabled_by_operator'}
    hashes = _current()
    if hashes is None:
        return {'status': 'unavailable'}
    host = (host or '').lower().rstrip('.') if isinstance(host, str) else ''
    for candidate in dict.fromkeys([host, 'www.' + host if host and not host.startswith('www.') else host]):
        key = host_key(candidate)
        if key:
            wanted = fingerprint(key)
            at = bisect.bisect_left(hashes, wanted)
            if at < len(hashes) and hashes[at] == wanted:
                return {'status': 'shared' if shared_host(host) else 'matched'}
    return {'status': 'not_found'}
