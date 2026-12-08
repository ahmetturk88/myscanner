"""Our own copy of URLhaus's list of malware links (abuse.ch), so a link is checked against it instantly, without asking
URLhaus each time, and a slow or unreachable URLhaus API no longer leaves a scan without this source.

The bulk-worker (the only worker that holds the URLhaus key besides the scanners) downloads the full dump every 30
minutes: every link that is spreading malware now or was added in the past 90 days (abuse.ch makes it every 5 minutes
and asks for no more than one download per 5 minutes). The key is part of the download address, so that address is
never logged, never put in an error and never kept.

Only an 8-byte fingerprint of each link is kept (a sorted file of numbers, a few MB), and a link matches only when it
is the same link: same host, path and query, whatever its scheme. URLhaus's own lookup still runs for each scan, since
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

EXPORT_URL = 'https://urlhaus-api.abuse.ch/v2/files/exports/{key}/full.csv.zip'
MAX_ZIP_BYTES = 64 * 1024 * 1024
MAX_CSV_BYTES = 512 * 1024 * 1024
MAX_AGE = 6 * 3600        # an older copy is not used: a stale list must not stand in for a fresh one
TIMEOUT = (10, 120)
MAGIC = b'UHF1'
MIN_ENTRIES = 1000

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


def _download(session):
    import requests
    http = session or requests
    url = EXPORT_URL.format(key=_auth_key())
    try:
        with http.get(url, timeout=TIMEOUT, stream=True, allow_redirects=False,
                      headers={'User-Agent': 'MyScanner threat list'}) as response:
            status = response.status_code
            if status != 200:
                raise FeedError(f'URLhaus answered {status}')
            data = bytearray()
            for chunk in response.iter_content(256 * 1024):
                data.extend(chunk)
                if len(data) > MAX_ZIP_BYTES:
                    raise FeedError('the URLhaus dump is larger than expected')
    except FeedError:
        raise
    except Exception as error:
        raise FeedError(f'download failed ({type(error).__name__})') from None  # never the address
    return bytes(data)


def parse(zipped):
    """Sorted fingerprints of every link in the dump."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(zipped))
    except zipfile.BadZipFile:
        raise FeedError('the URLhaus dump is not a zip file') from None
    members = [m for m in archive.infolist() if not m.is_dir()]  # one CSV file, today named csv.txt
    if len(members) != 1 or members[0].file_size > MAX_CSV_BYTES:
        raise FeedError('the URLhaus dump changed format')
    column = 2  # id, dateadded, url, url_status, last_online, threat, tags, urlhaus_link, reporter
    found = set()
    read = 0
    with archive.open(members[0]) as raw:
        for line in io.TextIOWrapper(raw, encoding='utf-8', errors='replace', newline=''):
            read += len(line)
            if read > MAX_CSV_BYTES:
                raise FeedError('the URLhaus dump is larger than expected')
            if line.startswith('#'):
                names = [n.strip() for n in line.lstrip('#').split(',')]
                if 'url' in names and 'url_status' in names:
                    column = names.index('url')
                continue
            for row in csv.reader([line]):
                key = link_key(row[column]) if len(row) > column else None
                if key:
                    found.add(fingerprint(key))
    return array('q', sorted(found))


def refresh(session=None):
    """Download the dump and replace our copy atomically. Returns how many links it holds."""
    hashes = parse(_download(session))
    if len(hashes) < MIN_ENTRIES:
        raise FeedError('the URLhaus dump looks empty')  # never replace a good copy with a broken one
    target = list_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('wb', delete=False, dir=target.parent, prefix='.urlhaus-') as out:
        out.write(MAGIC + hashes.tobytes())
        temporary = out.name
    os.replace(temporary, target)
    return len(hashes)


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
            data = path.read_bytes()
            if not data.startswith(MAGIC) or (len(data) - len(MAGIC)) % 8:
                return None
            hashes = array('q')
            hashes.frombytes(data[len(MAGIC):])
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
