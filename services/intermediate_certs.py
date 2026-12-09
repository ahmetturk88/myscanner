"""A local copy of the public intermediate CA certificates, to fill in a chain a server sends incomplete.

Browsers do this too (Firefox keeps the same list; Chrome downloads the missing certificate). We never
download from the address printed in the site's certificate: the site would choose where we connect.
Instead the tip-worker downloads the Common CA Database (CCADB) report of all public intermediate
certificates once a day into the shared cache volume. Data: CCADB, CDLA-Permissive-2.0 (attribution in
the privacy page).

The list only helps build a chain: self-issued certificates are never taken from it, partial chains are off,
and the second handshake still has to end at a root in our own trust store with hostname checking on, so
an intermediate from the list can't make an untrusted site pass.
"""
import base64
import os
import re
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

SOURCE_URL = 'https://ccadb.my.salesforce-sites.com/mozilla/PublicAllIntermediateCertsWithPEMCSV'
MAX_BYTES = 96 * 1024 * 1024
MAX_AGE_DAYS = 14
MIN_ENTRIES = 1000        # a real copy holds several thousand intermediates
MAX_DEPTH = 3
TIMEOUT = (10, 120)
HEADERS = {'User-Agent': 'MyScanner certificate list'}
PEM = re.compile(rb'-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s\'"]+?)-----END CERTIFICATE-----')

_lock = threading.Lock()
_loaded = {'mtime': None, 'index': {}}


def list_path():
    configured = os.environ.get('INTERMEDIATES_PATH')
    return Path(configured) if configured else Path(__file__).resolve().parents[1] / 'cache' / 'ca-intermediates.txt'


def parse(data, now=None):
    """Every unexpired CA certificate in the report, as (subject DER hex, certificate DER)."""
    from cryptography import x509
    now = now or datetime.now(timezone.utc)
    found = {}
    for match in PEM.finditer(data):
        body = re.sub(rb'[^A-Za-z0-9+/=]', b'', match.group(1))
        try:
            der = base64.b64decode(body, validate=True)
            cert = x509.load_der_x509_certificate(der)
            if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                continue
            if cert.not_valid_after_utc <= now or cert.issuer == cert.subject:
                continue  # a self-issued certificate would become a trust anchor: roots come only from our own store
        except Exception:
            continue
        found[der] = cert.subject.public_bytes().hex()
    return [(subject, der) for der, subject in found.items()]


def refresh(session=None):
    """Download the report and replace the cached copy atomically. Returns how many certificates it holds."""
    import requests
    http = session or requests
    with http.get(SOURCE_URL, timeout=TIMEOUT, stream=True, headers=HEADERS, allow_redirects=False) as response:
        response.raise_for_status()
        data = bytearray()
        for chunk in response.iter_content(1024 * 1024):
            data.extend(chunk)
            if len(data) > MAX_BYTES:
                raise ValueError('the list is larger than expected')
    entries = parse(bytes(data))
    if len(entries) < MIN_ENTRIES:
        raise ValueError('the list looks empty or changed format')  # never replace a good copy with a broken one
    target = list_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('w', delete=False, dir=target.parent, prefix='.intermediates-', encoding='ascii') as out:
        out.write('\n'.join(f'{subject}\t{base64.b64encode(der).decode()}' for subject, der in sorted(entries)))
        temporary = out.name
    os.replace(temporary, target)
    return len(entries)


def _index():
    path = list_path()
    try:
        stat = path.stat()
    except OSError:
        return {}
    if time.time() - stat.st_mtime > MAX_AGE_DAYS * 86400:
        return {}
    with _lock:
        if _loaded['mtime'] != stat.st_mtime:
            index = {}
            for line in path.read_text(encoding='ascii', errors='replace').splitlines():
                subject, _, der = line.partition('\t')
                if subject and der:
                    index.setdefault(subject, []).append(der)
            _loaded.update(mtime=stat.st_mtime, index=index)
        return _loaded['index']


def available():
    return bool(_index())


def issuers_for(leaf_der):
    """PEM text of the intermediates that could have issued this certificate, and their issuers, up to 3 levels."""
    from cryptography import x509
    index = _index()
    if not index:
        return ''
    found, seen = [], set()
    wanted = [x509.load_der_x509_certificate(leaf_der).issuer.public_bytes().hex()]
    for _ in range(MAX_DEPTH):
        following = []
        for subject in wanted:
            for encoded in index.get(subject, [])[:20]:
                if encoded in seen:
                    continue
                seen.add(encoded)
                cert = x509.load_der_x509_certificate(base64.b64decode(encoded))
                if cert.issuer == cert.subject:
                    continue  # never hand a root to the trust store, even from a tampered copy
                found.append(encoded)
                following.append(cert.issuer.public_bytes().hex())
        wanted = following
        if not wanted:
            break
    return '\n'.join('-----BEGIN CERTIFICATE-----\n' + '\n'.join(e[i:i + 64] for i in range(0, len(e), 64)) + '\n-----END CERTIFICATE-----'
                     for e in found)
