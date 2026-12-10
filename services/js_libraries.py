"""JavaScript libraries with publicly known security flaws, from the script addresses a site loads (site-libraries-v1).

The tip-worker downloads the Retire.js vulnerability repository once a day into the shared cache volume
(data: Retire.js, Apache License 2.0, attribution in the privacy page). A website check matches the
addresses of the scripts its pages load (for example /jquery-1.8.3.min.js or /jquery/1.8.3/jquery.js)
against the repository's address and file-name patterns. No script is downloaded or run, and nothing is
sent anywhere. A missing or stale copy is "not checked", never "no known flaws".
"""
import json
import os
import re
import tempfile
import threading
import time
from pathlib import Path

SOURCE_URL = 'https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v4.json'
MAX_BYTES = 8 * 1024 * 1024
MAX_AGE_DAYS = 14
MIN_LIBRARIES = 50         # a real copy describes well over a hundred libraries
TIMEOUT = (10, 60)
HEADERS = {'User-Agent': 'MyScanner library list'}
VERSION = r'[0-9][0-9.a-z_\-]+'
MAX_SCRIPTS = 200
SEVERITY = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}

_lock = threading.Lock()
_loaded = {'mtime': None, 'libraries': None}


def list_path():
    configured = os.environ.get('JS_LIBRARIES_PATH')
    return Path(configured) if configured else Path(__file__).resolve().parents[1] / 'cache' / 'js-libraries.json'


def _compile(pattern):
    try:
        return re.compile(pattern.replace('§§version§§', VERSION), re.I)
    except (re.error, AttributeError):
        return None  # a pattern written for JavaScript that Python reads differently is skipped, never guessed


def parse(data):
    """{library: {'patterns': [regex...], 'vulnerabilities': [...]}} from the repository JSON."""
    raw = json.loads(data)
    if not isinstance(raw, dict):
        raise ValueError('unexpected format')
    libraries = {}
    for name, entry in raw.items():
        if not isinstance(entry, dict) or not isinstance(entry.get('vulnerabilities'), list):
            continue
        extractors = entry.get('extractors') if isinstance(entry.get('extractors'), dict) else {}
        patterns = [p for kind in ('uri', 'filename') for p in extractors.get(kind) or [] if isinstance(p, str)]
        if not patterns:
            continue
        vulnerabilities = []
        for item in entry['vulnerabilities']:
            if not isinstance(item, dict) or not isinstance(item.get('below'), str):
                continue
            ids = item.get('identifiers') if isinstance(item.get('identifiers'), dict) else {}
            cves = [c for c in ids.get('CVE') or [] if isinstance(c, str) and re.fullmatch(r'CVE-\d{4}-\d{4,7}', c)]
            vulnerabilities.append({'below': item['below'][:40], 'at_or_above': str(item.get('atOrAbove') or '')[:40],
                                    'severity': item.get('severity') if item.get('severity') in SEVERITY else 'medium',
                                    'cves': cves[:5]})
        libraries[str(name)[:60]] = {'patterns': patterns[:20], 'vulnerabilities': vulnerabilities}
    return libraries


def refresh(session=None):
    """Download the repository and replace the cached copy atomically. Returns how many libraries it describes."""
    import requests
    from services.source_switches import source_enabled
    if not source_enabled('retirejs'):
        return 0
    http = session or requests
    with http.get(SOURCE_URL, timeout=TIMEOUT, stream=True, headers=HEADERS, allow_redirects=False) as response:
        response.raise_for_status()
        data = bytearray()
        for chunk in response.iter_content(256 * 1024):
            data.extend(chunk)
            if len(data) > MAX_BYTES:
                raise ValueError('the list is larger than expected')
    libraries = parse(bytes(data))
    if len(libraries) < MIN_LIBRARIES:
        raise ValueError('the list looks empty or changed format')  # never replace a good copy with a broken one
    target = list_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('w', delete=False, dir=target.parent, prefix='.js-libraries-', encoding='utf-8') as out:
        json.dump(libraries, out)
        temporary = out.name
    os.replace(temporary, target)
    return len(libraries)


def _current():
    path = list_path()
    try:
        stat = path.stat()
    except OSError:
        return None
    if time.time() - stat.st_mtime > MAX_AGE_DAYS * 86400:
        return None
    with _lock:
        if _loaded['mtime'] != stat.st_mtime:
            stored = json.loads(path.read_text(encoding='utf-8'))
            _loaded.update(mtime=stat.st_mtime, libraries={
                name: {'patterns': [c for c in (_compile(p) for p in entry['patterns']) if c], 'vulnerabilities': entry['vulnerabilities']}
                for name, entry in stored.items()})
        return _loaded['libraries']


BUILD_WORDS = re.compile(r'[._-](?:min|slim|js|pack|packed|prod|production|dev|debug|umd|esm|bundle|full)$', re.I)


def clean_version(version):
    """'1.8.3.min' -> '1.8.3': the pattern's version also swallows build words in file names."""
    version = version.strip('.-_')
    while BUILD_WORDS.search(version):
        version = BUILD_WORDS.sub('', version)
    return version


def _parts(version):
    """'1.12.4-rc1' -> [1, 12, 4, 'rc', 1]: numbers compare as numbers, words as words."""
    return [int(p) if p.isdigit() else p for p in re.findall(r'\d+|[a-z]+', version.lower())]


def older(version, limit):
    """version < limit, the way Retire.js orders versions (a pre-release is older than its release)."""
    a, b = _parts(version), _parts(limit)
    for x, y in zip(a, b):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return x < y
        if isinstance(x, str) and isinstance(y, str):
            return x < y
        return isinstance(x, str)  # '1.0.rc' is older than '1.0.1'
    if len(a) == len(b):
        return False
    longer, shorter_is_a = (a, False) if len(a) > len(b) else (b, True)
    extra = longer[min(len(a), len(b))]
    # '1.0' < '1.0.1'; but '1.0-rc' < '1.0'
    return shorter_is_a if isinstance(extra, int) else not shorter_is_a


def check(scripts):
    """{'status': 'checked'|'unavailable', 'found': [{'library', 'version', 'severity', 'cves', 'url'}]}."""
    from services.source_switches import source_enabled
    if not source_enabled('retirejs'):
        return {'status': 'unavailable', 'reason': 'disabled_by_operator', 'found': []}
    try:
        libraries = _current()
    except Exception:
        libraries = None
    if not libraries:
        return {'status': 'unavailable', 'found': []}
    found = {}
    for url in list(dict.fromkeys(s for s in scripts if isinstance(s, str)))[:MAX_SCRIPTS]:
        path = url.split('?', 1)[0].split('#', 1)[0][:500]
        for name, entry in libraries.items():
            if name in found:
                continue
            version = next((m.group(1) for m in (p.search(path) for p in entry['patterns']) if m and m.groups()), None)
            version = clean_version(version) if version else ''
            if not version or not version[0].isdigit():
                continue
            flaws = [v for v in entry['vulnerabilities']
                     if older(version, v['below']) and not (v['at_or_above'] and older(version, v['at_or_above']))]
            if flaws:
                worst = max(flaws, key=lambda v: SEVERITY.get(v['severity'], 2))['severity']
                cves = list(dict.fromkeys(c for v in flaws for c in v['cves']))[:5]
                found[name] = {'library': name, 'version': version[:30], 'severity': worst, 'cves': cves, 'url': url[:300]}
    return {'status': 'checked', 'found': sorted(found.values(), key=lambda f: -SEVERITY.get(f['severity'], 2))[:10]}
