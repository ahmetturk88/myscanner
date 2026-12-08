"""YARA rules from YARA Forge, in shadow mode: which uploaded files they match, recorded and never shown.

YARA Forge (github.com/YARAHQ/yara-forge) gathers malware detection rules from about 45 public repositories, tests
them for quality and false positives, and publishes them weekly. We use its "core" package, its strictest one.

Licences: each repository's licence is printed above its rules in the package. We keep only the repositories under a
licence that lets a service use them (MIT, Apache 2.0, BSD, the Detection Rule License 1.1, GPL); a repository with no
licence ("all rights reserved") or a non-commercial or Elastic licence is left out. The rules are downloaded to the
server and never committed to this public repository; the admin page credits the repositories in use.

Shadow mode: matches are stored for /admin/yara (the rules that matched, their score, the file's type and SHA-256 and
what the scanner said), with no account, no file name and no file. Nothing changes a verdict or a report yet.
"""
import hashlib
import io
import json
import os
import re
import tempfile
import threading
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

PACKAGE_URL = 'https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip'
MAX_DOWNLOAD = 32 * 1024 * 1024
MAX_SOURCE = 96 * 1024 * 1024
MIN_RULES = 500           # fewer usable rules means a broken or changed package: keep the old one
REFRESH_EVERY = 6.5 * 86400
MAX_AGE = 30 * 86400
MATCH_TIMEOUT = 15        # seconds per file
KEEP_DAYS = 90
SECTION = '\n/*\n * YARA Rule Set\n'
# A licence that lets a service use the rules, by the words its text starts with. Checked after REFUSED.
ALLOWED = (('MIT License', 'MIT'), ('Apache License', 'Apache-2.0'), ('Detection Rule License (DRL) 1.1', 'DRL-1.1'),
           ('GNU GENERAL PUBLIC LICENSE', 'GPL'), ('General Public License version 3', 'GPL'),
           ('BSD 2-Clause', 'BSD'), ('BSD 3-Clause', 'BSD'),
           ('Redistribution and use in source and binary forms, with or without modification, are permitted', 'BSD'))
REFUSED = ('NO LICENSE SET', 'NonCommercial', 'Non-Commercial', 'non-commercial', 'BY-NC', 'Elastic License',
           'Commons Clause')

_lock = threading.Lock()
_loaded = {'mtime': None, 'rules': None}


class RulesError(Exception):
    pass


def source_path():
    configured = os.environ.get('YARA_FORGE_PATH')
    return Path(configured) if configured else Path(__file__).resolve().parents[1] / 'cache' / 'yara-forge.yar'


def info_path():
    return source_path().with_suffix('.json')


def licence(text):
    """The licence a repository section is under ('MIT', 'BSD', ...), or None when it may not be used."""
    text = ' '.join(line.strip().lstrip('*#').strip() for line in text.splitlines())  # the comment's own line breaks
    text = ' '.join(text.split())
    if any(word in text for word in REFUSED):
        return None
    found = [(text.find(words), name) for words, name in ALLOWED if words in text]
    return min(found)[1] if found else None  # the licence named first; its text may mention others


def select(package):
    """(the usable source, [{'repo', 'url', 'licence', 'rules'}], skipped repos) from a YARA Forge package."""
    preamble, *sections = package.split(SECTION)
    imports = '\n'.join(line for line in preamble.splitlines() if re.fullmatch(r'import "[a-z0-9_]+"', line.strip()))
    kept, used, skipped = [imports], [], []
    for section in sections:
        name = re.search(r'Repository Name: ([^\n]{1,80})', section)
        url = re.search(r'Repository: (https://[^\s]{1,200})', section)
        header, _, _ = section.partition('*/')
        found = licence(header.split(' * LICENSE', 1)[-1]) if ' * LICENSE' in header else None
        rules = len(re.findall(r'^rule [A-Za-z0-9_]+', section, re.M))
        entry = {'repo': name.group(1).strip() if name else '?', 'url': url.group(1) if url else '', 'rules': rules}
        if found:
            kept.append(SECTION.lstrip('\n') + section)
            used.append(dict(entry, licence=found))
        else:
            skipped.append(entry)
    return '\n\n'.join(kept), used, skipped


def _download(session=None):
    import requests
    http = session or requests
    try:
        with http.get(PACKAGE_URL, timeout=(10, 120), stream=True, headers={'User-Agent': 'MyScanner rules'}) as response:
            if response.status_code != 200:
                raise RulesError(f'YARA Forge answered {response.status_code}')
            data = bytearray()
            for chunk in response.iter_content(256 * 1024):
                data.extend(chunk)
                if len(data) > MAX_DOWNLOAD:
                    raise RulesError('the YARA Forge package is larger than expected')
    except RulesError:
        raise
    except Exception as error:
        raise RulesError(f'download failed ({type(error).__name__})') from None
    try:
        archive = zipfile.ZipFile(io.BytesIO(bytes(data)))
    except zipfile.BadZipFile:
        raise RulesError('the YARA Forge package is not a zip file') from None
    members = [m for m in archive.infolist() if m.filename.endswith('.yar') and not m.is_dir()]
    if len(members) != 1 or members[0].file_size > MAX_SOURCE:
        raise RulesError('the YARA Forge package changed format')
    with archive.open(members[0]) as raw:
        source = raw.read(MAX_SOURCE + 1)
    if len(source) > MAX_SOURCE:
        raise RulesError('the YARA Forge package is larger than expected')
    return source.decode('utf-8', 'replace')


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('w', delete=False, dir=path.parent, prefix='.yara-', encoding='utf-8') as out:
        out.write(text)
        temporary = out.name
    os.replace(temporary, path)


def fresh(now=None):
    try:
        return (time.time() if now is None else now) - source_path().stat().st_mtime < REFRESH_EVERY
    except OSError:
        return False


def refresh(session=None):
    """Download, keep the usable repositories, check that they compile, and replace our copy atomically."""
    import yara
    source, used, skipped = select(_download(session))
    rules = sum(r['rules'] for r in used)
    if rules < MIN_RULES:
        raise RulesError('too few usable rules in the YARA Forge package')
    try:
        yara.compile(source=source)  # never replace a working copy with one that doesn't compile
    except yara.Error:
        raise RulesError('the YARA Forge rules did not compile') from None
    _write(info_path(), json.dumps({'updated': int(time.time()), 'rules': rules, 'sha256': hashlib.sha256(source.encode()).hexdigest(),
                                    'repositories': used, 'skipped': skipped}))
    _write(source_path(), source)
    return {'rules': rules, 'repositories': len(used), 'skipped': len(skipped)}


def _rules():
    """The compiled rules, compiled again only when our copy changed. None when there is no fresh copy."""
    path = source_path()
    try:
        stat = path.stat()
    except OSError:
        return None
    if time.time() - stat.st_mtime > MAX_AGE:
        return None
    with _lock:
        if _loaded['mtime'] != stat.st_mtime:
            import yara
            try:
                _loaded.update(mtime=stat.st_mtime, rules=yara.compile(source=path.read_text(encoding='utf-8')))
            except (yara.Error, OSError):
                _loaded.update(mtime=stat.st_mtime, rules=None)
        return _loaded['rules']


def scan(content):
    """[{'rule', 'score', 'description', 'author'}] for one file, best first; None when the rules are unavailable."""
    try:
        rules = _rules()
    except ImportError:
        return None
    if rules is None or not isinstance(content, (bytes, bytearray)):
        return None
    import yara
    try:
        matches = rules.match(data=bytes(content), timeout=MATCH_TIMEOUT)
    except yara.Error:  # a timeout or a scan error: no result, never a failed file scan
        return None
    found = []
    for match in matches:
        meta = match.meta or {}
        score = meta.get('score') if isinstance(meta.get('score'), int) else 0
        found.append({'rule': match.rule[:120], 'score': score, 'description': str(meta.get('description', ''))[:200],
                      'author': str(meta.get('author', ''))[:80]})
    return sorted(found, key=lambda m: -m['score'])[:20]


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def observe(content, report):
    """Scan an uploaded file and record a match for review. Shadow mode: the report is never touched."""
    try:
        found = scan(content)
        if not found:
            return None
        from flask import has_app_context
        if not has_app_context():
            return None
        from extensions import db
        from models import YaraHit
        kind = report.get('file_type') if isinstance(report.get('file_type'), dict) else {}
        db.session.add(YaraHit(sha256=hashlib.sha256(bytes(content)).hexdigest(),
                               file_type=str(kind.get('actual_type') or 'unknown')[:20],
                               scanner_verdict=str(report.get('verdict') or 'unknown')[:20],
                               rules=json.dumps(found[:10], ensure_ascii=False), top_score=found[0]['score']))
        db.session.commit()
        return len(found)
    except Exception:
        try:
            from extensions import db
            db.session.rollback()
        except Exception:
            pass
        return None


def prune(now=None):
    from extensions import db
    from models import YaraHit
    removed = YaraHit.query.filter(YaraHit.created_at < (now or _now()) - timedelta(days=KEEP_DAYS)).delete(synchronize_session=False)
    db.session.commit()
    return removed


def stats(days=30, limit=50):
    from models import YaraHit
    since = _now() - timedelta(days=days)
    rows = YaraHit.query.filter(YaraHit.created_at >= since).order_by(YaraHit.created_at.desc()).all()
    rules, verdicts = {}, {}
    latest = []
    for row in rows:
        try:
            found = json.loads(row.rules)
        except ValueError:
            found = []
        verdicts[row.scanner_verdict] = verdicts.get(row.scanner_verdict, 0) + 1
        for item in found:
            name = item.get('rule') if isinstance(item, dict) else None
            if name:
                entry = rules.setdefault(name, {'files': 0, 'not_flagged': 0, 'score': item.get('score', 0)})
                entry['files'] += 1
                entry['not_flagged'] += row.scanner_verdict in ('not_found', 'unknown')
        if len(latest) < limit:
            latest.append({'when': row.created_at, 'sha256': row.sha256, 'type': row.file_type, 'scanner': row.scanner_verdict,
                           'rules': [i.get('rule') for i in found if isinstance(i, dict)][:4], 'score': row.top_score})
    try:
        info = json.loads(info_path().read_text(encoding='utf-8'))
    except (OSError, ValueError):
        info = {}
    return {'days': days, 'total': len(rows), 'verdicts': sorted(verdicts.items(), key=lambda i: -i[1]),
            'rules': sorted(rules.items(), key=lambda i: -i[1]['files'])[:40], 'latest': latest,
            'package': {'updated': datetime.fromtimestamp(info['updated'], timezone.utc).strftime('%Y-%m-%d') if info.get('updated') else None,
                        'rules': info.get('rules'), 'repositories': info.get('repositories') or [],
                        'skipped': info.get('skipped') or []}}
