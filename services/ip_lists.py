"""Our own copies of public IP blocklists, so an IP lookup is checked without sending the address anywhere (ip-evidence-v3).

The tip-worker downloads each list every few hours into the shared cache volume; every lookup reads the copies from
there. A copy older than MAX_AGE_DAYS is not used: a stale list must not stand in for a fresh one, and a missing list
reads as "not checked", never as "not listed".

- Tor exit relays (the Tor Project's own list): addresses that relay other people's traffic out of the Tor network.
- Spamhaus DROP: networks run by criminals or stolen from their owners ("Don't Route Or Peer").
- Feodo Tracker (abuse.ch): servers that command banking malware and botnets right now.
"""
import bisect
import ipaddress
import json
import os
import tempfile
import threading
import time
from pathlib import Path

MAX_AGE_DAYS = 3
MAX_BYTES = 8 * 1024 * 1024
TIMEOUT = (10, 60)
HEADERS = {'User-Agent': 'MyScanner threat list'}

LISTS = {
    # name: (source switch, download addresses, fewest entries a real copy has)
    'tor': ('tor_exits', ('https://check.torproject.org/torbulkexitlist',), 300),
    'drop': ('spamhaus_drop', ('https://www.spamhaus.org/drop/drop_v4.json', 'https://www.spamhaus.org/drop/drop_v6.json'), 200),
    'feodo': ('abuse_ch_feeds', ('https://feodotracker.abuse.ch/downloads/ipblocklist.txt',), 1),
}

_lock = threading.Lock()
_loaded = {}  # name -> (mtime, {4: (starts, ends, labels), 6: (...)})


def directory():
    configured = os.environ.get('IP_LISTS_DIRECTORY')
    return Path(configured) if configured else Path(__file__).resolve().parents[1] / 'cache' / 'ip-lists'


def list_path(name):
    return directory() / f'{name}.txt'


def _network(text):
    try:
        network = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None
    if not network.is_global or network.prefixlen < (8 if network.version == 4 else 19):
        return None  # never a private range, and never a block so wide that it would swallow half the internet
    return network


def _label(value):
    value = value.strip() if isinstance(value, str) else ''
    return value[:20] if value and all(c.isalnum() or c in '-_' for c in value) else ''


def parse(name, texts):
    """{network: label} from the downloaded files; label is the Spamhaus record id where there is one."""
    found = {}
    for text in texts:
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith(('#', ';')):
                continue
            label = ''
            if line.startswith('{'):  # Spamhaus JSON lines: {"cidr": ..., "sblid": ...}, and one metadata line
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(record, dict) or not isinstance(record.get('cidr'), str):
                    continue
                line, label = record['cidr'], _label(record.get('sblid'))
            else:  # plain lists: "address", "network ; SBL123" or "address # note"
                for mark in (';', '#'):
                    if mark in line:
                        line, rest = line.split(mark, 1)
                        label = label or (_label(rest.split()[0]) if rest.split() and name == 'drop' else '')
                line = line.split()[0] if line.split() else ''
            network = _network(line)
            if network is not None:
                found[network] = label
    return found


def _download(session, url):
    with session.get(url, timeout=TIMEOUT, stream=True, headers=HEADERS, allow_redirects=False) as response:
        response.raise_for_status()
        data = bytearray()
        for chunk in response.iter_content(256 * 1024):
            data.extend(chunk)
            if len(data) > MAX_BYTES:
                raise ValueError('the list is larger than expected')
    return bytes(data).decode('utf-8', 'replace')


def refresh(name, session=None):
    """Download one list and replace the cached copy atomically. Returns how many entries it holds."""
    import requests
    from services.source_switches import source_enabled
    switch, urls, fewest = LISTS[name]
    if not source_enabled(switch):
        return 0
    http = session or requests
    found = parse(name, [_download(http, url) for url in urls])
    if len(found) < fewest:
        raise ValueError(f'the {name} list looks empty or changed format')  # never replace a good copy with a broken one
    target = list_path(name)
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('w', delete=False, dir=target.parent, prefix=f'.{name}-', encoding='utf-8') as out:
        out.write('\n'.join(f'{network}\t{label}' for network, label in sorted(found.items(), key=lambda item: (item[0].version, item[0]))))
        temporary = out.name
    os.replace(temporary, target)
    return len(found)


def refresh_all(session=None):
    """{name: entries or 'failed: reason'}; one list failing never stops the others."""
    import requests
    http = session or requests.Session()
    report = {}
    try:
        for name in LISTS:
            try:
                report[name] = refresh(name, http)
            except Exception as error:
                report[name] = 'failed: ' + type(error).__name__
    finally:
        if session is None:
            http.close()
    return report


def _table(text):
    ranges = {4: [], 6: []}
    for line in text.splitlines():
        network, _, label = line.partition('\t')
        network = _network(network)
        if network is not None:
            ranges[network.version].append((int(network.network_address), int(network.broadcast_address), label.strip()))
    table = {}
    for version, rows in ranges.items():
        rows.sort()
        table[version] = ([r[0] for r in rows], [r[1] for r in rows], [r[2] for r in rows])
    return table


def _current(name):
    """The cached list, read again only when the file changed. None when there is no fresh copy."""
    path = list_path(name)
    try:
        stat = path.stat()
    except OSError:
        return None
    if time.time() - stat.st_mtime > MAX_AGE_DAYS * 86400:
        return None
    with _lock:
        cached = _loaded.get(name)
        if not cached or cached[0] != stat.st_mtime:
            cached = (stat.st_mtime, _table(path.read_text(encoding='utf-8', errors='replace')))
            _loaded[name] = cached
        return cached[1]


def _find(table, address):
    starts, ends, labels = table[address.version]
    value = int(address)
    index = bisect.bisect_right(starts, value) - 1
    while index >= 0:  # networks can nest; the widest that starts earlier may still cover it
        if ends[index] >= value:
            return labels[index] or True
        if index == 0 or value - starts[index] > 2 ** 64:
            break
        index -= 1
    return None


def check(ip):
    """{name: {'status': 'matched'|'not_found'|'unavailable', 'id': Spamhaus record id}} for every list."""
    from services.source_switches import source_enabled
    try:
        address = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return {name: {'status': 'unavailable'} for name in LISTS}
    found = {}
    for name, (switch, _, _) in LISTS.items():
        if not source_enabled(switch):
            found[name] = {'status': 'unavailable', 'reason': 'disabled_by_operator'}
            continue
        try:
            table = _current(name)
        except Exception:
            table = None
        if table is None:
            found[name] = {'status': 'unavailable'}
            continue
        hit = _find(table, address)
        found[name] = {'status': 'matched', **({'id': hit} if isinstance(hit, str) else {})} if hit else {'status': 'not_found'}
    return found
