"""Measure the IP lookup's verdicts against addresses whose answer is known in advance (ip-evidence-v3).

Runs the same lookup and summary as the website's IP tool, but saves nothing and uses no account or quota.
Run it inside the web container, which has the same keys and lists as the tool:
    dc exec -T web python scripts/ip_check.py --refresh     # download the IP lists first (otherwise every 6 hours)
    dc exec -T web python scripts/ip_check.py               # everyday addresses + samples from each list
    dc exec -T web python scripts/ip_check.py --bad 10      # fewer listed addresses (each one is an AbuseIPDB lookup)

Everyday addresses (public DNS resolvers and the websites of well-known services) must not come out DANGEROUS or
BAD REPUTATION: such a verdict is a false alarm, printed by address. BE CAREFUL ones are printed too, with the reasons. Listed addresses are sampled from our own copies
of each list; only counts are printed for them, never the addresses.
"""
import argparse
import os
import random
import socket
import sys
import time
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

RESOLVERS = ['8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '9.9.9.9', '208.67.222.222', '2001:4860:4860::8888', '2606:4700:4700::1111']
SITES = ['google.com', 'youtube.com', 'microsoft.com', 'apple.com', 'wikipedia.org', 'github.com', 'cloudflare.com',
         'trendyol.com', 'hepsiburada.com', 'turkiye.gov.tr', 'akbank.com', 'garantibbva.com.tr', 'isbank.com.tr',
         'turkcell.com.tr', 'hurriyet.com.tr', 'sahibinden.com', 'yemeksepeti.com', 'n11.com', 'thy.com', 'metu.edu.tr']
ALARMS = ('DANGEROUS', 'BAD REPUTATION')


def site_addresses():
    found = []
    for site in SITES:
        try:
            found.append(socket.gethostbyname(site))
        except OSError:
            print(f'! {site} did not resolve')
    return found


def listed(name, count, seed):
    """Addresses from our copy of one list: single addresses as they are, a network by one address inside it."""
    import ipaddress
    from services.ip_lists import list_path
    try:
        lines = [line.split('\t')[0] for line in list_path(name).read_text(encoding='utf-8').splitlines() if line.strip()]
    except OSError:
        print(f'! the {name} list is not downloaded yet (run with --refresh)')
        return []
    picked = random.Random(seed).sample(lines, min(count, len(lines)))
    out = []
    for entry in picked:
        network = ipaddress.ip_network(entry, strict=False)
        out.append(str(network.network_address + (1 if network.num_addresses > 2 else 0)))
    return out


def usom_addresses(count, seed):
    from services.url_tricks import loose_ipv4
    from services.usom import list_path
    try:
        entries = [line.strip() for line in list_path().read_text(encoding='utf-8').splitlines() if line.strip()]
    except OSError:
        print('! USOM list not downloaded yet')
        return []
    ips = sorted({e for e in entries if '/' not in e and loose_ipv4(e) is not None})
    return random.Random(seed).sample(ips, min(count, len(ips)))


def lookup(ip):
    from services.ip_analyzer import IPAnalyzer
    from services.ip_report_view import plain_ip_report
    from services.provider_credentials import abuseipdb_key
    started = time.monotonic()
    result = IPAnalyzer().analyze_ip(ip, abuseipdb_key())
    if result.get('error'):
        return {'label': 'ERROR'}, time.monotonic() - started
    return plain_ip_report(result), time.monotonic() - started


def run(addresses, show=False):
    labels, slow, alarms = Counter(), [], []
    for ip in addresses:
        plain, took = lookup(ip)
        labels[plain['label']] += 1
        slow.append(took)
        if show and plain['label'] in ALARMS + ('BE CAREFUL',):
            alarms.append((ip, plain['label'], '; '.join(r['title'] for r in plain.get('reasons') or [])[:160]))
        time.sleep(0.3)
    return labels, slow, alarms


def report(title, labels, slow):
    total = sum(labels.values()) or 1
    print(f'\n== {title}: {sum(labels.values())} addresses, {sum(slow) / max(len(slow), 1):.1f}s average, {max(slow or [0]):.1f}s slowest')
    for label, count in labels.most_common():
        print(f'   {label:<22} {count:>4}  ({100 * count / total:.0f}%)')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--bad', type=int, default=15, help='how many addresses from each list (default 15)')
    parser.add_argument('--seed', type=int, default=7)
    parser.add_argument('--refresh', action='store_true', help='download the IP lists first')
    args = parser.parse_args()
    from services import ip_lists
    if args.refresh:
        print('lists downloaded:', ip_lists.refresh_all())
    for name in ip_lists.LISTS:
        path = ip_lists.list_path(name)
        if path.exists():
            age = (time.time() - path.stat().st_mtime) / 3600
            print(f'   list {name:<6} {sum(1 for _ in path.open(encoding="utf-8")):>7} entries, {age:.1f} hours old')
        else:
            print(f'   list {name:<6} missing' + (' (switched off: MYSCANNER_ENABLED_SOURCES)' if name == 'drop' else ''))

    clean = RESOLVERS + site_addresses()
    labels, slow, alarms = run(clean, show=True)
    report('Everyday addresses (must not be DANGEROUS or BAD REPUTATION)', labels, slow)
    print(f'   -> false alarms: {sum(label in ALARMS for _, label, _ in alarms)}/{len(clean)}, '
          f'cautions: {sum(label == "BE CAREFUL" for _, label, _ in alarms)}')
    for ip, label, why in alarms:  # everyday addresses are public, so they are printed
        print(f'      {ip}: {label} ({why})')

    for title, addresses in (('Feodo Tracker botnet servers', listed('feodo', args.bad, args.seed)),
                             ('Spamhaus DROP networks', listed('drop', args.bad, args.seed)),
                             ('USOM addresses', usom_addresses(args.bad, args.seed)),
                             ('Tor exits (expected: BE CAREFUL)', listed('tor', args.bad, args.seed))):
        if addresses:
            labels, slow, _ = run(addresses)
            report(title, labels, slow)


if __name__ == '__main__':
    import logging
    logging.disable(logging.WARNING)
    main()
