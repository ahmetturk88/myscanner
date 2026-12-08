"""Measure the domain lookup's verdicts against domains whose answer is known in advance (domain-evidence-v3).

Runs the same lookup and summary as the website's domain tool, but saves nothing and uses no account or quota.
Run it inside the web container, which has the same keys and lists as the tool:
    dc exec -T web python scripts/domain_check.py               # everyday sites + 60 domains from USOM's list
    dc exec -T web python scripts/domain_check.py --scam 150    # more USOM domains
    dc exec -T web python scripts/domain_check.py --only clean

Everyday sites must come out safe (OFFICIAL DOMAIN or NO WARNING SIGNS): any warning is a false alarm, printed by name.
USOM's domains are measured twice: with the threat lists (the tool as it is) and blind, with USOM, URLhaus and
Web Risk switched off, to see how many scam domains the name and age alone would catch. Only counts are printed for
them, never the domains.
"""
import argparse
import os
import random
import sys
import time
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CLEAN = [
    # Government, banks and payments
    'turkiye.gov.tr', 'ptt.gov.tr', 'gib.gov.tr', 'sgk.gov.tr', 'garantibbva.com.tr', 'akbank.com', 'isbank.com.tr',
    'ziraatbank.com.tr', 'yapikredi.com.tr', 'halkbank.com.tr', 'vakifbank.com.tr', 'denizbank.com', 'qnb.com.tr',
    'enpara.com', 'papara.com', 'ingbank.com.tr', 'teb.com.tr', 'kuveytturk.com.tr',
    # Shops, delivery, classifieds
    'trendyol.com', 'hepsiburada.com', 'n11.com', 'sahibinden.com', 'getir.com', 'yemeksepeti.com', 'amazon.com.tr',
    'yurticikargo.com', 'araskargo.com.tr', 'mngkargo.com.tr', 'suratkargo.com.tr', 'migros.com.tr', 'a101.com.tr',
    # Telecom, media, universities
    'turkcell.com.tr', 'vodafone.com.tr', 'turktelekom.com.tr', 'hurriyet.com.tr', 'sozcu.com.tr', 'ntv.com.tr',
    'trthaber.com', 'metu.edu.tr', 'itu.edu.tr', 'boun.edu.tr', 'thy.com', 'pegasus.com.tr', 'biletix.com',
    # Global
    'google.com', 'microsoft.com', 'apple.com', 'wikipedia.org', 'github.com', 'youtube.com', 'instagram.com',
    'whatsapp.com', 'netflix.com', 'paypal.com', 'binance.com', 'cloudflare.com', 'mozilla.org', 'linkedin.com',
]
SAFE = ('OFFICIAL DOMAIN', 'NO WARNING SIGNS')
BLIND = 'usom,urlhaus,web_risk'


def usom_domains(count, seed):
    from services.usom import list_path
    from services.url_tricks import loose_ipv4
    try:
        entries = [line.strip().lower() for line in list_path().read_text(encoding='utf-8').splitlines() if line.strip()]
    except OSError:
        print('! USOM list not downloaded yet (the tip-worker refreshes it once a day)')
        return []
    hosts = sorted({e for e in entries if '/' not in e and ':' not in e and '.' in e and loose_ipv4(e) is None})
    return random.Random(seed).sample(hosts, min(count, len(hosts)))


def lookup(domain):
    from services.domain_analyzer import DomainAnalyzer
    from services.domain_report_view import plain_domain_report
    started = time.monotonic()
    result = DomainAnalyzer().analyze_domain(domain)
    if result.get('error'):
        return {'label': 'ERROR', 'tone': 'unknown'}, time.monotonic() - started
    return plain_domain_report(result), time.monotonic() - started


def run(domains, blind=False, show=False):
    saved = os.environ.get('MYSCANNER_DISABLED_SOURCES', '')
    if blind:
        os.environ['MYSCANNER_DISABLED_SOURCES'] = ','.join(filter(None, [saved, BLIND]))
    labels, slow, alarms = Counter(), [], []
    try:
        for domain in domains:
            plain, took = lookup(domain)
            labels[plain['label']] += 1
            slow.append(took)
            if show and plain['label'] not in SAFE:
                alarms.append((domain, plain['label'], '; '.join(r['title'] for r in plain.get('reasons') or [])[:160]))
            time.sleep(0.3)
    finally:
        os.environ['MYSCANNER_DISABLED_SOURCES'] = saved
    return labels, slow, alarms


def report(title, labels, slow):
    total = sum(labels.values()) or 1
    print(f'\n== {title}: {sum(labels.values())} domains, {sum(slow) / max(len(slow), 1):.1f}s average, {max(slow or [0]):.1f}s slowest')
    for label, count in labels.most_common():
        print(f'   {label:<22} {count:>4}  ({100 * count / total:.0f}%)')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--scam', type=int, default=60, help='how many USOM domains (default 60)')
    parser.add_argument('--seed', type=int, default=7)
    parser.add_argument('--only', choices=('clean', 'scam'))
    args = parser.parse_args()
    if args.only != 'scam':
        labels, slow, alarms = run(CLEAN, show=True)
        report('Everyday sites (must be safe)', labels, slow)
        safe = sum(labels[label] for label in SAFE)
        print(f'   -> safe: {safe}/{len(CLEAN)}, false alarms: {len(alarms)}')
        for domain, label, why in alarms:
            print(f'      {domain}: {label} ({why})')
    if args.only != 'clean':
        domains = usom_domains(args.scam, args.seed)
        if domains:
            labels, slow, _ = run(domains)
            report('USOM scam domains, threat lists on', labels, slow)
            labels, slow, _ = run(domains, blind=True)
            report('USOM scam domains, blind (name and age only)', labels, slow)
            caught = labels['DANGEROUS'] + labels['HIGH RISK'] + labels['BE CAREFUL']
            live = sum(labels.values()) - labels['NOT A REAL DOMAIN']
            print(f'   -> blind: {caught}/{live} of the domains still registered get a warning')


if __name__ == '__main__':
    import logging
    logging.disable(logging.WARNING)
    main()
