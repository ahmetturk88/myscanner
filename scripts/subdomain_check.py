"""Measure the subdomain tool on well-known domains (subdomain-evidence-v4).

Runs the same discovery and summary as the website's subdomain tool, but saves nothing and uses no account or quota.
Run it inside the web container:
    dc exec -T web python scripts/subdomain_check.py

Well-known domains must not come out LISTED SUBDOMAIN or TAKEOVER RISK: either one is printed as a possible false
alarm, with the evidence, for us to check by hand (this is our own terminal, so names are shown here). Certificate
problems and timing are printed as facts. A second part checks that a public viewer never receives a takeover name.
"""
import os
import sys
import time
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DOMAINS = ['google.com', 'microsoft.com', 'apple.com', 'github.com', 'cloudflare.com', 'wikipedia.org', 'mozilla.org',
           'trendyol.com', 'hepsiburada.com', 'turkiye.gov.tr', 'akbank.com', 'garantibbva.com.tr', 'isbank.com.tr',
           'turkcell.com.tr', 'hurriyet.com.tr', 'sahibinden.com', 'thy.com', 'metu.edu.tr', 'getir.com', 'migros.com.tr']


def main():
    from services.simple_report_view import plain_subdomain_report
    from services.subdomain_finder import SubdomainFinder
    from services.subdomain_takeover import for_viewer
    labels, timings, failures = Counter(), [], 0
    leaks = 0
    for domain in DOMAINS:
        started = time.monotonic()
        try:
            result = SubdomainFinder().find_subdomains(domain)
        except Exception as error:
            labels['ERROR'] += 1
            print(f'! {domain}: error {type(error).__name__}')
            continue
        seconds = time.monotonic() - started
        timings.append(seconds)
        risky = [dict(host=r['full_domain'], **r['takeover']) for r in result['results'] if r.get('takeover')]
        public = for_viewer({**result, 'results': [dict(r) for r in result['results']]}, owner=False)
        if any('takeover' in r for r in public['results']) or public['takeover']['details']:
            leaks += 1
        plain = plain_subdomain_report(for_viewer(result, owner=True))
        labels[plain['label']] += 1
        problems = result.get('certificate_problems') or []
        line = (f'{domain}: {plain["label"]}, {result["total_found"]} found, {len(result.get("listed") or [])} listed, '
                f'{len(risky)} takeover, {len(problems)} certificate problems, lists {result.get("lists")}, {seconds:.1f}s')
        if plain['label'] in ('LISTED SUBDOMAIN', 'TAKEOVER RISK'):
            failures += 1
            print('! ' + line)
            for host in result.get('listed') or []:
                print(f'    listed: {host}')
            for item in risky:
                print(f'    takeover: {item["host"]} -> {item["target"]} ({item["provider"]}, {item["evidence"]}, {item["confidence"]})')
        else:
            print('  ' + line)
            for item in risky:  # 'possible' (GitHub Pages): advice for the owner, never an alarm
                print(f'    possible: {item["host"]} -> {item["target"]} ({item["provider"]})')
        for problem in problems[:5]:
            print(f'    certificate: {problem["host"]} {problem["problem"]} {problem.get("days", "")}')
    print(f'\nWell-known domains: {labels.get("DISCOVERY", 0)}/{len(DOMAINS)} plain discovery, {failures} possible false alarms, labels {dict(labels)}')
    if timings:
        timings.sort()
        print(f'Time per discovery: median {timings[len(timings) // 2]:.1f}s, slowest {timings[-1]:.1f}s')
    print(f'Public viewers receiving a takeover name: {leaks} (must be 0)')
    failures += leaks
    print('\nRESULT:', 'PASS' if failures == 0 else f'FAIL ({failures})')
    return 0 if failures == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
