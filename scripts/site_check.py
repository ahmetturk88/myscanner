"""Measure the website check on well-known sites (site-trust-v2, site-compromise-v1).

Runs the same assessment and summary as the website tool, but saves nothing and uses no account or quota.
Run it inside the web container:
    dc exec -T web python scripts/site_check.py
    dc exec -T web python scripts/site_check.py --why example.com
    dc exec -T web python scripts/site_check.py --refresh   (download the Retire.js list first, then run)

1. Well-known sites must not come out DANGEROUS or BE CAREFUL, and no sign of hacking may appear on them: each one is printed
   as a possible false alarm, with the page, for us to check by hand.
2. Our USOM copy: a sample of listed addresses must read as listed (only our local file is read; nothing is opened).
"""
import os
import random
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

SITES = ['google.com', 'microsoft.com', 'apple.com', 'github.com', 'cloudflare.com', 'wikipedia.org', 'mozilla.org',
         'bbc.com', 'nytimes.com', 'amazon.com', 'stackoverflow.com', 'python.org', 'wordpress.org', 'shopify.com',
         'trendyol.com', 'hepsiburada.com', 'n11.com', 'sahibinden.com', 'turkiye.gov.tr', 'akbank.com',
         'garantibbva.com.tr', 'isbank.com.tr', 'ziraatbank.com.tr', 'yapikredi.com.tr', 'turkcell.com.tr',
         'turktelekom.com.tr', 'vodafone.com.tr', 'hurriyet.com.tr', 'milliyet.com.tr', 'sozcu.com.tr', 'ntv.com.tr',
         'thy.com', 'pegasus.com.tr', 'metu.edu.tr', 'boun.edu.tr', 'getir.com', 'migros.com.tr', 'a101.com.tr',
         'yemeksepeti.com', 'ptt.gov.tr']
WORKERS = 6


def run(site):
    from services.site_evidence import assess_site
    from services.simple_report_view import plain_web_report
    started = time.monotonic()
    try:
        report = assess_site('https://' + site + '/')
    except Exception as error:
        return site, None, None, f'error {type(error).__name__}', time.monotonic() - started
    return site, report, plain_web_report(report, source='site'), None, time.monotonic() - started


def why(site):
    _, report, plain, error, seconds = run(site)
    if error:
        print(f'{site}: {error}')
        return
    crawl = report.get('crawl') or {}
    print(f'{site}: {plain["label"]} ({report["verdict"]}), {crawl.get("pages_read", 0)} pages, {seconds:.0f}s')
    print(f'  lists: {(report.get("trust") or {}).get("lists")}, local lists for links: {crawl.get("local_lists")}, '
          f'malware spread: {crawl.get("malware_host")}')
    for page in crawl.get('pages') or []:
        for sign in page.get('hack') or []:
            print(f'  sign {sign} on {page.get("url")}')
    for item in report.get('findings') or []:
        if item.get('severity') == 'warning' or str(item.get('code', '')).startswith('crawl_'):
            print(f'  {item["severity"]}: {item["code"]}: {item["detail"]}')
    for item in crawl.get('lookalike_links') or []:
        print(f'  look-alike link: {item.get("host")} ({item.get("brand")}) {item.get("url")}')
    for item in (report.get('posture') or {}).get('copied_scripts') or []:
        print(f'  copied script host: {item.get("host")} ({item.get("brand")})')
    libraries = crawl.get('libraries') or {}
    print(f'  libraries: {libraries.get("status")}, ' + (', '.join(f'{f["library"]} {f["version"]} ({f["severity"]})' for f in libraries.get('found') or []) or 'no known flaws'))
    for sign in crawl.get('cloaking') or []:
        print(f'  cloaking check: {sign}')
    signals = (report.get('trust') or {}).get('scam_signals')
    if signals:
        print(f'  home page scam signals: {signals}')


def main():
    if '--refresh' in sys.argv:  # the daily copy of the Retire.js list, now instead of waiting for the tip-worker
        from services.js_libraries import refresh
        print(f'Retire.js list: {refresh()} libraries')
        sys.argv.remove('--refresh')
    if len(sys.argv) == 3 and sys.argv[1] == '--why':
        why(sys.argv[2].strip().lower().removeprefix('https://').removeprefix('http://').strip('/'))
        return
    labels, signs, timings, failures = Counter(), Counter(), [], 0
    libs, flawed = Counter(), 0
    print(f'1. {len(SITES)} well-known sites ({WORKERS} at a time)')
    with ThreadPoolExecutor(WORKERS) as pool:
        for site, report, plain, error, seconds in pool.map(run, SITES):
            if error:
                labels['ERROR'] += 1
                print(f'! {site}: {error}')
                continue
            timings.append(seconds)
            labels[plain['label']] += 1
            crawl = report.get('crawl') or {}
            found = crawl.get('hack_signs') or {}
            signs.update(found.keys())
            warnings = sorted({f['code'] for f in report.get('findings') or [] if f.get('severity') == 'warning'})
            libraries = crawl.get('libraries') or {}
            libs[libraries.get('status', 'none')] += 1
            flawed += bool(libraries.get('found'))
            line = (f'{site}: {plain["label"]}, {crawl.get("pages_read", 0)} pages, lists {(report.get("trust") or {}).get("lists")}, '
                    f'warnings {warnings or "none"}, signs {sorted(found) or "none"}, {seconds:.0f}s')
            if plain['tone'] in ('danger', 'caution') or found or crawl.get('malware_host') == 'matched':
                failures += 1
                print('! ' + line)
                for code, item in found.items():
                    print(f'    {code} on {item["url"]} ({item["pages"]} pages)')
                for item in crawl.get('lookalike_links') or []:
                    print(f'    look-alike link: {item.get("host")} ({item.get("brand")})')
            else:
                print('  ' + line)
    print(f'   labels: {dict(labels)}; signs of hacking on well-known sites: {dict(signs) or "none"}')
    print(f'   library check: {dict(libs)}; sites loading a library with known flaws: {flawed} (info, not a false alarm)')
    if timings:
        print(f'   time: median {sorted(timings)[len(timings) // 2]:.0f}s, slowest {max(timings):.0f}s')

    print('2. our USOM copy')
    from services import usom
    from services.site_trust import threat_lists
    listed = usom._current()
    if not listed:
        failures += 1
        print('! the USOM copy is missing or older than a week')
    else:
        sample = random.Random(7).sample(sorted(listed['hosts']), min(20, len(listed['hosts'])))
        missed = [h for h in sample if threat_lists(['http://' + h + '/'])['usom'] != 'matched']
        print(f'   {len(sample) - len(missed)} of {len(sample)} listed addresses read as listed')
        if missed:
            failures += 1
            print(f'!  missed: {len(missed)}')
    print('PASS' if not failures else f'FAIL {failures}')


if __name__ == '__main__':
    main()
