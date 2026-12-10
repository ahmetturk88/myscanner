"""Totals from the three checks that run in shadow mode, for deciding whether any may count.

The AI judge for links, the malicious page memory and the YARA Forge rules record what they
would have said without changing any result. This prints only totals: no address, file name,
hash or account, so the output can be shared.
    dc exec -T web python scripts/shadow_report.py [days]
"""
import json
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

FLAGGED = ('malicious', 'high_risk', 'suspicious')


def share(part, whole):
    return f'{part} of {whole} ({round(100 * part / whole)}%)' if whole else f'{part} of 0'


def judge(rows):
    from services.url_judge import agrees, percent
    print(f'AI judge for links (sampling {percent()}% of link scans)')
    if not rows:
        print('  no judgements yet\n')
        return
    print('  agrees with the scanner:', share(sum(agrees(r.scanner_verdict, r.ai_verdict) for r in rows), len(rows)))
    print('  scanner verdict -> AI verdict:')
    for (scanner, ai), count in Counter((r.scanner_verdict, r.ai_verdict) for r in rows).most_common():
        print(f'    {scanner:<11} -> {ai:<10} {count}')
    missed = [r for r in rows if r.scanner_verdict not in FLAGGED and r.ai_verdict in ('malicious', 'suspicious')]
    over = [r for r in rows if r.scanner_verdict in FLAGGED and r.ai_verdict == 'harmless']
    print('  AI warns where the scanner did not:', len(missed), dict(Counter(r.kind for r in missed).most_common(5)))
    print('  AI clears what the scanner flagged:', len(over), dict(Counter(r.kind for r in over).most_common(5)))
    print('  providers:', dict(Counter(r.provider or '-' for r in rows)), '\n')


def memory(matches, since):
    from models import PageMemory
    print('Malicious page memory')
    print('  pages remembered:', PageMemory.query.filter(PageMemory.retired.is_(None)).count(),
          '| learned in period:', PageMemory.query.filter(PageMemory.created_at >= since).count(),
          '| retired (seen on long-established sites):', PageMemory.query.filter(PageMemory.retired.isnot(None)).count())
    print('  remembered by source:', dict(Counter(m.source for m in PageMemory.query.with_entities(PageMemory.source)).most_common()))
    print('  scans that matched a remembered page:', len(matches))
    if matches:
        print('  their scanner verdicts:', dict(Counter(m.scanner_verdict for m in matches).most_common()))
        print('  matched by:', dict(Counter(m.how for m in matches).most_common()))
        quiet = [m for m in matches if m.scanner_verdict not in FLAGGED]
        print('  matches the scanner did not flag:', share(len(quiet), len(matches)),
              '| text distance of those:', dict(sorted(Counter(m.distance for m in quiet).items())))
    print()


def yara(hits):
    from services.yara_forge import info_path
    print('YARA Forge rules')
    try:
        info = json.loads(info_path().read_text(encoding='utf-8'))
    except (OSError, ValueError):
        info = {}
    print('  rule package:', info.get('rules'), 'rules from', len(info.get('repositories') or []), 'repositories')
    print('  files matched:', len(hits))
    if not hits:
        print()
        return
    print('  their scanner verdicts:', dict(Counter(h.scanner_verdict for h in hits).most_common()))
    print('  matched files by type:', dict(Counter(h.file_type or '-' for h in hits).most_common(8)))
    rules = Counter()
    quiet = Counter()
    for hit in hits:
        try:
            found = json.loads(hit.rules)
        except ValueError:
            found = []
        for name in {item.get('rule') for item in found if isinstance(item, dict) and item.get('rule')}:
            rules[name] += 1
            quiet[name] += hit.scanner_verdict in ('not_found', 'unknown')
    print('  rules that matched most (files, of which the scanner found nothing else):')
    for name, count in rules.most_common(15):
        print(f'    {str(name)[:60]:<60} {count:>4}  {quiet[name]:>4}')
    print()


def main():
    days = int(sys.argv[1]) if len(sys.argv) > 1 else 30
    from datetime import datetime, timedelta, timezone
    if os.getenv('VPS_STACK') == '1':
        # In the server's containers the database login and session key are mounted secrets, read the
        # same way the web service reads them; nothing secret is printed.
        from scripts.vps_runtime import configure
        configure('web')
    from app import app
    from models import PageMemoryMatch, Scan, UrlJudgement, YaraHit
    with app.app_context():
        since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)
        print(f'Last {days} days · {Scan.query.filter(Scan.date_posted >= since).count()} scans of all kinds\n')
        judge(UrlJudgement.query.filter(UrlJudgement.created_at >= since).all())
        memory(PageMemoryMatch.query.filter(PageMemoryMatch.created_at >= since).all(), since)
        yara(YaraHit.query.filter(YaraHit.created_at >= since).all())
    return 0


if __name__ == '__main__':
    sys.exit(main())
