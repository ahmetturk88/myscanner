"""USOM (TR-CERT) list of harmful addresses: parsing, matching that never reaches too far, and the verdict."""
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from services import usom

LIST = '\n'.join(['garanti-giris.example', 'www.ptt-odeme.example', 'someone.github.io', 'sites.example-host.com/evil/page',
                  '# comment', 'http://kargo-takip.example/odeme'] + [f'filler{i}.example' for i in range(120)])


class UsomTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name) / 'usom-list.txt'
        self.path.write_text(LIST, encoding='utf-8')
        env = patch.dict(os.environ, {'USOM_LIST_PATH': str(self.path)})
        env.start()
        self.addCleanup(env.stop)
        usom._loaded.update(mtime=None)

    def status(self, url):
        return usom.check(url)['status']

    def test_hosts_sites_and_paths_match_only_what_was_listed(self):
        self.assertEqual(self.status('https://garanti-giris.example/login'), 'matched')
        self.assertEqual(self.status('https://www.garanti-giris.example/'), 'matched')
        self.assertEqual(self.status('https://secure.garanti-giris.example/x'), 'matched')  # a subdomain of a listed site
        self.assertEqual(self.status('https://ptt-odeme.example'), 'matched')  # 'www.' dropped on both sides
        self.assertEqual(self.status('https://someone.github.io/a'), 'matched')
        self.assertEqual(self.status('https://github.io/'), 'not_found')  # never the shared host itself
        self.assertEqual(self.status('https://other.github.io/'), 'not_found')
        self.assertEqual(self.status('https://sites.example-host.com/evil/page/2'), 'matched')
        self.assertEqual(self.status('https://sites.example-host.com/good'), 'not_found')
        self.assertEqual(self.status('https://kargo-takip.example/odeme?x=1'), 'matched')
        self.assertEqual(self.status('https://kargo-takip.example/'), 'not_found')
        self.assertEqual(self.status('https://example.com/'), 'not_found')

    def test_a_missing_stale_or_switched_off_list_is_unavailable(self):
        old = time.time() - 8 * 86400
        os.utime(self.path, (old, old))
        self.assertEqual(self.status('https://garanti-giris.example/'), 'unavailable')
        self.path.unlink()
        self.assertEqual(self.status('https://garanti-giris.example/'), 'unavailable')
        self.path.write_text(LIST, encoding='utf-8')
        with patch.dict(os.environ, {'MYSCANNER_DISABLED_SOURCES': 'usom'}):
            self.assertEqual(self.status('https://garanti-giris.example/'), 'unavailable')

    def test_refresh_reads_every_page_of_the_api_and_keeps_a_good_copy(self):
        import json

        class Reply:
            def __init__(self, body): self.body = body
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def raise_for_status(self): pass
            def iter_content(self, size): yield self.body.encode()

        def api(entries, per_page, one_based=True):
            """A fake of the API: pages asked for from 1 (or 0), answered numbered from 0."""
            pages = -(-len(entries) // per_page)
            asked = []

            class Session:
                def get(self, url, params=None, **k):
                    number = params.get('page')
                    asked.append(number)
                    index = 0 if number is None else max(int(number) - (1 if one_based else 0), 0)
                    chunk = entries[index * per_page:(index + 1) * per_page]
                    models = [{'id': i, 'url': u, 'type': 'domain', 'desc': 'PH'} for i, u in enumerate(chunk)]
                    return Reply(json.dumps({'totalCount': len(entries), 'count': len(models), 'models': models,
                                             'page': index, 'pageCount': pages}))
            return Session(), asked

        class Html:
            def get(self, *a, **k): return Reply('<!DOCTYPE html><title>Swagger</title>')
        with self.assertRaises(ValueError):
            usom.refresh(Html(), pause=0)
        self.assertIn('garanti-giris.example', self.path.read_text())  # the good copy stays
        entries = LIST.splitlines() + ['new-scam.example', 'http://evil.example/odeme', '203.0.113.9']
        for one_based in (True, False):
            session, asked = api(entries, 50, one_based)
            self.assertGreater(usom.refresh(session, pause=0), 100)
            self.assertLessEqual(len(asked), 5)
            self.assertEqual(self.status('https://new-scam.example/'), 'matched')  # on the last page
            self.assertEqual(self.status('https://garanti-giris.example/'), 'matched')  # on the first page
            self.assertEqual(self.status('http://evil.example/odeme/x'), 'matched')
            self.assertEqual(self.status('http://203.0.113.9/'), 'matched')
            self.path.write_text('x.example', encoding='utf-8')
            usom._loaded.update(mtime=None)

    def test_a_usom_match_is_a_confirmed_threat_in_the_report(self):
        from services.url_assessment import assess_url
        from services.url_report_view import plain_report
        from services.report_i18n import translate_plain
        from test_url_redirect_destination import evidence
        local, deep = evidence('https://garanti-giris.example/login', age=40, rank=0)
        deep['osint']['usom'] = {'status': 'matched', 'entry': 'garanti-giris.example'}
        result = assess_url(local, deep)
        self.assertEqual(result['verdict'], 'malicious')
        self.assertIn('usom_listed', [r['code'] for r in result['reasons']])
        plain = plain_report(result, local, deep, local['url'])
        self.assertEqual(plain['tone'], 'danger')
        self.assertIn('On Türkiye’s official list of harmful sites', [r['title'] for r in plain['reasons']])
        self.assertIn("Türkiye'nin resmi zararlı siteler listesinde", [r['title'] for r in translate_plain(plain, 'tr')['reasons']])


if __name__ == '__main__':
    unittest.main()
