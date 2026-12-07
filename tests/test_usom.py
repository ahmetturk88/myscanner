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

    def test_refresh_replaces_the_copy_only_with_a_real_list(self):
        class Reply:
            def __init__(self, body): self.body = body
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def raise_for_status(self): pass
            def iter_content(self, size): yield self.body.encode()

        class Session:
            def __init__(self, body): self.body = body
            def get(self, *a, **k): return Reply(self.body)
        with self.assertRaises(ValueError):
            usom.refresh(Session('<html>maintenance</html>'))
        self.assertIn('garanti-giris.example', self.path.read_text())  # the good copy stays
        self.assertGreater(usom.refresh(Session(LIST + '\nnew-scam.example')), 100)
        self.assertEqual(self.status('https://new-scam.example/'), 'matched')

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
