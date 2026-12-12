"""Our copy of URLhaus's list: exact links only, the key never leaks, a broken download keeps the good copy, and the
copy covers for a URLhaus API that does not answer."""
import io
import os
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock, patch

from services import urlhaus_feed

HEADER = ('################################################################\n'
          '# abuse.ch URLhaus Database Dump (CSV)\n'
          '# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n')
LINKS = ['http://evil.example/bin.sh', 'https://drop.example:8443/a/b.exe?x=1', 'http://198.51.100.7:50991/i',
         'http://Shared.Host.example/user1/payload.zip'] + [f'http://filler{i}.example/m' for i in range(1200)]
HOSTS = {u.split('//', 1)[1].split('/', 1)[0].split(':', 1)[0].lower() for u in LINKS}  # each host is kept too


def dump(links=LINKS, name='csv.txt', extra=None):
    rows = ''.join(f'"{i}","2026-12-08 09:00:00","{u}","online","","malware_download","elf","https://urlhaus.abuse.ch/url/{i}/","x"\n'
                   for i, u in enumerate(links))
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, HEADER + rows)
        if extra:
            archive.writestr(extra, 'x')
    return buffer.getvalue()


class Reply:
    def __init__(self, body, status=200): self.body, self.status_code = body, status
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def iter_content(self, size): yield self.body


class Session:
    def __init__(self, body=None, status=200, error=None):
        self.body, self.status, self.error, self.urls = body, status, error, []

    def get(self, url, **k):
        self.urls.append(url)
        if self.error:
            raise self.error
        return Reply(self.body, self.status)


class UrlhausFeedTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name) / 'urlhaus-feed.bin'
        env = patch.dict(os.environ, {'URLHAUS_FEED_PATH': str(self.path), 'URLHAUS_AUTH_KEY': 'k3yS3cret',
                                      'URLHAUS_AUTH_KEY_FILE': '', 'MYSCANNER_DISABLED_SOURCES': ''})
        env.start()
        self.addCleanup(env.stop)
        urlhaus_feed._loaded.update(mtime=None)

    def status(self, url):
        return urlhaus_feed.check(url)['status']

    def test_only_the_same_link_matches_whatever_its_scheme(self):
        self.assertEqual(urlhaus_feed.refresh(Session(dump()), 'full'), {'kind': 'full', 'entries': len(LINKS) + len(HOSTS)})
        self.assertEqual(self.status('http://evil.example/bin.sh'), 'matched')
        self.assertEqual(self.status('https://EVIL.example/bin.sh#top'), 'matched')
        self.assertEqual(self.status('http://drop.example:8443/a/b.exe?x=1'), 'matched')
        self.assertEqual(self.status('http://198.51.100.7:50991/i'), 'matched')
        self.assertEqual(self.status('http://shared.host.example/user1/payload.zip'), 'matched')
        for clean in ('http://evil.example/', 'http://evil.example/bin.sh?y=2', 'http://drop.example/a/b.exe?x=1',
                      'http://shared.host.example/user2/', 'https://example.com/'):
            self.assertEqual(self.status(clean), 'not_found', clean)

    def test_the_key_is_never_in_an_error_and_a_bad_download_keeps_the_good_copy(self):
        import requests
        urlhaus_feed.refresh(Session(dump()), 'full')
        for session in (Session(error=requests.ConnectionError('https://urlhaus-api.abuse.ch/v2/files/exports/k3yS3cret/full.csv.zip')),
                        Session(b'{"status":404}', status=404), Session(b'<html>'), Session(dump(LINKS[:10])),
                        Session(dump(extra='readme.txt'))):
            with self.assertRaises(urlhaus_feed.FeedError) as caught:
                urlhaus_feed.refresh(session, 'full')
            self.assertNotIn('k3yS3cret', str(caught.exception))
            self.assertIsNone(caught.exception.__cause__)
        self.assertEqual(self.status('http://evil.example/bin.sh'), 'matched')  # the good copy stays
        with patch.dict(os.environ, {'URLHAUS_AUTH_KEY': ''}):
            with self.assertRaises(urlhaus_feed.FeedError):
                urlhaus_feed.refresh(Session(dump()), 'full')

    def test_a_stale_missing_or_switched_off_copy_is_unavailable(self):
        urlhaus_feed.refresh(Session(dump()), 'full')
        with patch.dict(os.environ, {'MYSCANNER_DISABLED_SOURCES': 'urlhaus'}):
            self.assertEqual(self.status('http://evil.example/bin.sh'), 'unavailable')
        old = time.time() - 31 * 3600
        os.utime(self.path, (old, old))
        self.assertEqual(self.status('http://evil.example/bin.sh'), 'unavailable')
        self.path.unlink()
        self.assertEqual(self.status('http://evil.example/bin.sh'), 'unavailable')

    def test_the_scan_uses_the_copy_first_and_when_the_api_does_not_answer(self):
        import requests
        from services.url_analyzer import URLDeepAnalyzer
        urlhaus_feed.refresh(Session(dump()), 'full')
        analyzer = URLDeepAnalyzer.__new__(URLDeepAnalyzer)
        analyzer.session, analyzer.URLHAUS_RETRY_PAUSE = Mock(), 0
        listed = analyzer.check_urlhaus('http://evil.example/bin.sh')
        self.assertEqual((listed['coverage_status'], listed['is_malicious']), ('matched', True))
        analyzer.session.post.assert_not_called()  # a listed link is never sent to URLhaus
        analyzer.session.post.side_effect = requests.Timeout('slow')
        clean = analyzer.check_urlhaus('https://www.turkiye.gov.tr/')
        self.assertEqual((clean['coverage_status'], clean['coverage_reason']), ('not_found', None))
        self.path.unlink()
        missing = analyzer.check_urlhaus('https://www.turkiye.gov.tr/')
        self.assertEqual((missing['coverage_status'], missing['coverage_reason']), ('unavailable', 'connection_or_response_error'))


    def test_one_full_download_a_day_and_recent_links_in_between_never_retried_early(self):
        full = Session(dump())
        self.assertEqual(urlhaus_feed.due(), 'full')
        self.assertEqual(urlhaus_feed.refresh(full)['kind'], 'full')
        self.assertTrue(full.urls[0].endswith('/full.csv.zip'))
        self.assertEqual(urlhaus_feed.refresh(full), {'skipped': 'up_to_date'})  # a restart right after does nothing
        self.assertEqual(len(full.urls), 1)
        later = time.time() + 7 * 3600
        self.assertEqual(urlhaus_feed.due(later), 'recent')
        rows = ''.join(f'"{i}","2026-12-08","http://new{i}.example/x","online","","malware_download","","",""\n' for i in range(150))
        recent = Session((HEADER + rows).encode())
        with patch('services.urlhaus_feed.time.time', return_value=later):
            out = urlhaus_feed.refresh(recent)
        self.assertEqual(out, {'kind': 'recent', 'entries': len(LINKS) + len(HOSTS) + 300})  # merged; each link and its host
        self.assertTrue(recent.urls[0].endswith('/recent.csv'))
        self.assertEqual(self.status('http://new3.example/x'), 'matched')
        self.assertEqual(self.status('http://evil.example/bin.sh'), 'matched')
        self.assertEqual(urlhaus_feed.due(later + 60), None)

    def test_a_host_that_served_malware_links(self):
        urlhaus_feed.refresh(Session(dump()), 'full')
        # .example is reserved for examples (urlhaus-host-v1): a match there is 'shared'; any other host is 'matched'.
        self.assertEqual(urlhaus_feed.check_host('evil.example')['status'], 'shared')
        with patch('services.urlhaus_feed.shared_host', return_value=False):
            self.assertEqual(urlhaus_feed.check_host('evil.example')['status'], 'matched')
            self.assertEqual(urlhaus_feed.check_host('EVIL.example.')['status'], 'matched')
        self.assertEqual(urlhaus_feed.check_host('example')['status'], 'not_found')
        self.assertEqual(urlhaus_feed.check_host('other.example')['status'], 'not_found')
        self.assertEqual(self.status('http://evil.example'), 'not_found')  # a host key never matches as a link

    def test_a_refused_full_download_waits_and_recent_links_fill_in(self):
        with self.assertRaises(urlhaus_feed.FeedError):
            urlhaus_feed.refresh(Session(b'{"status":429}', status=429))  # the daily limit
        self.assertIsNone(urlhaus_feed.due())  # not asked again at once, whatever restarts
        later = time.time() + 7 * 3600
        self.assertEqual(urlhaus_feed.due(later), 'full')
        rows = ''.join(f'"{i}","2026-12-08","http://new{i}.example/x","online","","malware_download","","",""\n' for i in range(150))
        with patch('services.urlhaus_feed.time.time', return_value=time.time()):
            self.assertEqual(urlhaus_feed.refresh(Session((HEADER + rows).encode()), 'recent')['entries'], 300)
        self.assertEqual(self.status('http://new3.example/x'), 'matched')


if __name__ == '__main__':
    unittest.main()
