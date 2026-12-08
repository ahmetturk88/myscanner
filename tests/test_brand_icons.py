"""url-evidence-v20: a copied bank or company page recognised by its icon."""
import io
import json
import os
import tempfile
import time
import unittest
from unittest.mock import patch

from PIL import Image, ImageDraw

from services import brand_icons
from services.report_i18n import translate_plain
from test_url_address_tricks import scan


def icon(shape='circle', size=64, colour=(200, 20, 20), fmt='PNG'):
    picture = Image.new('RGBA', (size, size), (255, 255, 255, 0))
    draw = ImageDraw.Draw(picture)
    unit = size / 64
    if shape == 'circle':
        draw.ellipse([8 * unit, 8 * unit, 56 * unit, 56 * unit], fill=colour)
        draw.rectangle([28 * unit, 4 * unit, 36 * unit, 60 * unit], fill=(255, 255, 255, 255))
    elif shape == 'bars':
        for left in (4, 24, 44):
            draw.rectangle([left * unit, (left / 2) * unit, (left + 14) * unit, 60 * unit], fill=colour)
    elif shape == 'plain':
        draw.rectangle([0, 0, size, size], fill=colour)
    out = io.BytesIO()
    picture.save(out, format=fmt)
    return out.getvalue()


class Response:
    def __init__(self, status, body, url=''):
        self.status_code, self.body, self.url = status, body, url

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def iter_content(self, size):
        for at in range(0, len(self.body), size):
            yield self.body[at:at + size]


class Session:
    def __init__(self, pages):
        self.pages, self.asked = pages, []
        self.headers = {}

    def get(self, url, **kwargs):
        self.asked.append(url)
        body = self.pages.get(url)
        return Response(200, body, url) if body is not None else Response(404, b'', url)


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.folder.name, 'brand-icons.json')
        self.env = patch.dict(os.environ, {'BRAND_ICONS_PATH': self.path})
        self.env.start()
        brand_icons._loaded.update(mtime=None, brands={})

    def tearDown(self):
        self.env.stop()
        self.folder.cleanup()
        brand_icons._loaded.update(mtime=None, brands={})

    def store(self, brands):
        with open(self.path, 'w') as out:
            json.dump({'updated': int(time.time()), 'brands': brands}, out)
        brand_icons._loaded.update(mtime=None, brands={})


class FingerprintTests(unittest.TestCase):
    def test_the_same_picture_resized_or_converted_keeps_its_fingerprint(self):
        big = brand_icons.fingerprint(icon(size=64))
        small = brand_icons.fingerprint(icon(size=32, fmt='ICO'))
        self.assertNotEqual(big['sha256'], small['sha256'])
        self.assertLessEqual(bin(big['dhash'] ^ small['dhash']).count('1'), brand_icons.NEAR)
        other = brand_icons.fingerprint(icon('bars'))
        self.assertGreater(bin(big['dhash'] ^ other['dhash']).count('1'), brand_icons.NEAR)

    def test_a_plain_or_unreadable_icon_counts_only_as_its_exact_file(self):
        self.assertIsNone(brand_icons.fingerprint(icon('plain'))['dhash'])
        svg = brand_icons.fingerprint(b'<svg xmlns="http://www.w3.org/2000/svg"></svg>')
        self.assertIsNone(svg['dhash'])
        self.assertEqual(len(svg['sha256']), 64)
        self.assertIsNone(brand_icons.fingerprint(b''))
        self.assertIsNone(brand_icons.fingerprint(b'x' * (brand_icons.MAX_ICON_BYTES + 1)))

    def test_icon_links_of_a_page(self):
        html = '<link rel="shortcut icon" href="/img/fav.png"><link rel="apple-touch-icon" href="https://cdn.x.com/t.png">' \
               '<link rel="stylesheet" href="/a.css"><link rel="icon" href="javascript:alert(1)">'
        self.assertEqual(brand_icons.icon_links(html, 'https://fake.top/login/'),
                         ['https://fake.top/img/fav.png', 'https://cdn.x.com/t.png', 'https://fake.top/favicon.ico'])

    def test_a_too_large_icon_is_not_read(self):
        session = Session({'https://fake.top/favicon.ico': b'x' * (brand_icons.MAX_ICON_BYTES + 10)})
        self.assertIsNone(brand_icons.fetch(session, 'https://fake.top/favicon.ico'))


class LearnAndMatchTests(StoreTest):
    def test_learns_each_brand_and_recognises_a_copy(self):
        homes = {'garanti': ['https://www.garantibbva.com.tr/'], 'ziraat': ['https://www.ziraatbank.com.tr/']}
        session = Session({
            'https://www.garantibbva.com.tr/': b'<link rel="icon" href="/fav.png">',
            'https://www.garantibbva.com.tr/fav.png': icon('circle', colour=(0, 120, 90)),
            'https://www.ziraatbank.com.tr/': b'<html></html>',
            'https://www.ziraatbank.com.tr/favicon.ico': icon('bars', fmt='ICO'),
        })
        with patch.object(brand_icons, 'BRAND_HOMES', homes):
            self.assertEqual(brand_icons.learn(session, pause=0), 2)
        self.assertTrue(brand_icons.fresh())
        copied = brand_icons.fingerprint(icon('circle', size=32, colour=(0, 120, 90), fmt='ICO'))
        self.assertEqual(brand_icons.match(copied), 'garanti')
        self.assertEqual(brand_icons.match(brand_icons.fingerprint(icon('bars', fmt='ICO'))), 'ziraat')
        self.assertIsNone(brand_icons.match(brand_icons.fingerprint(icon('plain'))))

    def test_a_picture_two_brands_share_proves_neither(self):
        homes = {'garanti': ['https://a.example/'], 'ziraat': ['https://b.example/']}
        session = Session({'https://a.example/favicon.ico': icon('circle'), 'https://b.example/favicon.ico': icon('circle', size=48)})
        with patch.object(brand_icons, 'BRAND_HOMES', homes):
            brand_icons.learn(session, pause=0)
        self.assertIsNone(brand_icons.match(brand_icons.fingerprint(icon('circle', size=32))))

    def test_nothing_learned_keeps_the_old_copy(self):
        self.store({'garanti': {'sha256': ['ab'], 'dhash': []}})
        with patch.object(brand_icons, 'BRAND_HOMES', {'garanti': ['https://a.example/']}):
            brand_icons.learn(Session({}), pause=0)  # nothing new: the old fingerprints are kept
        self.assertEqual(brand_icons.match({'sha256': 'ab', 'dhash': None}), 'garanti')
        os.remove(self.path)
        with patch.object(brand_icons, 'BRAND_HOMES', {'garanti': ['https://a.example/']}):
            with self.assertRaises(RuntimeError):
                brand_icons.learn(Session({}), pause=0)
        self.assertFalse(os.path.exists(self.path))

    def test_an_old_copy_is_not_used(self):
        self.store({'garanti': {'sha256': ['ab'], 'dhash': []}})
        old = time.time() - brand_icons.MAX_AGE - 3600
        os.utime(self.path, (old, old))
        self.assertIsNone(brand_icons.match({'sha256': 'ab', 'dhash': None}))

    def test_the_page_icon_is_read_with_the_scan_session(self):
        page = '<link rel="icon" href="data:image/png;base64,' + __import__('base64').b64encode(icon()).decode() + '">'
        found = brand_icons.page_icon(Session({}), page, 'https://fake.top/')
        self.assertEqual(found['host'], '')
        self.assertIsNotNone(found['dhash'])
        session = Session({'https://fake.top/favicon.ico': icon('bars')})
        self.assertEqual(brand_icons.page_icon(session, '', 'https://fake.top/x')['host'], 'fake.top')


def page(brand, host, login=False):
    return {'title': 'Giriş', 'content_risk_score': 0, 'status_code': 200, 'visible_text_length': 900, 'scam_signals': [],
            'has_password_field': login, 'icon': {'sha256': 'ab', 'dhash': 1, 'brand': brand, 'page_host': host}}


class AssessmentTests(unittest.TestCase):
    def test_a_bank_icon_on_a_site_that_is_not_the_bank(self):
        result, plain = scan('https://secure-online-24.com/', age=20, page=page('garanti', 'secure-online-24.com', login=True))
        self.assertEqual(result['verdict'], 'high_risk')
        self.assertIn('brand_look', [r['code'] for r in result['reasons']])
        self.assertIn('It copies Garanti BBVA’s look', str(plain))
        self.assertIn('Garanti BBVA görünümünü kopyalıyor', str(translate_plain(plain, 'tr')))
        result, _ = scan('https://secure-online-24.com/', age=20, page=page('garanti', 'secure-online-24.com'))
        self.assertEqual(result['verdict'], 'suspicious')

    def test_the_brand_own_site_or_an_old_site_is_not_flagged(self):
        for url, age, rank in (('https://www.garantibbva.com.tr/', 20, 0), ('https://blog.example.com/', 4000, 0),
                               ('https://shop.example.com/', 20, 900)):
            host = url.split('/')[2]
            result, _ = scan(url, age=age, rank=rank, page=page('garanti', host, login=True))
            self.assertNotIn('brand_look', [r['code'] for r in result['reasons']], url)

    def test_the_page_where_redirects_end_is_the_one_judged(self):
        result, _ = scan('https://bit.ly/abc', age=20, page=page('garanti', 'garantibbva.com.tr'))
        self.assertNotIn('brand_look', [r['code'] for r in result['reasons']])
        result, _ = scan('https://sites.example.com/', age=20, page=page('paypal', 'paypal.com.evil.top'))
        self.assertIn('brand_look', [r['code'] for r in result['reasons']])


class AnalyzerTests(StoreTest):
    def test_the_page_scan_records_the_icon_and_its_brand(self):
        from services.url_analyzer import URLDeepAnalyzer
        favicon = icon('bars', colour=(0, 60, 140))
        self.store({'ziraat': {'sha256': [brand_icons.fingerprint(favicon)['sha256']], 'dhash': []}})
        analyzer = URLDeepAnalyzer()
        analyzer.session = Session({'https://fake.top/favicon.ico': favicon})
        result = analyzer.analyze_page_content('https://fake.top/login', html='<html><title>Giriş</title></html>')
        self.assertEqual(result['icon']['brand'], 'ziraat')
        self.assertEqual(result['icon']['page_host'], 'fake.top')
        analyzer.session = Session({})
        self.assertNotIn('icon', analyzer.analyze_page_content('https://fake.top/login', html='<html></html>'))


if __name__ == '__main__':
    unittest.main()
