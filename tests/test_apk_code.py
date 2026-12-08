"""file-evidence-v7: what an Android app's own code shows, read and never run."""
import io
import struct
import unittest
import zipfile
from unittest.mock import patch

from services import apk_code
from services import format_inspectors as fi
from services.report_i18n import translate_plain

ACCESSIBILITY = 'android.permission.BIND_ACCESSIBILITY_SERVICE'


def axml(elements):
    """Binary XML for [(tag, [(attribute, value), ...]), ...]."""
    strings = []
    for tag, attributes in elements:
        for text in [tag] + [x for pair in attributes for x in pair]:
            if text not in strings:
                strings.append(text)
    index = {s: i for i, s in enumerate(strings)}
    body = b''.join(struct.pack('<H', len(s)) + s.encode('utf-16-le') + b'\0\0' for s in strings)
    offsets, at = [], 0
    for s in strings:
        offsets.append(at)
        at += 2 + len(s) * 2 + 2
    body += b'\0' * (-len(body) % 4)
    header = 28 + 4 * len(strings)
    pool = struct.pack('<HHIIIIII', 0x0001, 28, header + len(body), len(strings), 0, 0, header, 0)
    pool += b''.join(struct.pack('<I', o) for o in offsets) + body
    chunks = b''
    for tag, attributes in elements:
        attrs = b''.join(struct.pack('<IIIHBBI', 0xFFFFFFFF, index[n], index[v], 8, 0, 3, index[v]) for n, v in attributes)
        chunks += struct.pack('<HHIIIIIHHHHHH', 0x0102, 16, 36 + len(attrs), 1, 0xFFFFFFFF, 0xFFFFFFFF, index[tag], 20, 20,
                              len(attributes), 0, 0, 0) + attrs
    document = pool + chunks
    return struct.pack('<HHI', 0x0003, 8, 8 + len(document)) + document


def dex(strings):
    """A dex file with only a header and a string pool."""
    data_at = 0x70 + 4 * len(strings)
    offsets, data = [], b''
    for text in strings:
        offsets.append(data_at + len(data))
        raw = text.encode('utf-8')
        size, uleb = len(text), b''
        while True:
            byte = size & 0x7F
            size >>= 7
            uleb += bytes([byte | (0x80 if size else 0)])
            if not size:
                break
        data += uleb + raw + b'\0'
    header = bytearray(0x70)
    header[0:8] = b'dex\n035\0'
    struct.pack_into('<II', header, 0x38, len(strings), 0x70)
    return bytes(header) + b''.join(struct.pack('<I', o) for o in offsets) + data


def app(package, permissions=(), launcher=True, strings=(), files=()):
    elements = [('manifest', [('package', package)])] + [('uses-permission', [('name', p)]) for p in permissions]
    if launcher:
        elements += [('activity', [('name', '.Main')]), ('category', [('name', 'android.intent.category.LAUNCHER')])]
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w') as archive:
        archive.writestr('AndroidManifest.xml', axml(elements))
        archive.writestr('classes.dex', dex(list(strings)))
        for name in files:
            archive.writestr(name, b'\x7fELF')
    return stream.getvalue()


def inspect(data, name='app.apk'):
    return fi.inspect(data, name, {'actual_type': 'zip'})


class CodeTests(unittest.TestCase):
    def test_strings_urls_bot_and_watched_banks(self):
        code = {'strings': ['https://panel-x.top/gate.php', 'http://schemas.android.com/apk/res/android',
                            'https://api.telegram.org/bot123:abc/sendMessage', 'com.garanti.cepsubesi', 'com.pozitron.iscep',
                            'Ldalvik/system/DexClassLoader;', 'dispatchGesture', 'performGlobalAction', 'createFromPdu'],
                'names': ['lib/arm64-v8a/libjiagu_a64.so', 'lib/arm64-v8a/libexecutor.so']}
        found = apk_code.indicators(code, 'com.kargo.takip')
        self.assertEqual(found['urls'], ['https://panel-x.top/gate.php', 'https://api.telegram.org/bot123:abc/sendMessage'])
        self.assertTrue(found['telegram'])
        self.assertEqual(found['targets'], ['com.garanti.cepsubesi', 'com.pozitron.iscep'])
        self.assertEqual(found['packers'], ['Jiagu'])
        self.assertTrue(found['loads_code'] and found['controls_screen'] and found['reads_sms_code'])
        self.assertEqual(apk_code.indicators(code, 'com.garanti.cepsubesi')['targets'], ['com.pozitron.iscep'])

    def test_dex_string_pool_is_read(self):
        self.assertEqual(apk_code.dex_strings(dex(['hello', 'çay', 'https://a.example/x'])), ['hello', 'çay', 'https://a.example/x'])
        self.assertEqual(apk_code.dex_strings(b'not a dex'), [])
        broken = bytearray(dex(['hello']))
        struct.pack_into('<II', broken, 0x38, 1000, 0x70)
        self.assertEqual(apk_code.dex_strings(bytes(broken)), [])

    def test_a_huge_dex_is_not_read(self):
        with patch.object(apk_code, 'MAX_DEX_BYTES', 50):
            archive = zipfile.ZipFile(io.BytesIO(app('org.example', strings=['x' * 100])))
            self.assertTrue(apk_code.read(archive)['too_large'])

    def test_official_packages(self):
        self.assertTrue(apk_code.official('Garanti BBVA', 'com.garanti.cepsubesi'))
        self.assertFalse(apk_code.official('Garanti BBVA', 'com.garanti.guncelleme'))
        self.assertIsNone(apk_code.official('PTT Kargo', 'com.ptt.kargo'))


class InspectTests(unittest.TestCase):
    def test_banking_trojan_is_high_risk(self):
        data = app('com.kargo.takip', [ACCESSIBILITY, 'android.permission.RECEIVE_SMS'], launcher=False,
                   strings=['com.garanti.cepsubesi', 'com.akbank.android.apps.akbank_direkt', 'com.ykb.android',
                            'https://api.telegram.org/bot1:x/sendMessage'])
        result = inspect(data, 'Kargo.apk')
        self.assertTrue(result['raises_risk'])
        titles = [f['title'] for f in result['findings']]
        for title in ('It sends data to a Telegram bot', 'It watches for bank apps', 'The app asks for risky permissions', 'It hides its icon'):
            self.assertIn(title, titles)
        self.assertEqual(result['row'], {'name': 'App permissions', 'state': 'bad', 'result': 'Banking malware signs'})
        self.assertEqual(result['facts']['watched_apps'], ['com.akbank.android.apps.akbank_direkt', 'com.garanti.cepsubesi', 'com.ykb.android'])

    def test_ordinary_apps_stay_calm(self):
        # A normal app: launcher icon, ordinary permissions, its own and library addresses.
        result = inspect(app('org.example.notes', ['android.permission.INTERNET'],
                             strings=['https://api.example-notes.app/v1', 'https://www.googleapis.com/auth', 'Ldalvik/system/DexClassLoader;']))
        self.assertFalse(result['raises_review'])
        self.assertFalse(result['raises_risk'])
        self.assertEqual([f['title'] for f in result['findings']], ['It is an Android app'])
        self.assertEqual(result['urls'], ['https://api.example-notes.app/v1'])
        # An accessibility helper with an icon and nothing else: review, not high risk.
        helper = inspect(app('org.example.reader', [ACCESSIBILITY]))
        self.assertTrue(helper['raises_review'])
        self.assertFalse(helper['raises_risk'])
        self.assertNotIn('It hides its icon', [f['title'] for f in helper['findings']])
        # A bank's own app naming another bank (a payment partner) is not a watch list.
        own = inspect(app('com.garanti.cepsubesi', ['android.permission.INTERNET'], strings=['com.pozitron.iscep']), 'Garanti.apk')
        self.assertFalse(own['raises_risk'])
        self.assertEqual(own['findings'][0]['title'], 'It carries the official Garanti BBVA app’s name')

    def test_a_fake_brand_with_a_bot_is_high_risk_even_without_permissions(self):
        result = inspect(app('com.ziraat.guncelle', ['android.permission.INTERNET'], strings=['https://t.me/ziraatyardimbot']), 'Ziraat.apk')
        self.assertTrue(result['raises_risk'])
        self.assertEqual(result['findings'][0]['title'], 'It sends data to a Telegram bot')
        self.assertIn('A fake Ziraat Bankası app', [f['title'] for f in result['findings']])

    def test_packer_is_noted(self):
        result = inspect(app('org.example.game', ['android.permission.INTERNET'], files=['lib/armeabi-v7a/libjiagu.so']))
        self.assertIn(('info', 'Its code is packed'), [(f['level'], f['title']) for f in result['findings']])
        self.assertEqual(result['facts']['packers'], ['Jiagu'])
        self.assertFalse(result['raises_review'])

    def test_a_broken_dex_keeps_the_manifest_findings(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w') as archive:
            archive.writestr('AndroidManifest.xml', axml([('manifest', [('package', 'com.edevlet.x')]),
                                                          ('uses-permission', [('name', ACCESSIBILITY)])]))
            archive.writestr('classes.dex', b'dex\n035\0' + b'\xff' * 200)
        result = inspect(stream.getvalue(), 'e-Devlet.apk')
        self.assertTrue(result['raises_risk'])  # fake e-Devlet package + accessibility
        self.assertFalse(result['facts']['code_read'])


class ReportTests(unittest.TestCase):
    def analyze(self, data, name, usom=None):
        from services.file_deep_analyzer import FileDeepAnalyzer
        from services.file_report_view import plain_file_report
        clean = {'status': 'not_found', 'is_malicious': False, 'sources': []}
        with patch.object(FileDeepAnalyzer, 'check_hash_reputation', return_value=clean), \
                patch('services.clamav_client.scan_bytes', return_value={'status': 'clean'}), \
                patch('services.web_risk.check_web_risk', return_value={'status': 'not_found', 'threat_types': []}), \
                patch('services.usom.check', side_effect=lambda url: {'status': 'matched' if usom and usom in url else 'not_found'}), \
                patch('services.urlhaus_feed.check', return_value={'status': 'not_found'}):
            report = FileDeepAnalyzer().comprehensive_analysis(data, name)
        return report, plain_file_report(report)

    def test_a_server_on_usom_makes_the_app_malicious(self):
        data = app('org.example.flashlight', ['android.permission.INTERNET'], strings=['https://c2-panel.example/api/gate'])
        report, plain = self.analyze(data, 'flashlight.apk', usom='c2-panel.example')
        self.assertEqual(report['verdict'], 'malicious')
        self.assertEqual(report['link_check']['listed'][0], {'host': 'c2-panel.example', 'threat_types': ['LISTED'], 'source': 'usom'})
        self.assertEqual(plain['reasons'][0]['title'], 'The app talks to a known harmful server')
        self.assertIn('USOM', plain['reasons'][0]['detail'])
        turkish = translate_plain(plain, 'tr')
        self.assertEqual(turkish['reasons'][0]['title'], 'Uygulama bilinen zararlı bir sunucuyla iletişim kuruyor')
        self.assertIn('Yükleme', turkish['summary'])
        report, _ = self.analyze(data, 'flashlight.apk')
        self.assertEqual(report['verdict'], 'not_found')

    def test_banking_trojan_report(self):
        data = app('com.kargo.takip', [ACCESSIBILITY], strings=['com.garanti.cepsubesi', 'com.ykb.android'])
        report, plain = self.analyze(data, 'Kargo Takip.apk')
        self.assertEqual(report['verdict'], 'high_risk')
        self.assertEqual(plain['tone'], 'danger')
        self.assertEqual(plain['reasons'][0]['title'], 'It watches for bank apps')
        turkish = translate_plain(plain, 'tr')
        self.assertEqual(turkish['reasons'][0]['title'], 'Banka uygulamalarını gözlüyor')
        self.assertIn('2 banka', turkish['reasons'][0]['detail'])


if __name__ == '__main__':
    unittest.main()
