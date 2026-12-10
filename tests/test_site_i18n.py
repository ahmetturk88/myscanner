"""Website language: Turkish pages and report summaries, chosen by link, cookie or browser."""
import json
import re
import unittest

from flask import Flask, jsonify

from services import site_i18n


def make_app():
    app = Flask(__name__)
    app.after_request(site_i18n.localise_response)

    @app.route('/page')
    def page():
        return ('<!doctype html><html lang="en"><head><title>MyScanner — About</title>'
                '<meta name="description" content="Check links, files, emails and domains, and see exactly what was found and what is still unknown.">'
                '<script>var label = "Sign in";</script></head><body>'
                '<a href="/login">Sign in</a> <input placeholder="Your password"> <p>  Ahmed  </p>'
                '<span>Profile &amp; allowance</span><b>0 scans</b><i>22 Oct 2026</i></body></html>')

    @app.route('/api/report')
    def report():
        return jsonify(result={'plain': {'headline': 'No warning signs found', 'label': 'LOOKS SAFE', 'reasons': []}, 'raw': 'Sign in'})
    return app


class SiteLanguageTests(unittest.TestCase):
    def setUp(self):
        self.client = make_app().test_client()

    def test_english_by_default_and_unchanged(self):
        response = self.client.get('/page')
        self.assertIn('<a href="/login">Sign in</a>', response.get_data(as_text=True))
        self.assertIn('Cookie', response.headers['Vary'])
        self.assertNotIn('lang=', response.headers.get('Set-Cookie', ''))

    def test_link_translates_text_attributes_and_remembers_the_choice(self):
        response = self.client.get('/page?lang=tr')
        body = response.get_data(as_text=True)
        self.assertIn('<html lang="tr"', body)
        self.assertIn('<a href="/login">Giriş yap</a>', body)
        self.assertIn('placeholder="Şifren"', body)
        self.assertIn('<title>MyScanner — Hakkımızda</title>', body)
        self.assertIn('content="Bağlantıları, dosyaları', body)
        self.assertIn('Profil ve kullanım hakkı', body)
        self.assertIn('<b>0 tarama</b>', body)
        self.assertIn('<i>22 Eki 2026</i>', body)
        self.assertIn('var label = "Sign in";', body)       # scripts are never touched
        self.assertIn('<p>  Ahmed  </p>', body)              # untranslated text stays as it was
        self.assertIn('lang=tr', response.headers['Set-Cookie'])
        # The cookie carries the choice to the next page.
        self.assertIn('Giriş yap', self.client.get('/page').get_data(as_text=True))
        self.assertIn('Sign in</a>', self.client.get('/page?lang=en').get_data(as_text=True))

    def test_turkish_browser_gets_turkish(self):
        body = self.client.get('/page', headers={'Accept-Language': 'tr-TR,tr;q=0.9,en;q=0.8'}).get_data(as_text=True)
        self.assertIn('Giriş yap', body)

    def test_arabic_is_right_to_left_and_picked_from_the_browser(self):
        body = self.client.get('/page?lang=ar').get_data(as_text=True)
        self.assertIn('<html lang="ar" dir="rtl"', body)
        self.assertIn('<a href="/login">تسجيل الدخول</a>', body)
        self.assertIn('var label = "Sign in";', body)
        self.assertIn('ar', site_i18n.PUBLIC_LANGUAGES)
        fresh = make_app().test_client()
        self.assertIn('تسجيل الدخول</a>', fresh.get('/page', headers={'Accept-Language': 'ar-SA,ar;q=0.9'}).get_data(as_text=True))

    def test_report_summaries_in_json_are_translated_and_other_fields_kept(self):
        data = json.loads(self.client.get('/api/report?lang=tr').get_data(as_text=True))
        self.assertNotEqual(data['result']['plain']['headline'], 'No warning signs found')
        self.assertEqual(data['result']['raw'], 'Sign in')


class RealPagesTests(unittest.TestCase):
    def test_public_pages_render_in_turkish(self):
        import test_task_ownership  # noqa: F401  (sets up the test database)
        from app import app
        client = app.test_client()
        for path, phrase in (('/?lang=tr', 'Tıklamadan önce.'), ('/about?lang=tr', 'Yayında ve hızla ilerliyor.'),
                             ('/login?lang=tr', "MyScanner'a giriş yap"), ('/register?lang=tr', 'Bir dakikada incelemeye başla')):
            with self.subTest(path=path):
                response = client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertIn(phrase, response.get_data(as_text=True))
                self.assertIn('hreflang="tr"', response.get_data(as_text=True))

    def test_turkish_legal_pages_are_the_kvkk_versions(self):
        import test_task_ownership  # noqa: F401  (sets up the test database)
        from app import app
        client = app.test_client()
        privacy = client.get('/privacy?lang=tr').get_data(as_text=True)
        self.assertIn('KVKK Aydınlatma Metni', privacy)
        self.assertIn("KVKK'nın 11. maddesi", privacy)
        self.assertIn('Veri sorumlusu', privacy)
        self.assertIn('Kişisel Verileri Koruma Kurulu', privacy)
        self.assertIn('6502 sayılı', client.get('/terms?lang=tr').get_data(as_text=True))
        english = client.get('/privacy?lang=en').get_data(as_text=True)
        self.assertIn('Your data, <em>explained plainly.</em>', english)
        self.assertIn('/privacy?lang=tr', english)  # points Turkish users to the KVKK notice

    def test_arabic_legal_pages_translate_the_turkish_ones(self):
        import test_task_ownership  # noqa: F401
        from app import app
        client = app.test_client()
        for path, heading, sections in (('/privacy?lang=ar', 'حقوقك بموجب KVKK', 15), ('/terms?lang=ar', 'القانون الواجب التطبيق', 13)):
            with self.subTest(path=path):
                page = client.get(path).get_data(as_text=True)
                self.assertIn('<html lang="ar" dir="rtl"', page)
                self.assertIn(heading, page)
                self.assertIn('عند الاختلاف، النسخة التركية هي المعتمدة', page)
                self.assertEqual(page.count('<section id='), sections)
                turkish = client.get(path.replace('lang=ar', 'lang=tr')).get_data(as_text=True)
                self.assertEqual(re.findall(r'<section id="(\w+)"', page), re.findall(r'<section id="(\w+)"', turkish))

    def test_arabic_pages_and_switcher(self):
        import test_task_ownership  # noqa: F401
        from app import app
        client = app.test_client()
        arabic = client.get('/?lang=ar').get_data(as_text=True)
        self.assertIn('<html lang="ar" dir="rtl"', arabic)
        self.assertIn('IBM+Plex+Sans+Arabic', arabic)
        self.assertIn('/i18n/ar.js?v=', arabic)
        self.assertIn('>العربية</a>', arabic)
        self.assertIn('الرئيسية', arabic)
        english = client.get('/?lang=en').get_data(as_text=True)
        self.assertIn('>العربية</a>', english)  # public: in every page's switcher
        self.assertIn('hreflang="ar"', english)
        self.assertNotIn('IBM+Plex+Sans+Arabic', english)  # the Arabic font loads only for Arabic pages
        sitemap = client.get('/sitemap.xml').get_data(as_text=True)
        self.assertIn('/?lang=ar</loc>', sitemap)
        self.assertIn('/scams/qr-code-scam?lang=ar</loc>', sitemap)

    def test_every_page_opens_in_every_language(self):
        import test_task_ownership  # noqa: F401
        from app import app
        from services.scam_guides import GUIDES
        from services.site_i18n import LANGUAGES
        from extensions import db
        with app.app_context():
            db.create_all()  # other test files build only the tables they need
        client = app.test_client()
        paths = sorted({rule.rule for rule in app.url_map.iter_rules()
                        if 'GET' in rule.methods and not rule.arguments and not rule.rule.startswith(('/api/', '/static', '/health'))})
        paths += [f"/scams/{guide['slug']}" for guide in GUIDES]
        self.assertGreater(len(paths), 30)
        for lang in LANGUAGES:
            for path in paths:
                with self.subTest(lang=lang, path=path):
                    self.assertLess(client.get(f'{path}?lang={lang}').status_code, 500)

    def test_written_pages_have_every_language(self):
        from services import pro_page, scam_guides
        from services.site_i18n import LANGUAGES
        for lang in LANGUAGES:
            with self.subTest(lang=lang):
                self.assertEqual(set(pro_page.CONTENT[lang]), set(pro_page.CONTENT['en']))
                self.assertEqual(set(scam_guides.UI[lang]), set(scam_guides.UI['en']))
                self.assertEqual(set(scam_guides.TOOL_NAMES[lang]), set(scam_guides.TOOL_NAMES['en']))
                for guide in scam_guides.GUIDES:
                    self.assertEqual({key: len(value) if isinstance(value, list) else 1 for key, value in guide[lang].items()},
                                     {key: len(value) if isinstance(value, list) else 1 for key, value in guide['en'].items()})

    def test_browser_catalog_is_served_versioned_and_loaded_only_for_turkish(self):
        import test_task_ownership  # noqa: F401
        from app import app
        client = app.test_client()
        english = client.get('/?lang=en').get_data(as_text=True)
        self.assertNotIn('site_i18n.js', english)
        turkish = client.get('/?lang=tr').get_data(as_text=True)
        self.assertIn('/i18n/tr.js?v=', turkish)
        self.assertIn('site_i18n.js', turkish)
        script = client.get('/i18n/tr.js')
        self.assertEqual(script.status_code, 200)
        self.assertIn('max-age=604800', script.headers['Cache-Control'])
        body = script.get_data(as_text=True)
        self.assertTrue(body.startswith('window.MYSCANNER_I18N='))
        payload = json.loads(body[len('window.MYSCANNER_I18N='):-1])
        self.assertEqual(payload['words']['This file is empty. Choose a non-empty file.'], 'Bu dosya boş. Boş olmayan bir dosya seç.')
        self.assertIn(['^(\\d+) scans?$', '$1 tarama'], payload['patterns'])
        self.assertEqual(client.get('/i18n/en.js').status_code, 404)
        self.assertEqual(client.get('/i18n/xx.js').status_code, 404)


if __name__ == '__main__':
    unittest.main()
