import re
import unittest

from services import ai_actions, help_guides


def texts(value):
    if isinstance(value, dict) and set(value) == {'en', 'ar', 'tr'}:
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from texts(item)
    elif isinstance(value, list):
        for item in value:
            yield from texts(item)


ALL = list(texts([help_guides.INDEX, help_guides.GUIDES]))
LINK = re.compile(r'https?://|www\.|\b[a-z0-9-]+\.(?:com|net|org|gov|tr)\b', re.I)
NUMBER = re.compile(r'\d[\d\s-]{4,}\d')
NAMES = re.compile(r'\b(?:ptt|ziraat|garanti|akbank|yapı kredi|papara|binance|e-devlet|btk|usom|egm|google|apple|meta|instagram|facebook|telegram)\b', re.I)
PROMISES = re.compile(r'\b(?:guarantee|you will get|refund is|will be returned)\b|garanti ediyoruz|نضمن|ستستعيد', re.I)


class HelpGuideTextTests(unittest.TestCase):
    def test_every_text_has_three_languages(self):
        self.assertGreater(len(ALL), 100)
        for text in ALL:
            for lang in ('en', 'ar', 'tr'):
                self.assertTrue(text[lang].strip(), text)
            self.assertRegex(text['ar'], '[\u0600-\u06ff]', text)

    def test_no_links_numbers_names_or_promises(self):
        for text in ALL:
            for lang, value in text.items():
                for rule in (LINK, NUMBER, NAMES, PROMISES):
                    self.assertIsNone(rule.search(value), (rule.pattern, lang, value))

    def test_slugs_and_tools(self):
        self.assertEqual(help_guides.SLUGS, ['paid', 'clicked', 'app', 'account', 'code', 'extortion'])
        for guide in help_guides.GUIDES:
            self.assertTrue(set(guide['tools']) <= set(ai_actions.TOOLS), guide['slug'])
            self.assertTrue(guide['sections'])
            for section in guide['sections']:
                self.assertTrue(section.get('steps') or section.get('branches'))

    def test_police_step_in_money_and_extortion_guides(self):
        for slug in ('paid', 'extortion'):
            guide = help_guides.localise(help_guides.guide(slug), 'tr')
            steps = [step for section in guide['sections'] for step in section.get('steps', [])]
            self.assertTrue(any('savcılığa' in step for step in steps), slug)

    def test_localise(self):
        guide = help_guides.localise(help_guides.guide('code'), 'ar')
        self.assertEqual(guide['title'], 'أعطيت أحدًا رمز تحقق')
        self.assertEqual(guide['tools'], ['message'])
        self.assertIsNone(help_guides.guide('nope'))


class HelpGuidePageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_task_ownership  # noqa: F401  (sets up the test database)
        from app import app
        cls.client = app.test_client()

    def test_pages_render_in_every_language(self):
        for lang in ('en', 'ar', 'tr'):
            index = self.client.get(f'/help?lang={lang}')
            self.assertEqual(index.status_code, 200)
            page = index.get_data(as_text=True)
            self.assertIn(help_guides.INDEX['title'][lang], page)
            for guide in help_guides.GUIDES:
                self.assertIn(f"/help/{guide['slug']}", page)
                response = self.client.get(f"/help/{guide['slug']}?lang={lang}")
                self.assertEqual(response.status_code, 200, guide['slug'])
                body = response.get_data(as_text=True)
                local = help_guides.localise(guide, lang)
                steps = [s for section in local['sections'] for s in section.get('steps', [])]
                steps += [s for section in local['sections'] for b in section.get('branches', []) for s in b['steps']]
                self.assertEqual(body.count('data-help-step='), len(steps), guide['slug'])
                # A key named like a dict method (clear) once printed Python's method instead of the text.
                self.assertNotIn('built-in method', body)
                self.assertIn(help_guides.INDEX['clear'][lang], body)
                for tool in guide['tools']:
                    self.assertIn(f'href="{help_guides.TOOL_PATHS[tool]}"', body)
        self.assertEqual(self.client.get('/help/nope').status_code, 404)

    def test_sitemap_lists_the_guides(self):
        sitemap = self.client.get('/sitemap.xml').get_data(as_text=True)
        self.assertIn('/help<', sitemap)
        for slug in help_guides.SLUGS:
            self.assertIn(f'/help/{slug}<', sitemap)

    def test_app_api_is_public_and_localised(self):
        index = self.client.get('/api/mobile/v1/help?lang=ar')
        self.assertEqual(index.status_code, 200)
        data = index.get_json()
        self.assertEqual(data['lang'], 'ar')
        self.assertEqual([g['slug'] for g in data['guides']], help_guides.SLUGS)
        self.assertEqual(data['index']['title'], 'ماذا حدث معك؟')
        guide = self.client.get('/api/mobile/v1/help/code', headers={'Accept-Language': 'tr'}).get_json()
        self.assertEqual(guide['lang'], 'tr')
        self.assertEqual(guide['guide']['title'], 'Birine doğrulama kodu verdim')
        self.assertEqual(guide['tools'], {'message': 'Mesaj Kontrolü'})
        self.assertEqual(self.client.get('/api/mobile/v1/help/nope').status_code, 404)
        self.assertEqual(self.client.get('/api/mobile/v1/help?lang=xx').get_json()['lang'], 'en')
