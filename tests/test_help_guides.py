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
