"""Arabic catalogs: same keys and placeholders as the Turkish ones, and really Arabic."""
import re
import unittest

from services.i18n_ar import AR
from services.i18n_site_ar import MONTHS as AR_MONTHS, SITE_AR, SITE_AR_PATTERNS
from services.i18n_site_tr import MONTHS as TR_MONTHS, SITE_TR, SITE_TR_PATTERNS
from services.i18n_tr import TR
from services.report_i18n import arabic_counts, translate

PLACEHOLDER = re.compile(r'\{([a-z_]+)\}')
ARABIC = re.compile('[\u0600-\u06ff]')
TURKISH_ONLY = re.compile('[ğĞışŞİçÇöÖüÜ]')
# Turkish words people must type or find as they are: e-Devlet search terms in «quotes», the İşletme product name.
KEPT_TURKISH = re.compile('«[^»]*»|İşletme')


class ArabicCatalogTests(unittest.TestCase):
    def check(self, arabic, turkish):
        for english, value in arabic.items():
            with self.subTest(english=english):
                self.assertIn(english, turkish, 'an Arabic entry for a sentence the site never shows (a typo in the key?)')
                self.assertEqual(set(PLACEHOLDER.findall(value)), set(PLACEHOLDER.findall(english)))
                self.assertIsNone(TURKISH_ONLY.search(KEPT_TURKISH.sub('', value)), 'Turkish letters in an Arabic sentence')
                self.assertTrue(ARABIC.search(value) or value == english or value == turkish[english] == '', 'no Arabic letters')
                self.assertNotIn('’', value)  # Arabic has no apostrophes; a stray one is a copy mistake

    def test_report_catalog(self):
        self.check(AR, TR)
        self.assertEqual(set(AR), set(TR), 'every report sentence needs an Arabic translation')

    def test_arabic_counts_take_the_right_noun_form(self):
        expected = {
            '2 days left': 'الانتهاء بعد يومين', '3 days left': 'الانتهاء بعد 3 أيام', '10 days left': 'الانتهاء بعد 10 أيام',
            '11 days left': 'الانتهاء بعد 11 يومًا', '99 days left': 'الانتهاء بعد 99 يومًا', '100 days left': 'الانتهاء بعد 100 يوم',
            '103 days left': 'الانتهاء بعد 103 أيام', '1 day left': 'الانتهاء بعد يوم واحد',
            'It was registered 3 months ago.': 'سُجّل قبل 3 أشهر.', 'It was registered 25 years ago.': 'سُجّل قبل 25 سنة.',
            '1,500 days left': 'الانتهاء بعد 1,500 يوم', '2 months left': 'الانتهاء بعد شهرين', '11 months left': 'الانتهاء بعد 11 شهرًا',
        }
        for english, arabic in expected.items():
            with self.subTest(english=english):
                self.assertEqual(translate(english, 'ar'), arabic)
        self.assertEqual(arabic_counts('15 يومًا'), '15 يومًا')  # already in the right form: left alone

    def test_site_catalog(self):
        self.check(SITE_AR, SITE_TR)
        self.assertEqual(set(SITE_AR), set(SITE_TR), 'every page text needs an Arabic translation')

    def test_patterns_and_months_match_the_turkish_ones(self):
        arabic, turkish = [p for p, _ in SITE_AR_PATTERNS], [p for p, _ in SITE_TR_PATTERNS]
        self.assertEqual(arabic, turkish)  # same patterns, in the same order
        self.assertEqual(set(AR_MONTHS), set(TR_MONTHS))
        for pattern, replacement in SITE_AR_PATTERNS:
            groups = re.compile(pattern).groups
            self.assertEqual(set(map(int, re.findall(r'\\(\d)', replacement))), set(range(1, groups + 1)), pattern)


if __name__ == '__main__':
    unittest.main()


class BusinessArabicTests(unittest.TestCase):
    def test_business_text_has_every_key_and_placeholder(self):
        from services.business_page import CONTENT

        def leaves(value, path=()):
            if isinstance(value, dict):
                for key, item in value.items():
                    yield from leaves(item, path + (key,))
            elif isinstance(value, (list, tuple)):
                for index, item in enumerate(value):
                    yield from leaves(item, path + (index,))
            else:
                yield path, value

        english, arabic = dict(leaves(CONTENT['en'])), dict(leaves(CONTENT['ar']))
        self.assertEqual(set(english), set(arabic))
        for path, value in english.items():
            with self.subTest(path=path):
                self.assertEqual(sorted(PLACEHOLDER.findall(value)), sorted(PLACEHOLDER.findall(arabic[path])))
                self.assertEqual(value.count('<em>'), arabic[path].count('<em>'))
                self.assertIsNone(TURKISH_ONLY.search(re.sub('MERSİS|ETBİS', '', KEPT_TURKISH.sub('', arabic[path]))))

    def test_arabic_event_lines_and_telegram(self):
        from services.business_monitor import event_line
        from services.business_page import CONTENT
        from services.business_telegram import alert_text
        line = event_line({'code': 'tls_warn', 'params': {'days': 3}}, CONTENT['ar'])
        self.assertEqual(line, 'تنتهي شهادة SSL خلال 3 أيام. تأكد من تجديدها.')
        line = event_line({'code': 'lookalike_found', 'params': {'name': 'shop-login.com', 'risk': 'high'}}, CONTENT['ar'])
        self.assertIn('(الخطورة: عالية)', line)
        message = alert_text(CONTENT['ar'], [('shop.com', 90, [('bad', line, None)])], 'https://example.invalid/isletme/panel')
        self.assertIn('MyScanner للأعمال · shop.com', message)
        self.assertIn('مساحة العمل: https://example.invalid', message)


class ServerMessageTests(unittest.TestCase):
    def test_email_errors_are_our_own_translated_sentences(self):
        from services.email_checker import EMAIL_ERRORS, plain_email_error
        from services.i18n_site_ar import SITE_AR
        from services.i18n_site_tr import SITE_TR
        self.assertEqual(plain_email_error('An email address must have an @-sign.'),
                         'An email address needs one @ with text before and after it, like name@company.com.')
        self.assertEqual(plain_email_error('Something the validator says one day.'), 'This is not a valid email address.')
        for sentence in [s for _, s in EMAIL_ERRORS] + ['This is not a valid email address.']:
            self.assertIn(sentence, SITE_TR)
            self.assertIn(sentence, SITE_AR)

    def test_flash_and_tool_errors_have_both_languages(self):
        from services.i18n_site_api_errors import API_ERRORS
        from services.i18n_site_messages import MESSAGES_AR, MESSAGES_TR
        self.assertEqual(set(MESSAGES_TR), set(MESSAGES_AR))
        for english, (turkish, arabic) in API_ERRORS.items():
            self.assertTrue(turkish and arabic and turkish != english, english)
