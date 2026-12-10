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
            '2 days left': 'متبقٍّ: يومين', '3 days left': 'متبقٍّ: 3 أيام', '10 days left': 'متبقٍّ: 10 أيام',
            '11 days left': 'متبقٍّ: 11 يومًا', '99 days left': 'متبقٍّ: 99 يومًا', '100 days left': 'متبقٍّ: 100 يوم',
            '103 days left': 'متبقٍّ: 103 أيام', '1 day left': 'متبقٍّ: يوم واحد',
            'It was registered 3 months ago.': 'سُجّل قبل 3 أشهر.', 'It was registered 25 years ago.': 'سُجّل قبل 25 سنة.',
            '1,500 days left': 'متبقٍّ: 1,500 يوم',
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
