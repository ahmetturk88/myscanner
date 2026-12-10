"""Arabic catalogs: same keys and placeholders as the Turkish ones, and really Arabic."""
import re
import unittest

from services.i18n_ar import AR
from services.i18n_site_ar import MONTHS as AR_MONTHS, SITE_AR, SITE_AR_PATTERNS
from services.i18n_site_tr import MONTHS as TR_MONTHS, SITE_TR, SITE_TR_PATTERNS
from services.i18n_tr import TR

PLACEHOLDER = re.compile(r'\{([a-z_]+)\}')
ARABIC = re.compile('[\u0600-\u06ff]')
TURKISH_ONLY = re.compile('[ğĞışŞİçÇöÖüÜ]')


class ArabicCatalogTests(unittest.TestCase):
    def check(self, arabic, turkish):
        for english, value in arabic.items():
            with self.subTest(english=english):
                self.assertIn(english, turkish, 'an Arabic entry for a sentence the site never shows (a typo in the key?)')
                self.assertEqual(set(PLACEHOLDER.findall(value)), set(PLACEHOLDER.findall(english)))
                self.assertIsNone(TURKISH_ONLY.search(value), 'Turkish letters in an Arabic sentence')
                self.assertTrue(ARABIC.search(value) or value == english, 'no Arabic letters')
                self.assertNotIn('’', value)  # Arabic has no apostrophes; a stray one is a copy mistake

    def test_report_catalog(self):
        self.check(AR, TR)

    def test_site_catalog(self):
        self.check(SITE_AR, SITE_TR)

    def test_patterns_and_months_match_the_turkish_ones(self):
        arabic, turkish = [p for p, _ in SITE_AR_PATTERNS], [p for p, _ in SITE_TR_PATTERNS]
        self.assertEqual(arabic, turkish[:len(arabic)])  # same patterns, in the same order
        self.assertEqual(set(AR_MONTHS), set(TR_MONTHS))
        for pattern, replacement in SITE_AR_PATTERNS:
            groups = re.compile(pattern).groups
            self.assertEqual(set(map(int, re.findall(r'\\(\d)', replacement))), set(range(1, groups + 1)), pattern)


if __name__ == '__main__':
    unittest.main()
