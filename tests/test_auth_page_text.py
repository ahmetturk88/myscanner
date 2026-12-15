"""#120-#122: the sign-up and sign-in pages read fully in Arabic and Turkish."""
import unittest
from unittest import mock

import test_task_ownership


class AuthPageTextTests(unittest.TestCase):
    def page(self, path):
        with mock.patch('services.oauth_login.enabled_providers', return_value=['google', 'github']):
            client = test_task_ownership._import_production_app()[1].app.test_client()
            return client.get(path).get_data(as_text=True)

    def test_social_buttons_and_divider_are_translated(self):
        html = self.page('/register?lang=ar')
        for text in ('المتابعة عبر Google', 'المتابعة عبر GitHub', 'أو أنشئ حسابًا بالبريد'):
            self.assertIn(text, html)
        self.assertNotIn('Continue with', html)
        self.assertIn('أو استخدم بريدك الإلكتروني', self.page('/login?lang=ar'))
        tr = self.page('/login?lang=tr')
        self.assertIn('Google ile devam et', tr)
        self.assertIn('Ya da e-postanı kullan', tr)

    def test_arabic_and_joins_the_next_word(self):
        html = self.page('/register?lang=ar')
        self.assertRegex(html, r'شروط الخدمة</a> و<a ')
        self.assertRegex(self.page('/register?lang=en'), r'Terms of Service</a> and <a ')


    def test_visitor_footer_band_is_translated(self):
        ar = self.page('/about?lang=ar')
        for text in ('افحص قبل أن تنقر.', 'واعرف ما الذي تفتحه.', 'ما هو MyScanner؟', 'أنشئ حسابًا مجانيًا'):
            self.assertIn(text, ar)
        tr = self.page('/about?lang=tr')
        for text in ('Tıklamadan önce kontrol et.', 'Neyi açtığını bil.', 'MyScanner nedir?'):
            self.assertIn(text, tr)

if __name__ == '__main__':
    unittest.main()
