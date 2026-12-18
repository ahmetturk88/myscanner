"""Small fixes: Arabic day counts on the business panel, the admin menu clear of the AI button on phones (#119),
the subdomain tool taking a pasted link (#123)."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class SmallFixTests(unittest.TestCase):
    def test_business_panel_counts_days_in_arabic(self):
        from routes.business import _counted
        from services.business_page_ar import CONTENT_AR
        self.assertIn('5 أيام', _counted('ar')(CONTENT_AR['look_new'].format(days=5)))
        self.assertIn('11 يومًا', _counted('ar')(CONTENT_AR['look_new'].format(days=11)))
        self.assertEqual(_counted('tr')('5 gün'), '5 gün')
        panel = (ROOT / 'templates' / 'business_panel.html').read_text(encoding='utf-8')
        self.assertIn('counted(t.look_new.format(', panel)

    def test_admin_menu_and_footer_stay_clear_of_the_ai_button(self):
        menu = (ROOT / 'templates' / 'partials' / 'admin_menu.html').read_text(encoding='utf-8')
        self.assertIn('body:has(.ai-widget) .admin-menu{bottom:84px}', menu)
        css = (ROOT / 'static' / 'ai_assistant.css').read_text(encoding='utf-8')
        self.assertIn('pointer-events:none', css.split('.ai-widget{', 1)[1].split('}', 1)[0])
        self.assertIn('.ai-widget>*{pointer-events:auto}', css)

    def test_subdomain_tool_keeps_only_the_name_of_a_pasted_link(self):
        from services.subdomain_finder import normalize_domain
        self.assertEqual(normalize_domain('https://www.example.com/some/page?x=1#top'), 'www.example.com')
        self.assertEqual(normalize_domain('example.org/path'), 'example.org')
        from services.safe_http import UnsafeTargetError
        for value in ('https://someone@example.com/', 'https://192.0.2.10/page', 'https://example.com:8080/'):
            with self.subTest(value=value), self.assertRaises((ValueError, UnsafeTargetError)):
                normalize_domain(value)
        box = (ROOT / 'templates' / 'subdomain_finder.html').read_text(encoding='utf-8')
        self.assertIn('data-tool-box="subdomain" type="text" placeholder="example.com" required maxlength="2048"', box)

    def test_the_old_models_file_is_gone_and_the_package_is_used(self):
        self.assertFalse((ROOT / 'models.py').exists())
        import models
        self.assertTrue(models.__file__.endswith('__init__.py'))


if __name__ == '__main__':
    unittest.main()
