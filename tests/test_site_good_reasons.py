import unittest

from services.simple_report_view import plain_web_report


def clean_site(**extra):
    result = {'url': 'https://firma.example/', 'verdict': 'clean', 'findings': [], 'tls': {'status': 'completed'},
              'provider': {'status': 'completed'}, 'trust': {'domain_age': {'age_days': 4000}},
              'crawl': {'policy': 'site-crawl-v1', 'pages_read': 3, 'privacy_notice': True},
              'posture': {'policy': 'site-posture-v1', 'outside_scripts': [], 'copied_scripts': []}}
    result.update(extra)
    return plain_web_report(result, source='site')


class GoodReasonTests(unittest.TestCase):
    def titles(self, plain):
        return [r['title'] for r in plain['reasons'] if r['tone'] == 'ok']

    def test_a_clean_site_says_what_it_did_right(self):
        titles = self.titles(clean_site())
        for title in ('Secure connection', 'Not on any threat list', 'A long-established site',
                      'It has a privacy notice', 'No code from other sites'):
            self.assertIn(title, titles)

    def test_only_checks_that_ran_count(self):
        plain = clean_site(tls={'status': 'unavailable'}, provider={}, trust={}, crawl={'policy': 'site-crawl-v1', 'pages_read': 0},
                           posture={'policy': 'site-posture-v1', 'outside_scripts': []})
        self.assertEqual(self.titles(plain), ['No warning signs found'])  # nothing proven, so only the general line

    def test_a_warning_site_gets_no_praise(self):
        plain = clean_site(verdict='suspicious')
        self.assertNotIn('It has a privacy notice', self.titles(plain))


if __name__ == '__main__':
    unittest.main()
