"""Plain-language summaries for the IP and domain lookups say only what their sources returned."""
import unittest
from pathlib import Path
from types import SimpleNamespace

from bs4 import BeautifulSoup
from jinja2 import Environment, FileSystemLoader

from services.domain_report_view import plain_domain_report
from services.ip_report_view import plain_ip_report


def checks(plain):
    return {c['name']: (c['state'], c['result']) for c in plain['checks']}


def ip(status='not_found', score=0, reports=0, **reputation):
    return {'ip': '203.0.113.9', 'ip_version': 4, 'org': 'Example Hosting', 'asn': 64500, 'country': 'Germany',
            'reputation': {'status': status, 'score': score, 'reports': reports, 'distinct_reporters': 7, **reputation}}


class IPSummaryTests(unittest.TestCase):
    def test_clean_address(self):
        plain = plain_ip_report(ip(is_tor=False, usage_type='Fixed Line ISP'))
        self.assertEqual((plain['tone'], plain['headline']), ('safe', 'No warning signs found'))
        self.assertEqual(plain['reasons'][0]['title'], 'No abuse reports')
        self.assertEqual(checks(plain)['Abuse reports'], ('ok', 'None'))
        self.assertEqual(checks(plain)['Network type'], ('info', 'Fixed Line ISP'))
        self.assertIn('never points to a person', [r for r in plain['reasons'] if r['title'].startswith('Run by')][0]['detail'])

    def test_heavily_reported_address(self):
        plain = plain_ip_report(ip('matched', 87, 412, usage_type='Data Center/Web Hosting/Transit'))
        self.assertEqual((plain['tone'], plain['label']), ('danger', 'BAD REPUTATION'))
        self.assertEqual(plain['reasons'][0]['title'], 'Reported for abuse 412 times')
        self.assertIn('7 different reporters', plain['reasons'][0]['detail'])
        self.assertEqual(checks(plain)['Abuse confidence'], ('bad', '87/100'))
        self.assertIn('A server, not a home connection', [r['title'] for r in plain['reasons']])
        self.assertTrue(any('block it' in a for a in plain['actions']))

    def test_discounted_reports_on_shared_infrastructure(self):
        plain = plain_ip_report(ip('matched', 0, 35, is_whitelisted=True))
        self.assertEqual(plain['tone'], 'safe')
        self.assertEqual(plain['reasons'][0]['title'], 'Reports, but discounted')
        self.assertEqual(checks(plain)['Abuse reports'], ('info', '35 in 90 days'))

    def test_a_few_low_confidence_reports_are_not_a_warning(self):
        # Measured on the server: Wikipedia and Turkish ISP addresses had 1-11 stray reports.
        plain = plain_ip_report(ip('matched', 12, 11))
        self.assertEqual(plain['tone'], 'safe')
        self.assertEqual(plain['reasons'][0]['title'], 'A few reports, low confidence')
        self.assertIn('only 12/100', plain['reasons'][0]['detail'])
        self.assertEqual(checks(plain)['Abuse confidence'], ('info', '12/100'))
        self.assertEqual(plain_ip_report(ip('matched', 25, 3))['tone'], 'caution')
        self.assertEqual(plain_ip_report(ip('matched', 49, 3))['label'], 'BE CAREFUL')
        self.assertEqual(plain_ip_report(ip('matched', 12, 11, is_tor=True))['tone'], 'caution')  # Tor still counts

    def test_tor_exit_is_a_caution(self):
        plain = plain_ip_report(ip(is_tor=True))
        self.assertEqual(plain['tone'], 'caution')
        self.assertIn('Tor', plain['summary'])
        self.assertEqual(checks(plain)['Tor network'], ('warn', 'Yes'))

    def test_unavailable_reputation_is_not_safe(self):
        plain = plain_ip_report({'ip': '203.0.113.9', 'reputation': {'status': 'unavailable'}})
        self.assertEqual(plain['tone'], 'unknown')
        self.assertEqual(checks(plain)['Abuse reports'], ('na', 'Not checked'))
        self.assertEqual(plain_ip_report(None)['tone'], 'unknown')


def domain(**changes):
    data = {'domain': 'example.com', 'verdict': 'unknown', 'coverage': {'whois': 'assessed'}, 'age_days': 9000,
            'days_until_expiry': 200, 'status': ['client transfer prohibited'], 'registrar': 'Example Registrar',
            'dns': [{'type': 'A', 'value': '93.184.216.34'}, {'type': 'MX', 'value': 'mx.example.com'}],
            'spf_observation': {'status': 'published'}}
    data.update(changes)
    return data


class DomainSummaryTests(unittest.TestCase):
    def test_established_domain_says_the_site_was_not_checked(self):
        plain = plain_domain_report(domain())
        self.assertEqual(plain['tone'], 'safe')
        self.assertIn('doesn’t open the website', plain['summary'])
        self.assertTrue(any('link scanner' in a for a in plain['actions']))
        self.assertEqual(checks(plain)['Registration status'], ('ok', 'Active'))
        self.assertEqual(checks(plain)['Age'], ('ok', '24 years'))
        self.assertIn('example[.]com', plain['share_text'])

    def test_brand_new_domain(self):
        plain = plain_domain_report(domain(age_days=4))
        self.assertEqual(plain['tone'], 'caution')
        self.assertEqual(plain['reasons'][0]['title'], 'A brand-new domain')
        self.assertEqual(checks(plain)['Age'], ('warn', '4 days'))

    def test_suspended_domain(self):
        plain = plain_domain_report(domain(status=['client hold']))
        self.assertEqual(plain['tone'], 'caution')
        self.assertEqual(plain['summary'], 'The registry has suspended it.')
        self.assertEqual(checks(plain)['Registration status'], ('warn', 'On hold'))

    def test_missing_domain(self):
        plain = plain_domain_report({'domain': 'gogle.cm', 'verdict': 'no_domain', 'dns': [], 'coverage': {'whois': 'not_found'}})
        self.assertEqual((plain['tone'], plain['label']), ('danger', 'NOT A REAL DOMAIN'))
        self.assertEqual(checks(plain), {'Domain exists': ('bad', 'No')})

    def test_registration_unavailable_is_not_safe(self):
        plain = plain_domain_report(domain(coverage={'whois': 'unavailable'}, age_days=None, days_until_expiry=None))
        self.assertEqual(plain['tone'], 'unknown')
        self.assertEqual(plain['reasons'][0]['title'], 'Registration data unavailable')
        self.assertEqual(checks(plain)['Age'], ('na', 'Unknown'))

    def test_subdomain_and_unregistered_name_read_clearly(self):
        """#131: expired.badssl.com said "The registry didn't answer" and "Try again in a few minutes"."""
        plain = plain_domain_report(domain(domain='expired.badssl.com', registered_domain='badssl.com'))
        self.assertIn('It is part of badssl.com, so its age and expiry are that domain’s registration.', [r['detail'] for r in plain['reasons']])
        from services.report_i18n import translate_plain
        self.assertIn('هو جزء من badssl.com، لذلك العمر وتاريخ الانتهاء هما لتسجيل ذلك النطاق.', [r['detail'] for r in translate_plain(plain, 'ar')['reasons']])
        missing = plain_domain_report(domain(coverage={'whois': 'not_found'}, age_days=None, days_until_expiry=None))
        self.assertEqual(missing['reasons'][0]['detail'], 'The registry has no record for this name, so we can’t see when it was created.')
        self.assertNotIn('Try again in a few minutes.', missing['actions'])
        self.assertIn('Try again in a few minutes.', plain_domain_report(domain(coverage={'whois': 'unavailable'}, age_days=None))['actions'])

    def test_bad_input(self):
        plain = plain_domain_report(None)
        self.assertEqual(plain['tone'], 'unknown')
        self.assertTrue(plain['share_text'].startswith('MyScanner couldn’t fully check the domain .'))  # an empty name is not substituted everywhere


class PageTests(unittest.TestCase):
    def render(self, name):
        env = Environment(loader=FileSystemLoader(Path(__file__).resolve().parents[1] / 'templates'))
        env.globals.update(csrf_token=lambda: 't', url_for=lambda e, **kw: '/static/' + kw.get('filename', e),
                           get_flashed_messages=lambda **kw: [], current_user=SimpleNamespace(is_authenticated=False),
                           request=SimpleNamespace(path='/'))
        html = env.get_template(name).render()
        return html, BeautifulSoup(html, 'html.parser')

    def test_summary_first_and_all_evidence_kept(self):
        for name, key, inside in (('ip_check.html', 'ip', ('#stats-grid', '#ip-source-cards', '#ip-findings')),
                                  ('domain_lookup.html', 'domain', ('#stats-grid', '#domain-findings', '#dns-list'))):
            with self.subTest(page=name):
                html, soup = self.render(name)
                self.assertTrue(soup.select_one(f'#{key}-plain').has_attr('hidden'))
                tech = soup.select_one(f'#result-card details#{key}-tech')
                for selector in inside:
                    self.assertIsNotNone(tech.select_one(selector), selector)
                self.assertLess(html.index('plain_report.js'), html.index(f'{key}_workspace.js'))


class MailAndCountryTests(unittest.TestCase):
    def test_null_mx_means_no_email(self):
        """#106: example.com publishes "0 ." (RFC 7505); the report said it had mail servers."""
        plain = plain_domain_report(domain(dns=[{'type': 'A', 'value': '93.184.216.34'}, {'type': 'MX', 'value': '0 .'}]))
        self.assertEqual(checks(plain)['Receives email'], ('info', 'No'))
        self.assertNotIn('mail servers', ' '.join(r['detail'] for r in plain['reasons']))
        self.assertEqual(checks(plain_domain_report(domain()))['Receives email'], ('info', 'Yes'))
        self.assertEqual(checks(plain_domain_report(domain(dns=[{'type': 'A', 'value': '1.2.3.4'}])))['Receives email'],
                         ('info', 'No mail server'))

    def test_country_name_comes_from_its_code(self):
        """#105: one English name per country, so the Arabic and Turkish reports can name it."""
        plain = plain_ip_report(ip() | {'country': 'Turkey', 'country_code': 'TR'})
        self.assertTrue(any('Türkiye' in r['detail'] for r in plain['reasons']))
        hosted = plain_domain_report(domain(hosting={'org': 'Example Hosting', 'country': 'Hong Kong SAR', 'country_code': 'hk'}))
        self.assertEqual(checks(hosted)['Hosted in'], ('info', 'Hong Kong'))
        self.assertEqual(checks(plain_domain_report(domain(hosting={'country': 'Atlantis'})))['Hosted in'], ('info', 'Atlantis'))


class EnteredLinkTests(unittest.TestCase):
    def test_a_link_reports_its_domain_and_points_to_the_link_scanner(self):
        """#115: https://example.com/page got "A valid public domain name is required"."""
        plain = plain_domain_report(domain(entered_url='https://example.com/page'))
        self.assertTrue(plain['actions'][0].startswith('You entered a link, so this report covers only its domain, example.com.'))
        self.assertEqual(sum('link scanner' in a for a in plain['actions']), 1)
        self.assertNotIn('You entered a link', ' '.join(plain_domain_report(domain())['actions']))

    def test_domain_from_link(self):
        import test_task_ownership
        app = test_task_ownership._import_production_app()[1]
        self.assertEqual(app.domain_from_link('https://example.com/page'), 'example.com')
        self.assertEqual(app.domain_from_link('wikipedia.org/wiki/X'), 'wikipedia.org')
        for value in ('example.com', 'test@example.com', 'https://user:pw@example.com/x', 'https://10.0.0.1/a', 'https://x.invalid/a'):
            self.assertIsNone(app.domain_from_link(value), value)

    def test_reserved_and_malformed_names_say_why(self):
        """#125: example.invalid got the bare "A valid public domain name is required"."""
        from services.domain_analyzer import DomainAnalyzer, RESERVED_ERROR, NOT_A_DOMAIN_ERROR
        from services import site_i18n
        for name in ('example.invalid', 'printer.local', 'x.test', 'app.localhost', 'db.internal', 'EXAMPLE.INVALID.'):
            self.assertEqual(DomainAnalyzer().analyze_domain(name)['error'], RESERVED_ERROR, name)
        for name in ('not a domain', 'nodot', 'bad_name.com', '8.8.8.8', 'example.com/page'):
            self.assertEqual(DomainAnalyzer().analyze_domain(name)['error'], NOT_A_DOMAIN_ERROR, name)
        catalogs = site_i18n._catalogs()
        for lang, start in (('ar', 'هذا اسم محجوز'), ('tr', 'Bu ad test')):
            self.assertTrue(site_i18n._lookup(RESERVED_ERROR, catalogs[lang], lang).startswith(start))
        self.assertEqual(site_i18n._lookup(NOT_A_DOMAIN_ERROR, catalogs['ar'], 'ar'), 'هذا لا يبدو اسم نطاق. أدخل نطاقًا مثل example.com.')

    def test_ssl_input_problems_say_why(self):
        """#130: 'ع' got "The target could not be assessed under the public-network policy"."""
        from services.domain_analyzer import site_input_problem, NOT_A_SITE_ERROR, PRIVATE_ERROR, RESERVED_ERROR
        from services import site_i18n
        cases = {'ع': NOT_A_SITE_ERROR, 'bad_name.com': NOT_A_SITE_ERROR, 'exa mple.com': NOT_A_SITE_ERROR, 'http://user@example.com': NOT_A_SITE_ERROR,
                 'example.invalid': RESERVED_ERROR, 'https://x.test/a': RESERVED_ERROR,
                 'localhost': PRIVATE_ERROR, 'https://localhost:8080/': PRIVATE_ERROR, '192.168.1.1': PRIVATE_ERROR, 'printer.local': PRIVATE_ERROR, '[::1]': PRIVATE_ERROR,
                 'example.com': None, 'https://example.com/page': None, 'EXAMPLE.COM.': None, '8.8.8.8': None, 'مثال.السعودية': None}
        for text, expected in cases.items():
            self.assertEqual(site_input_problem(text), expected, text)
        catalogs = site_i18n._catalogs()
        self.assertEqual(site_i18n._lookup(NOT_A_SITE_ERROR, catalogs['ar'], 'ar'), 'هذا لا يبدو اسم نطاق أو رابط موقع. أدخل نطاقًا مثل example.com.')
        self.assertEqual(site_i18n._lookup(PRIVATE_ERROR, catalogs['tr'], 'tr'), 'Bu adres özel veya iç bir ağa ait, bu yüzden kontrol edilmiyor.')

    def test_the_sentence_is_translated(self):
        from services.report_i18n import translate
        text = 'You entered a link, so this report covers only its domain, example.com. To check the page itself, scan the full link with the link scanner.'
        self.assertIn('example.com', translate(text, 'ar'))
        self.assertTrue(translate(text, 'ar').startswith('أدخلت رابطًا'))
        self.assertTrue(translate(text, 'tr').startswith('Bir bağlantı girdin'))


if __name__ == '__main__':
    unittest.main()
