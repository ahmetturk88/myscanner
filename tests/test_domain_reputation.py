"""domain-evidence-v3: the domain lookup gives a verdict from the threat lists and the name, without opening the site."""
import unittest
from unittest.mock import Mock, patch

from services import domain_reputation
from services.domain_analyzer import DomainAnalyzer
from services.domain_report_view import plain_domain_report
from services.report_i18n import translate_plain


def gathered(domain, usom='not_found', web_risk='not_found', urlhaus='not_found', host='not_found'):
    from services.url_analyzer import URLDeepAnalyzer
    url = 'https://' + domain + '/'
    analyzer = URLDeepAnalyzer()
    try:
        local = {'url': url, 'domain': domain, 'structure': analyzer.analyze_url_structure(url),
                 'phishing': analyzer.check_phishing_indicators(url), 'is_shortened': False, 'reputation_only': True}
    finally:
        analyzer.session.close()
    deep = {'url': url, 'reputation_only': True,
            'osint': {'usom': {'status': usom}, 'web_risk': {'status': web_risk, 'threat_types': ['SOCIAL_ENGINEERING'] if web_risk == 'matched' else []},
                      'urlhaus': urlhaus == 'matched', 'urlhaus_status': urlhaus, 'details': []}}
    return local, deep, host


class JudgeTests(unittest.TestCase):
    def test_a_fake_bank_name_is_caught_without_any_list(self):
        found = domain_reputation.judge('garanti-bbva-giris.com', gathered('garanti-bbva-giris.com'), 10)
        self.assertIn(found['verdict'], ('suspicious', 'high_risk'))
        self.assertIn('brand_in_name', found['codes'])
        self.assertEqual(found['brand'], 'Garanti BBVA')
        self.assertEqual(found['lists'], {'usom': 'not_found', 'web_risk': 'not_found', 'urlhaus': 'not_found'})
        cheap = domain_reputation.judge('ziraat-destek.top', gathered('ziraat-destek.top'), 10)
        self.assertEqual(cheap['verdict'], 'high_risk')

    def test_a_listed_domain_is_malicious(self):
        found = domain_reputation.judge('kargo-takip.example', gathered('kargo-takip.example', usom='matched'), 400)
        self.assertEqual(found['verdict'], 'malicious')
        self.assertIn('usom_listed', found['codes'])

    def test_an_old_ordinary_domain_raises_nothing(self):
        found = domain_reputation.judge('example.com', gathered('example.com'), 9000)
        self.assertEqual(found['codes'], [])
        self.assertTrue(found['established'])

    def test_official_brands(self):
        self.assertEqual(domain_reputation.official_brand('akbank.com'), 'Akbank')
        self.assertEqual(domain_reputation.official_brand('www.akbank.com'), 'Akbank')
        self.assertIsNone(domain_reputation.official_brand('akbank-giris.com'))
        self.assertIsNone(domain_reputation.official_brand('example.com'))


def dns_answers(kind_values):
    """_json replies for the 7 DNS lookups, in DomainAnalyzer.KINDS order."""
    from services.domain_analyzer import KINDS
    types = {v: k for k, v in KINDS.items()}
    return [{'Status': 0, 'Answer': [{'type': types[kind], 'data': value, 'TTL': 60} for value in kind_values.get(kind, [])]}
            for kind in KINDS.values()]


RDAP = [{'services': [[['com'], ['https://registry.example/']]]},
        {'objectClassName': 'domain', 'ldhName': 'garanti-bbva-giris.com',
         'events': [{'eventAction': 'registration', 'eventDate': '2026-12-01T00:00:00Z'}]}]


class LookupTests(unittest.TestCase):
    def lookup(self, domain, replies, **lists):
        analyzer = DomainAnalyzer()
        analyzer.session = Mock()
        analyzer._json = Mock(side_effect=replies)
        with patch('services.domain_reputation.gather', return_value=gathered(domain, **lists)), \
                patch('services.domain_reputation.hosting', return_value={'ip': '203.0.113.5', 'org': 'Example Hosting', 'country': 'Germany'}):
            return analyzer.analyze_domain(domain)

    def test_a_new_fake_bank_domain(self):
        replies = dns_answers({'A': ['203.0.113.5']}) + RDAP + [{'Status': 0, 'Answer': [{'type': 16, 'data': '"v=DMARC1; p=none"'}]}]
        result = self.lookup('garanti-bbva-giris.com', replies)
        self.assertIn('brand_in_name', result['reputation']['codes'])
        self.assertEqual(result['email_protection'], {'spf': 'not_found', 'dmarc': 'none'})
        plain = plain_domain_report(result)
        self.assertIn(plain['tone'], ('caution', 'danger'))
        self.assertIn('It uses Garanti BBVA’s name', [r['title'] for r in plain['reasons']])
        self.assertEqual({c['name']: c['result'] for c in plain['checks']}['Name'], 'Imitates Garanti BBVA')
        self.assertEqual({c['name']: c['result'] for c in plain['checks']}['Hosted in'], 'Germany')
        turkish = translate_plain(plain, 'tr')
        self.assertIn('Garanti BBVA adını kullanıyor', [r['title'] for r in turkish['reasons']])

    def test_a_listed_domain_is_dangerous(self):
        replies = dns_answers({'A': ['203.0.113.5']}) + RDAP + [{'Status': 3}]
        result = self.lookup('garanti-bbva-giris.com', replies, web_risk='matched')
        plain = plain_domain_report(result)
        self.assertEqual((plain['tone'], plain['label']), ('danger', 'DANGEROUS'))
        self.assertEqual(plain['reasons'][0]['title'], 'Google lists it as a scam')
        self.assertEqual({c['name']: c['result'] for c in plain['checks']}['Threat lists'], 'Listed')

    def test_a_missing_domain_skips_the_lists(self):
        from requests.exceptions import HTTPError
        replies = [{'Status': 3}] * 7 + [RDAP[0], HTTPError(response=Mock(status_code=404))]
        result = self.lookup('garanti-bbva-giris.com', replies)
        self.assertEqual(result['reputation'], {'status': 'not_applicable'})
        self.assertEqual(plain_domain_report(result)['label'], 'NOT A REAL DOMAIN')

    def test_whois_only_for_registries_without_rdap(self):
        analyzer = DomainAnalyzer()
        analyzer.session = Mock()
        analyzer._json = Mock(side_effect=dns_answers({'A': ['203.0.113.5']}) + [{'services': [[['com'], ['https://r.example/']]]}, {'Status': 3}])
        with patch('services.domain_reputation.gather', return_value=gathered('example.com.tr')), \
                patch.object(DomainAnalyzer, '_whois_age', return_value={'registration_source': 'WHOIS', 'age_days': 4000}) as whois:
            result = analyzer.analyze_domain('example.com.tr')
        whois.assert_called_once()
        self.assertEqual((result['coverage']['whois'], result['age_days'], result['registration_source']), ('assessed', 4000, 'WHOIS'))
        analyzer = DomainAnalyzer()
        analyzer.session = Mock()
        analyzer._json = Mock(side_effect=dns_answers({'A': ['203.0.113.5']}) + [RuntimeError(), {'Status': 3}])
        with patch('services.domain_reputation.gather', return_value=gathered('example.com')), \
                patch.object(DomainAnalyzer, '_whois_age') as whois:
            self.assertEqual(analyzer.analyze_domain('example.com')['coverage']['whois'], 'unavailable')
        whois.assert_not_called()  # an RDAP outage is not a registry without RDAP

    def test_threat_lists_that_fail_never_fail_the_lookup(self):
        analyzer = DomainAnalyzer()
        analyzer.session = Mock()
        analyzer._json = Mock(side_effect=dns_answers({}) + RDAP + [{'Status': 3}])
        with patch('services.domain_reputation.gather', side_effect=RuntimeError('secret')):
            result = analyzer.analyze_domain('garanti-bbva-giris.com')
        self.assertEqual(result['reputation']['status'], 'unavailable')
        self.assertNotIn('secret', str(result))
        self.assertEqual({c['name']: c['result'] for c in plain_domain_report(result)['checks']}['Threat lists'], 'Not checked')


def plain(**reputation):
    base = {'status': 'assessed', 'verdict': 'unknown', 'codes': [], 'brand': None, 'malware_host': 'not_found',
            'lists': {'usom': 'not_found', 'web_risk': 'not_found', 'urlhaus': 'not_found'}, 'established': False}
    official = reputation.pop('official', None)
    return plain_domain_report({'domain': 'example.com', 'verdict': 'unknown', 'coverage': {'whois': 'assessed'}, 'age_days': 9000,
                                'dns': [{'type': 'A'}], 'reputation': {**base, **reputation}, 'official_brand': official})


class SummaryTests(unittest.TestCase):
    def test_official_domain(self):
        report = plain(official='Akbank')
        self.assertEqual((report['tone'], report['label'], report['headline']), ('safe', 'OFFICIAL DOMAIN', 'The official domain of Akbank'))
        self.assertEqual(translate_plain(report, 'tr')['headline'], 'Akbank resmi alan adı')

    def test_clean_lists_are_said_out_loud(self):
        report = plain()
        self.assertEqual(report['tone'], 'safe')
        self.assertIn('Not on any threat list', [r['title'] for r in report['reasons']])
        partial = plain(lists={'usom': 'not_found', 'web_risk': 'unavailable', 'urlhaus': 'not_found'})
        self.assertNotIn('Not on any threat list', [r['title'] for r in partial['reasons']])

    def test_malware_links_on_an_established_site_are_not_a_verdict(self):
        self.assertEqual(plain(malware_host='matched', established=True)['tone'], 'safe')  # a big platform hosting users' files
        self.assertEqual(plain(malware_host='matched')['label'], 'DANGEROUS')


if __name__ == '__main__':
    unittest.main()
