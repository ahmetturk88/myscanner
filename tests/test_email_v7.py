"""email-evidence-v7: threat lists for the domain, provider typos, throwaway domains from the open list, official domains."""
import copy
import os
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from services import disposable_domains
from services.email_assessment import assess_email
from services.email_checker import AdvancedEmailChecker, one_edit_apart, provider_typo
from services.email_report_view import plain_email_report
from services.report_i18n import translate_plain

import test_email_report_view as fixtures


def checks(plain):
    return {c['name']: (c['state'], c['result']) for c in plain['checks']}


class ProviderTypoTests(unittest.TestCase):
    def test_one_letter_off_a_big_provider(self):
        for domain, real in (('gmial.com', 'gmail.com'), ('hotmial.com', 'hotmail.com'), ('outlok.com', 'outlook.com'),
                             ('yandx.com', 'yandex.com'), ('gmai1.com', 'gmail.com'), ('gmaill.com', 'gmail.com'),
                             ('protonmal.com', 'protonmail.com'), ('iclod.com', 'icloud.com')):
            self.assertEqual(provider_typo(domain)[2], real, domain)
        for domain in ('gmail.com', 'ymail.com', 'email.com', 'hotmail.es', 'mynet.com', 'akbank.com', 'garanti.com.tr', 'gmail.github.io'):
            self.assertIsNone(provider_typo(domain), domain)
        self.assertTrue(one_edit_apart('gmial', 'gmail'))
        self.assertFalse(one_edit_apart('gmali', 'gmial'))

    def test_the_name_signal_replaces_the_weaker_ones(self):
        checker = AdvancedEmailChecker.__new__(AdvancedEmailChecker)
        self.assertEqual([s['code'] for s in checker.check_name('gmaill.com')], ['provider_typo'])
        self.assertEqual(checker.check_name('gmial.com')[0]['real'], 'gmail.com')
        valid, _, details = AdvancedEmailChecker.__new__(AdvancedEmailChecker).validate_format('ali@hotmial.com')
        self.assertTrue(valid)
        self.assertEqual(details['suggestions'][0]['suggested'], 'ali@hotmail.com')

    def test_a_young_provider_typo_is_dangerous_an_old_one_is_review(self):
        report = fixtures.report(name_signals=[{'code': 'provider_typo', 'strong': True, 'brand': 'gmail', 'brand_name': 'Gmail', 'real': 'gmail.com'}],
                                 domain_info={'age_days': 20})
        self.assertEqual(assess_email(report)['verdict'], 'dangerous')
        report['domain_info'] = {'age_days': 3000}
        assessment = assess_email(report)
        self.assertEqual(assessment['verdict'], 'review')
        report['assessment'] = assessment
        plain = plain_email_report(report)
        self.assertIn('The domain is one letter off Gmail’s (gmail.com), to pass as a real Gmail address.',
                      [r['detail'] for r in plain['reasons']])
        self.assertIn('gerçek bir Gmail adresi', ' '.join(r['detail'] for r in translate_plain(plain, 'tr')['reasons']))


class ThreatListTests(unittest.TestCase):
    def lists(self, usom='not_found', urlhaus='not_found'):
        checker = AdvancedEmailChecker.__new__(AdvancedEmailChecker)
        with patch('services.usom.check', return_value={'status': usom}), \
                patch('services.urlhaus_feed.check_host', return_value={'status': urlhaus}):
            return checker.check_threat_lists('kargo-takip.example')

    def test_lists_for_the_domain(self):
        clean = self.lists()
        self.assertEqual((clean['is_blacklisted'], clean['coverage_status'], clean['clean_on']), (False, 'completed', ['USOM', 'URLhaus']))
        listed = self.lists(usom='matched')
        self.assertEqual((listed['is_blacklisted'], listed['blacklisted_on']), (True, ['USOM']))
        partial = self.lists(urlhaus='unavailable')
        self.assertEqual((partial['coverage_status'], partial['unavailable_on']), ('partial', ['URLhaus']))

    def test_a_listed_domain_is_dangerous(self):
        report = fixtures.report(blacklist=self.lists(usom='matched'))
        report['assessment'] = assessment = assess_email(report)
        self.assertEqual(assessment['verdict'], 'dangerous')
        plain = plain_email_report(report)
        self.assertEqual(plain['tone'], 'danger')
        self.assertEqual(plain['reasons'][0]['title'], 'Listed as harmful')
        self.assertEqual(checks(plain)['Threat lists'], ('bad', 'Listed'))
        self.assertIn('USOM lists this domain as harmful', plain['summary'])

    def test_clean_lists_and_no_spam_blocklists_are_asked(self):
        report = fixtures.report(blacklist=self.lists())
        report['assessment'] = assess_email(report)
        self.assertEqual(checks(plain_email_report(report))['Threat lists'], ('ok', 'Not listed'))
        checker = AdvancedEmailChecker.__new__(AdvancedEmailChecker)
        checker.redis_client = None
        with patch.object(checker, 'check_dns_records', return_value={'domain_status': 'found', 'mx': {'status': 'found', 'infrastructure': []}}), \
                patch.object(checker, 'check_threat_lists', return_value=self.lists()), \
                patch.object(checker, 'check_domain_info', return_value={'age_days': 4000}), \
                patch.object(checker, 'check_reputation', return_value={'status': 'not_found', 'threat_types': []}):
            result = checker.check_all('iletisim@akbank.com')
        self.assertFalse(hasattr(checker, 'check_blacklists'))  # the spam DNS blocklists are gone for good
        self.assertEqual(result['official_brand'], 'Akbank')


class MalwareLinksTests(unittest.TestCase):
    """email-evidence-v9: URLhaus lists links, not domains, so links found on a domain never make it dangerous."""
    def lists(self, urlhaus):
        return ThreatListTests.lists(self, urlhaus=urlhaus)

    def test_a_urlhaus_host_match_is_malware_links_not_a_listing(self):
        found = self.lists('matched')
        self.assertEqual((found['is_blacklisted'], found['blacklisted_on'], found['malware_links_on']), (False, [], ['URLhaus']))
        self.assertEqual(found['coverage_status'], 'completed')
        shared = self.lists('shared')  # github.com, google.com, example.com…
        self.assertEqual((shared['is_blacklisted'], shared['malware_links_on'], shared['clean_on']), (False, [], ['USOM', 'URLhaus']))

    def test_a_young_domain_with_malware_links_is_be_careful(self):
        report = fixtures.report(blacklist=self.lists('matched'), domain_info={'age_days': 400})
        self.assertEqual(report['assessment']['verdict'], 'review')
        plain = plain_email_report(report)
        self.assertEqual(plain['tone'], 'caution')
        self.assertEqual(checks(plain)['Threat lists'], ('warn', 'Malware links'))
        self.assertIn('Malware links were found on it', [r['title'] for r in plain['reasons']])
        self.assertNotIn('Listed as harmful', [r['title'] for r in plain['reasons']])

    def test_a_long_standing_domain_with_malware_links_is_only_a_note(self):
        report = fixtures.report(blacklist=self.lists('matched'), domain_info={'age_days': 7000})
        self.assertNotEqual(report['assessment']['verdict'], 'dangerous')
        plain = plain_email_report(report)
        self.assertNotEqual(plain['tone'], 'danger')
        self.assertEqual(checks(plain)['Threat lists'], ('info', 'Malware links'))
        self.assertNotIn('Not on threat lists', [r['title'] for r in plain['reasons']])
        for lang in ('tr', 'ar'):
            translated = translate_plain(plain, lang)
            self.assertNotIn('URLhaus recorded', ' '.join(r['detail'] for r in translated['reasons']), lang)

    def test_young_malware_links_are_translated(self):
        plain = plain_email_report(fixtures.report(blacklist=self.lists('matched'), domain_info={'age_days': 400}))
        for lang in ('tr', 'ar'):
            translated = translate_plain(plain, lang)
            self.assertNotIn('Malware links', str(translated['checks']), lang)
            self.assertNotIn('URLhaus recorded', translated['summary'] + ' '.join(r['detail'] for r in translated['reasons']), lang)


class SharedHostTests(unittest.TestCase):
    def test_platforms_brands_and_example_names_are_shared(self):
        from services.urlhaus_feed import shared_host
        for host in ('github.com', 'raw.githubusercontent.com', 'drive.google.com', 'example.com', 'www.example.org', 'evil.test', 'kargo.example'):
            self.assertTrue(shared_host(host), host)
        for host in ('evil-sample.wixsite.com', 'kargo-takip-sample.xyz', '203.0.113.9', ''):
            self.assertFalse(shared_host(host), host)


class OfficialDomainTests(unittest.TestCase):
    def plain(self, policy):
        report = fixtures.report(official_brand='Akbank')
        report['dns']['dmarc'] = {'status': 'found', 'policy': policy}
        report['assessment'] = {'verdict': 'no_indicators', 'missing_checks': []}
        return plain_email_report(report)

    def test_official_domain_with_and_without_fake_mail_blocking(self):
        strict = self.plain('reject')
        self.assertEqual((strict['tone'], strict['label'], strict['headline']), ('safe', 'OFFICIAL DOMAIN', 'The official email domain of Akbank'))
        self.assertEqual([r['title'] for r in strict['reasons']][:2], ['It belongs to Akbank', 'Protected against fake senders'])
        loose = self.plain('none')
        self.assertIn('doesn’t block fakes', loose['summary'])
        self.assertNotIn('Protected against fake senders', [r['title'] for r in loose['reasons']])
        self.assertEqual(translate_plain(strict, 'tr')['headline'], 'Akbank resmi e-posta alan adı')

    def test_a_dangerous_verdict_is_never_hidden_by_the_brand(self):
        report = fixtures.report(official_brand='Akbank')
        report['assessment'] = {'verdict': 'dangerous', 'missing_checks': []}
        self.assertEqual(plain_email_report(report)['tone'], 'danger')


class SlowNameServerTests(unittest.TestCase):
    def test_a_timed_out_lookup_is_tried_once_more(self):
        import dns.resolver
        calls = []

        def resolve(name, kind, lifetime):
            calls.append((name, kind))
            if (name, kind) == ('slow.example', 'MX') and calls.count(('slow.example', 'MX')) == 1:
                raise dns.resolver.LifetimeTimeout(timeout=3, errors=[])
            raise dns.resolver.NoAnswer()
        checker = AdvancedEmailChecker.__new__(AdvancedEmailChecker)
        with patch('services.email_checker.dns.resolver.resolve', side_effect=resolve):
            result = checker.check_dns_records('slow.example')
        self.assertEqual(calls.count(('slow.example', 'MX')), 2)
        self.assertEqual(result['mx']['status'], 'not_found')  # answered on the second try
        with patch('services.email_checker.dns.resolver.resolve', side_effect=dns.resolver.LifetimeTimeout(timeout=3, errors=[])) as slow:
            self.assertEqual(checker.check_dns_records('slow.example')['domain_status'], 'unavailable')
        self.assertLessEqual(slow.call_count, 12)  # never more than one retry per lookup


class LongStandingDomainTests(unittest.TestCase):
    def test_missing_dmarc_on_an_old_domain_is_reported_but_not_a_warning(self):
        # Measured on the server: info@garantiemeklilik.com.tr (24 years old, no DMARC) came out BE CAREFUL.
        lists = {'kind': 'threat_lists', 'coverage_status': 'completed', 'clean_on': ['USOM', 'URLhaus'], 'is_blacklisted': False}
        old = fixtures.report(blacklist=lists, domain_info={'age_days': 8734})
        old['dns']['dmarc'] = {'status': 'not_found'}
        old['assessment'] = assessment = assess_email(old)
        self.assertEqual(assessment['verdict'], 'no_indicators')
        self.assertIn('DMARC record not found.', [f['message'] for f in assessment['findings']])
        plain = plain_email_report(old)
        self.assertEqual(plain['tone'], 'safe')
        self.assertIn('Email from this domain is easy to fake', [r['title'] for r in plain['reasons']])
        self.assertIn('easy to fake', plain['summary'])
        self.assertEqual(checks(plain)['Fake-mail protection'], ('warn', 'No DMARC'))
        young = copy.deepcopy(old)
        young['domain_info'] = {'age_days': 400}
        self.assertEqual(assess_email(young)['verdict'], 'review')


class DisposableListTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        env = patch.dict(os.environ, {'DISPOSABLE_LIST_PATH': os.path.join(folder.name, 'list.txt')})
        env.start()
        self.addCleanup(env.stop)
        disposable_domains._loaded.update(mtime=None, domains=frozenset())

    def download(self, text):
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.iter_content = Mock(return_value=[text.encode()])
        session = Mock()
        session.get.return_value = response
        return disposable_domains.refresh(session)

    def test_the_open_list_and_subdomains(self):
        names = [f'throwaway{i}.example' for i in range(1200)]
        self.assertEqual(self.download('\n'.join(names + ['gmail.com', '# comment', 'bad line'])), 1200)  # never a real provider
        self.assertTrue(disposable_domains.is_disposable('throwaway7.example'))
        self.assertTrue(disposable_domains.is_disposable('inbox.throwaway7.example'))
        self.assertTrue(disposable_domains.is_disposable('10minutemail.com'))  # our own list still counts
        self.assertFalse(disposable_domains.is_disposable('gmail.com'))
        self.assertFalse(disposable_domains.is_disposable('example'))

    def test_a_broken_or_stale_copy_is_not_used(self):
        self.download('\n'.join(f'throwaway{i}.example' for i in range(1200)))
        with self.assertRaises(ValueError):
            self.download('<html>rate limited</html>')
        self.assertTrue(disposable_domains.is_disposable('throwaway7.example'))
        old = time.time() - 30 * 86400
        os.utime(disposable_domains.list_path(), (old, old))
        self.assertFalse(disposable_domains.is_disposable('throwaway7.example'))


if __name__ == '__main__':
    unittest.main()
