import unittest
from unittest.mock import Mock, patch
from services.domain_analyzer import DomainAnalyzer

CLEAN = ({'url': 'https://example.com/', 'reputation_only': True},
         {'url': 'https://example.com/', 'osint': {'usom': {'status': 'not_found'}, 'web_risk': {'status': 'not_found'},
                                                  'urlhaus_status': 'not_found'}, 'reputation_only': True}, 'not_found')


def setUpModule():
    # No test here reaches a threat list or a WHOIS server.
    for target, value in (('services.domain_reputation.gather', CLEAN), ('services.domain_analyzer.DomainAnalyzer._whois_age', None)):
        patcher = patch(target, return_value=value)
        patcher.start()
        unittest.addModuleCleanup(patcher.stop)

class DomainWorkspaceTests(unittest.TestCase):
    def analyzer(self):
        a=DomainAnalyzer();a.session=Mock();return a
    def test_invalid_inputs_never_fetch_and_close(self):
        for value in ['127.0.0.1','localhost','example.com/path','https://u:p@example.com','example.com?x=1','a.local','example.com#x']:
            a=self.analyzer();self.assertIn('error',a.analyze_domain(value));a.session.get.assert_not_called();a.session.close.assert_called_once()
    def test_dns_actual_record_type_and_empty_state(self):
        a=self.analyzer();a._json=Mock(side_effect=[{'Status':0,'Answer':[{'type':5,'data':'alias.example.net','TTL':60}] }]+[{'Status':0}]*6)
        rows,status=a._get_dns_records('example.com');self.assertEqual(rows[0]['type'],'CNAME');self.assertEqual(a.dns_evidence['AAAA']['status'],'no_record');self.assertEqual(status,'assessed')
    def test_failure_is_not_absence_or_safe(self):
        a=self.analyzer();a._json=Mock(side_effect=RuntimeError('private-secret'));r=a.analyze_domain('example.com');self.assertEqual(r['assessment']['score'],0);self.assertEqual(r['verdict'],'unknown');self.assertNotIn('private-secret',str(r));self.assertEqual(r['dns_evidence']['A']['status'],'unavailable')
    def test_nxdomain_everywhere_reports_missing_domain(self):
        from requests.exceptions import HTTPError
        a=self.analyzer();rdap404=HTTPError(response=Mock(status_code=404))
        a._json=Mock(side_effect=[{'Status':3}]*7+[{'services':[[['com'],['https://registry.example/']]]},rdap404])
        r=a.analyze_domain('missing-xyz.com')
        self.assertEqual((r['domain_status'],r['verdict'],r['assessment']['score']),('not_found','no_domain',100))
        self.assertEqual(r['findings'][0]['code'],'nxdomain');self.assertIn('NXDOMAIN',' '.join(r['summary']));self.assertIn('no registration record',' '.join(r['summary']))
    def test_existing_domain_without_records_is_not_nxdomain(self):
        a=self.analyzer();a._json=Mock(side_effect=[{'Status':0}]*7+[RuntimeError()])
        r=a.analyze_domain('example.com');self.assertEqual(r['domain_status'],'found');self.assertNotEqual(r['verdict'],'no_domain')
    def test_rdap_server_error_is_unavailable_not_absent(self):
        from requests.exceptions import HTTPError
        a=self.analyzer();a._json=Mock(side_effect=[{'services':[[['com'],['https://registry.example/']]]},HTTPError(response=Mock(status_code=503))])
        self.assertEqual(a._get_whois_info('example.com')['_whois_status'],'unavailable')
    def test_rdap_dates_and_identity(self):
        a=self.analyzer();a._json=Mock(side_effect=[{'services':[[['com'],['https://registry.example/']]]},{'objectClassName':'domain','ldhName':'example.com','events':[{'eventAction':'registration','eventDate':'2000-01-01T00:00:00Z'}]}]);r=a._get_whois_info('example.com');self.assertGreater(r['age_days'],9000);self.assertIsNone(r['days_until_expiry'])
    def test_rdap_wrong_identity_is_unavailable(self):
        a=self.analyzer();a._json=Mock(side_effect=[{'services':[[['com'],['https://registry.example/']]]},{'objectClassName':'domain','ldhName':'other.com'}]);self.assertEqual(a._get_whois_info('example.com')['_whois_status'],'unavailable')
    def test_subdomain_registration_comes_from_its_parent(self):
        # #131: the registry holds badssl.com, not expired.badssl.com; the parent is asked after a 404.
        from requests.exceptions import HTTPError
        boot={'services':[[['com'],['https://registry.example/']]]}
        rdap404=HTTPError(response=Mock(status_code=404))
        found={'objectClassName':'domain','ldhName':'badssl.com','events':[{'eventAction':'registration','eventDate':'2010-01-01T00:00:00Z'}]}
        a=self.analyzer();a._json=Mock(side_effect=[boot,rdap404,found]);r=a._get_whois_info('expired.badssl.com')
        self.assertEqual((r['_whois_status'],r['registered_domain']),('assessed','badssl.com'));self.assertGreater(r['age_days'],5000)
        self.assertEqual([c.args[0] for c in a._json.call_args_list[1:]],['https://registry.example/domain/expired.badssl.com','https://registry.example/domain/badssl.com'])
        # A registrable name that isn't registered stops before the suffix: one request, not found.
        a=self.analyzer();a._json=Mock(side_effect=[boot,rdap404]);self.assertEqual(a._get_whois_info('missing-xyz.com')['_whois_status'],'not_found')
        self.assertEqual(a._json.call_count,2)
        # A registered name is never relabelled, and at most three names are asked.
        a=self.analyzer();a._json=Mock(side_effect=[boot,{'objectClassName':'domain','ldhName':'example.com'}]);self.assertNotIn('registered_domain',a._get_whois_info('example.com'))
        a=self.analyzer();a._json=Mock(side_effect=[boot,rdap404,rdap404,rdap404]);self.assertEqual(a._get_whois_info('a.b.c.d.example.com')['_whois_status'],'not_found');self.assertEqual(a._json.call_count,4)
        # Missing from DNS: an unregistered example.co.uk never asks co.uk.
        a=self.analyzer();a.dns_evidence={'A':{'status':'not_found'}};a._json=Mock(side_effect=[{'services':[[['uk'],['https://registry.example/']]]},rdap404])
        self.assertEqual(a._get_whois_info('example.co.uk')['_whois_status'],'not_found');self.assertEqual(a._json.call_count,2)
    def test_responses_closed_on_bad_json(self):
        a=self.analyzer();response=a.session.get.return_value;response.status_code=200;response.json.return_value=[]
        with self.assertRaises(ValueError):a._json('https://dns.google/resolve',{})
        response.close.assert_called_once()
    def test_unicode_normalization(self):
        self.assertEqual(DomainAnalyzer.normalize('bücher.de'),'xn--bcher-kva.de')
    def test_multiple_spf_and_chunks(self):
        evidence={'TXT':{'status':'completed','records':[{'type':'TXT','name':'example.com.','value':'"v=spf1 " "include:a.example ~all"'},{'type':'TXT','name':'example.com.','value':'v=spf1 include:b.example ~all'},{'type':'TXT','name':'other.com.','value':'v=spf1 -all'}]}}
        r=DomainAnalyzer.spf_observation('example.com',evidence)
        self.assertEqual(r['status'],'multiple_records');self.assertEqual(len(r['records']),2)
    def test_transient_retry_once(self):
        from requests.exceptions import Timeout
        a=self.analyzer();a._json=Mock(side_effect=[Timeout(),{'Status':0}]);self.assertEqual(a._dns_json('example.com','A'),{'Status':0});self.assertEqual(a._json.call_count,2)
    def test_policy_denial_never_retried(self):
        from services.safe_http import UnsafeTargetError
        a=self.analyzer();a._json=Mock(side_effect=UnsafeTargetError('private'))
        with self.assertRaises(UnsafeTargetError):a._dns_json('example.com','A')
        self.assertEqual(a._json.call_count,1)
    def test_dns_failure_reason_redacts_exception(self):
        from services.safe_http import TargetResolutionError
        a=self.analyzer();a._json=Mock(side_effect=TargetResolutionError('private-secret'));a._get_dns_records('example.com');self.assertEqual(a.dns_evidence['A']['reason'],'resolver_connection_dns_failed');self.assertNotIn('private-secret',str(a.dns_evidence))
if __name__=='__main__':unittest.main()
