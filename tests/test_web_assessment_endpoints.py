"""Production route tests using disposable databases and mocked analyzers."""
import unittest
from unittest.mock import patch
import test_task_ownership
from services.safe_http import UnsafeTargetError

class WebEndpointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_task_ownership.TaskOwnershipTests.setUpClass()
        cls.production=test_task_ownership.TaskOwnershipTests.production
    @classmethod
    def tearDownClass(cls):test_task_ownership.TaskOwnershipTests.tearDownClass()
    def setUp(self):
        test_task_ownership.TaskOwnershipTests.setUp(self)
        self.app.register_error_handler(UnsafeTargetError,self.production.unsafe_scan_target)
        for path,name in [('/api/subdomain-finder','api_subdomain_finder'),('/api/scan-subdomain','api_scan_subdomain'),('/api/scan-qr-url','api_scan_qr_url')]:
            self.app.add_url_rule(path,name,getattr(self.production,name),methods=['POST'])
    def tearDown(self):test_task_ownership.TaskOwnershipTests.tearDown(self)
    def login(self):test_task_ownership.TaskOwnershipTests.sign_in(self,self.admin)

    def test_anonymous_cannot_start_any_analysis(self):
        for path in ['/api/subdomain-finder','/api/scan-subdomain','/api/scan-qr-url']:
            self.assertEqual(self.client.post(path,json={}).status_code,401)

    def test_bad_payloads_and_non_boolean_external_options_are_400(self):
        self.login()
        from extensions import db
        from models import User
        before=db.session.get(User,self.admin).subdomain_finder_remaining
        for path,field in [('/api/subdomain-finder','domain'),('/api/scan-subdomain','domain'),('/api/scan-qr-url','url')]:
            for payload in [None,[],{}, {field:99},{field:'example.com','include_ct':'true'} if path.endswith('finder') else {field:'example.com','include_provider':'false'}]:
                with self.subTest(path=path,payload=payload):self.assertEqual(self.client.post(path,json=payload).status_code,400)

        self.assertEqual(db.session.get(User,self.admin).subdomain_finder_remaining,before)

    def test_discovery_passes_source_choice_and_is_not_cached(self):
        self.login()
        from services.evidence_jobs import run_evidence_job
        with patch('services.evidence_jobs.queue_evidence_job',return_value=({'task_id':'t'},202)) as queued:
            r=self.client.post('/api/subdomain-finder',json={'domain':'example.com','include_ct':False})
        self.assertEqual(r.status_code,202)
        kind,params=queued.call_args.args
        with patch('services.subdomain_finder.SubdomainFinder') as finder:
            finder.return_value.find_subdomains.return_value={'schema_version':2,'results':[]}
            result=run_evidence_job(kind,params,self.owner)['result']
            self.assertEqual(result.pop('plain')['tone'],'info');self.assertIsInstance(result.pop('ai_receipt'),str)  # signed evidence for the AI
            # Takeover names are kept only for the domain's verified owner; this account owns no İşletme domain.
            self.assertEqual(result,{'schema_version':2,'results':[],'takeover':{'count':0,'owner':False,'details':[]}})
            finder.return_value.find_subdomains.assert_called_once_with('example.com',include_ct=False)

    def test_qr_opt_in_is_explicit_and_response_not_cached(self):
        self.login()
        with patch.object(self.production,'QRAnalyzer') as qr:
            qr.return_value.scan_url.return_value={'schema_version':2,'verdict':'unknown'}
            r=self.client.post('/api/scan-qr-url',json={'url':'https://example.com'})
            qr.return_value.scan_url.assert_called_once_with('https://example.com',include_provider=False)
        self.assertEqual(r.status_code,200);self.assertEqual(r.headers['Cache-Control'],'no-store')

    def test_hostname_inspection_normalizes_and_preserves_deep_report(self):
        self.login()
        from services.evidence_jobs import run_evidence_job
        with patch('services.evidence_jobs.queue_evidence_job',return_value=({'task_id':'t'},202)) as queued:
            r=self.client.post('/api/scan-subdomain',json={'domain':'WWW.EXAMPLE.com','include_provider':True})
        self.assertEqual(r.status_code,202)
        kind,params=queued.call_args.args
        self.assertEqual(params['domain'],'www.example.com')
        with patch('services.web_assessment.WebAssessment') as analyzer:
            analyzer.return_value.analyze.return_value={'schema_version':2,'tls':{'status':'completed'}}
            self.assertEqual(run_evidence_job(kind,params,self.owner)['result']['tls']['status'],'completed')
            analyzer.return_value.analyze.assert_called_once_with('https://www.example.com/',include_provider=True)

    def test_analysis_error_has_generic_503_and_does_not_expose_raw_error(self):
        self.login()
        with patch.object(self.production,'QRAnalyzer') as qr:
            qr.return_value.scan_url.side_effect=RuntimeError('sensitive-private-value')
            with patch.object(self.production.app.logger,'exception'):
                r=self.client.post('/api/scan-qr-url',json={'url':'https://example.com'})
        self.assertEqual(r.status_code,503);self.assertNotIn('sensitive',r.json['error'])
