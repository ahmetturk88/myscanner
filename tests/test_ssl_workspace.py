"""Offline verified TLS, scope, failure, endpoint and public-target boundary tests."""
import ast
import socket
import ssl
import unittest
from pathlib import Path
from datetime import datetime,timezone,timedelta
from types import SimpleNamespace
from unittest.mock import Mock,MagicMock,patch
from flask import Flask,request,jsonify,render_template
from jinja2 import ChoiceLoader,DictLoader,FileSystemLoader
from bs4 import BeautifulSoup
from services.ssl_analyzer import SSLAnalyzer
from services.safe_http import UnsafeTargetError,TargetResolutionError
ROOT=Path(__file__).resolve().parents[1]
PROFILE={'validation':'domain','organization':None,'key_type':'EC','key_bits':256,'signature_hash':'sha256','weak_key':False,'weak_signature':False,'issued_days_ago':1}

class TLSObservationTests(unittest.TestCase):
    def setUp(self):
        self.validate=patch('services.ssl_analyzer.validate_public_url',return_value=SimpleNamespace(hostname='example.com',port=443)).start()
        self.context=patch('services.ssl_analyzer.ssl.create_default_context').start().return_value
        self.connection=patch('services.ssl_analyzer.public_connection').start().return_value
        self.tls=self.context.wrap_socket.return_value.__enter__.return_value
        now=datetime.now(timezone.utc)
        self.cert={'notBefore':(now-timedelta(days=1)).strftime('%b %d %H:%M:%S %Y GMT'),
                   'notAfter':(now+timedelta(days=90)).strftime('%b %d %H:%M:%S %Y GMT'),
                   'issuer':((('organizationName','Test CA'),),),'subject':((('commonName','example.com'),),),
                   'subjectAltName':(('DNS','example.com'),),'serialNumber':'123'}
        self.tls.getpeercert.side_effect=lambda binary_form=False:b'certbytes' if binary_form else self.cert
        self.tls.version.return_value='TLSv1.3';self.tls.cipher.return_value=('TLS_AES_256_GCM_SHA384','TLSv1.3',256)
        self.profile=patch('services.ssl_analyzer.certificate_profile',return_value=PROFILE).start()
        self.extras=patch.object(SSLAnalyzer,'extra_observations',return_value=({'status':'completed','tested':['TLSv1','TLSv1.1'],'legacy_accepted':[]},
            {'status':'completed','http_available':True,'redirects_to_https':True,'hsts':{'max_age':31536000,'include_subdomains':False,'preload':False}})).start()
        self.addCleanup(patch.stopall)
    def test_verified_handshake_preserves_sni_and_reports_actual_evidence(self):
        r=SSLAnalyzer().analyze_certificate('example.com')
        self.assertTrue(r['valid']);self.assertIsNone(r['grade']);self.assertEqual(r['assessment']['score'],100)
        self.context.wrap_socket.assert_called_once_with(self.connection.__enter__.return_value,server_hostname='example.com')
        self.assertEqual(r['tls_version'],'TLSv1.3');self.assertEqual(len(r['certificate_sha256']),64)
        self.assertEqual(r['subject_names'],['example.com'])
    def test_short_lifetime_warns_without_lowering_coverage_or_fabricating_grade(self):
        self.cert['notAfter']=(datetime.now(timezone.utc)+timedelta(days=5)).strftime('%b %d %H:%M:%S %Y GMT')
        r=SSLAnalyzer().analyze_certificate('example.com');self.assertTrue(r['valid']);self.assertEqual(r['assessment']['score'],100)
        self.assertIsNone(r['grade']);self.assertEqual(r['findings'][0]['severity'],'warning')
    def test_verification_failure_is_invalid_and_never_leaks_details(self):
        self.context.wrap_socket.side_effect=ssl.SSLCertVerificationError('private details')
        r=SSLAnalyzer().analyze_certificate('example.com');self.assertFalse(r['valid']);self.assertEqual(r['status'],'invalid')
        self.assertNotIn('private details',str(r));self.assertNotIn('details_unverified',r)
    def expired_der(self,names=('example.com',),self_signed=True):
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        key=ec.generate_private_key(ec.SECP256R1());subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,names[0])])
        issuer=subject if self_signed else x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME,'Other CA')])
        now=datetime.now(timezone.utc)
        cert=(x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key()).serial_number(255)
              .not_valid_before(now-timedelta(days=400)).not_valid_after(now-timedelta(days=10))
              .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]),critical=False).sign(key,hashes.SHA256()))
        return cert.public_bytes(serialization.Encoding.DER)
    def untrusted_handshake(self,code,der):
        error=ssl.SSLCertVerificationError('private details');error.verify_code=code
        second=MagicMock();tls=second.__enter__.return_value
        tls.getpeercert.return_value=der;tls.version.return_value='TLSv1.2';tls.cipher.return_value=('ECDHE-RSA-AES128-GCM-SHA256','TLSv1.2',128)
        self.context.wrap_socket.side_effect=[error,second]
        return SSLAnalyzer().analyze_certificate('example.com')
    def test_expired_certificate_is_named_and_details_marked_untrusted(self):
        r=self.untrusted_handshake(10,self.expired_der(self_signed=False))
        self.assertEqual((r['valid'],r['status'],r['reason_code'],r['details_unverified']),(False,'invalid','expired',True))
        self.assertEqual(r['findings'][0]['title'],'Certificate has expired');self.assertLess(r['days_remaining'],0)
        checks={c['name']:c['status'] for c in r['checks']}
        self.assertEqual((checks['Validity period'],checks['Hostname identity'],checks['Verified handshake']),('invalid','completed','invalid'))
        self.assertEqual(self.context.verify_mode,ssl.CERT_NONE);self.assertNotIn('private details',str(r))
    def test_self_signed_and_hostname_mismatch_are_named(self):
        r=self.untrusted_handshake(18,self.expired_der(('other.example',)))
        checks={c['name']:c['status'] for c in r['checks']}
        self.assertEqual((r['reason_code'],checks['Chain trust'],checks['Hostname identity']),('self_signed','invalid','invalid'))
        r=self.untrusted_handshake(62,self.expired_der(('*.example.org',),self_signed=False))
        self.assertEqual((r['reason_code'],r['findings'][0]['title']),('hostname_mismatch','Hostname does not match'))
    def test_network_failures_are_unknown_not_invalid(self):
        for error,code in [(socket.timeout(),'connection_timeout'),(OSError('secret'),'tls_unavailable')]:
            self.context.wrap_socket.side_effect=error;r=SSLAnalyzer().analyze_certificate('example.com')
            self.assertIsNone(r['valid']);self.assertEqual(r['reason_code'],code);self.assertNotIn('secret',str(r))
    def test_dns_failure_has_no_socket_and_zero_coverage(self):
        self.validate.side_effect=TargetResolutionError('secret')
        r=SSLAnalyzer().analyze_certificate('example.com');self.assertEqual(r['reason_code'],'dns_unavailable')
        self.context.wrap_socket.assert_not_called();self.assertEqual(r['assessment']['score'],0)
    def test_private_target_propagates_and_no_handshake(self):
        self.validate.side_effect=UnsafeTargetError('blocked')
        with self.assertRaises(UnsafeTargetError):SSLAnalyzer().analyze_certificate('example.com')
        self.context.wrap_socket.assert_not_called()
    def test_malformed_inputs_and_custom_ports_rejected(self):
        for value in (None,'','x'*2049,'https://example.com:444/','ftp://example.com','https://user:pass@example.com'):
            with self.assertRaises((ValueError,UnsafeTargetError)):SSLAnalyzer().analyze_certificate(value)
    def test_missing_or_malformed_certificate_never_claims_valid(self):
        for cert in ({},{'notBefore':'bad','notAfter':'bad'}):
            self.cert=cert;r=SSLAnalyzer().analyze_certificate('example.com');self.assertIsNone(r['valid'])
    def test_private_mixed_addresses_block_before_socket(self):
        with patch('services.ssl_analyzer.validate_public_url', wraps=__import__('services.safe_http',fromlist=['validate_public_url']).validate_public_url),patch('services.safe_http.socket.getaddrinfo',return_value=[(socket.AF_INET,socket.SOCK_STREAM,6,'',('8.8.8.8',443)),(socket.AF_INET,socket.SOCK_STREAM,6,'',('10.0.0.1',443))]):
            with self.assertRaises(UnsafeTargetError):SSLAnalyzer().analyze_certificate('example.com')
        self.context.wrap_socket.assert_not_called()

class V3ObservationTests(unittest.TestCase):
    def certificate(self,policy=None,org=None,key='ec',days_ago=30):
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes,serialization
        from cryptography.hazmat.primitives.asymmetric import ec,rsa
        private=ec.generate_private_key(ec.SECP256R1()) if key=='ec' else rsa.generate_private_key(public_exponent=65537,key_size=1024)
        attrs=[x509.NameAttribute(NameOID.COMMON_NAME,'example.com')]+([x509.NameAttribute(NameOID.ORGANIZATION_NAME,org)] if org else [])
        now=datetime.now(timezone.utc)
        builder=(x509.CertificateBuilder().subject_name(x509.Name(attrs)).issuer_name(x509.Name(attrs)).public_key(private.public_key())
                 .serial_number(7).not_valid_before(now-timedelta(days=days_ago)).not_valid_after(now+timedelta(days=60)))
        if policy:builder=builder.add_extension(x509.CertificatePolicies([x509.PolicyInformation(x509.ObjectIdentifier(policy),None)]),critical=False)
        return builder.sign(private,hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    def test_profile_reads_validation_type_key_and_age(self):
        from services.ssl_analyzer import certificate_profile
        p=certificate_profile(self.certificate('2.23.140.1.2.2','Example A.Ş.'))
        self.assertEqual((p['validation'],p['organization'],p['key_type'],p['key_bits'],p['weak_key'],p['issued_days_ago']),('organization','Example A.Ş.','EC',256,False,30))
        p=certificate_profile(self.certificate('2.23.140.1.2.1','Ignored',days_ago=0))
        self.assertEqual((p['validation'],p['organization'],p['issued_days_ago']),('domain',None,0))
        p=certificate_profile(self.certificate(key='rsa'))  # this OpenSSL refuses to sign with SHA-1, so only the key is weak here
        self.assertEqual((p['validation'],p['key_type'],p['key_bits'],p['weak_key'],p['weak_signature']),('unknown','RSA',1024,True,False))
    def test_hsts_parsing(self):
        from services.ssl_analyzer import parse_hsts
        self.assertEqual(parse_hsts('max-age=31536000; includeSubDomains; preload'),{'max_age':31536000,'include_subdomains':True,'preload':True})
        for value in (None,'','includeSubDomains','max-age=abc'):self.assertIsNone(parse_hsts(value))
    def session(self,pages,error=None):
        """pages: url -> (status, headers); a missing url is a connection error."""
        import requests
        http=Mock()
        def get(url,**kwargs):
            self.assertFalse(kwargs['allow_redirects']);self.assertIn('Mozilla',kwargs['headers']['User-Agent'])
            if url.startswith('http://') and error:raise error
            if url not in pages:raise requests.exceptions.ConnectionError()
            status,headers=pages[url]
            return SimpleNamespace(url=url,status_code=status,headers=headers)
        http.get.side_effect=get;return http
    def test_https_policy_follows_redirects_and_reads_hsts_from_this_site(self):
        from services.ssl_analyzer import https_policy
        http=self.session({'http://example.com/':(301,{'Location':'https://example.com/'}),'https://example.com/':(301,{'Location':'https://www.example.com/'}),
                           'https://www.example.com/':(200,{'Strict-Transport-Security':'max-age=600'})})
        r=https_policy('example.com',session=http)
        self.assertEqual((r['status'],r['redirects_to_https'],r['served_over_http'],r['hsts']['max_age']),('completed',True,False,600));self.assertEqual(http.get.call_count,3)
        http=self.session({'http://example.com/':(200,{}),'https://example.com/':(200,{'Strict-Transport-Security':'max-age=0'})})
        r=https_policy('example.com',session=http)
        self.assertEqual((r['redirects_to_https'],r['served_over_http'],r['hsts']['max_age']),(False,True,0))
        # A blocked script (403/999) over http is not "serving the site unencrypted".
        r=https_policy('example.com',session=self.session({'http://example.com/':(999,{}),'https://example.com/':(200,{})}))
        self.assertEqual((r['status'],r['redirects_to_https'],r['served_over_http'],r['hsts']),('completed',False,False,None))
        # HSTS on another site the redirect lands on is not this site's.
        r=https_policy('example.com',session=self.session({'http://example.com/':(302,{'Location':'https://other.example/'}),'https://other.example/':(200,{'Strict-Transport-Security':'max-age=600'}),
                                                            'https://example.com/':(200,{})}))
        self.assertIsNone(r['hsts'])
    def test_big_page_still_gives_its_headers(self):
        from services.ssl_analyzer import https_policy
        from services.safe_http import ResponseTooLarge
        http=self.session({});big=SimpleNamespace(url='https://example.com/',status_code=200,headers={'Strict-Transport-Security':'max-age=600'})
        def get(url,**kwargs):
            if url.startswith('http://'):return SimpleNamespace(url=url,status_code=301,headers={'Location':'https://example.com/'})
            raise ResponseTooLarge('big',response=big)
        http.get.side_effect=get
        r=https_policy('example.com',session=http);self.assertEqual((r['status'],r['hsts']['max_age']),('completed',600))
    def test_https_policy_without_plain_http_and_private_redirects(self):
        import requests
        from services.ssl_analyzer import https_policy,SSLAnalyzer as A
        r=https_policy('example.com',session=self.session({'https://example.com/':(200,{})},error=requests.exceptions.ConnectionError()))
        self.assertEqual((r['status'],r['http_available'],r['hsts']),('completed',False,None))
        with patch('services.ssl_analyzer.https_policy',side_effect=UnsafeTargetError('private')),patch('services.ssl_analyzer.legacy_protocols',return_value={'status':'completed'}):
            legacy,policy=A().extra_observations('example.com')
        self.assertEqual(policy,{'status':'unavailable'})
    def test_legacy_findings_reach_the_report(self):
        t=TLSObservationTests('test_verified_handshake_preserves_sni_and_reports_actual_evidence');t.setUp()
        t.extras.return_value=({'status':'completed','tested':['TLSv1','TLSv1.1'],'legacy_accepted':['TLSv1']},
                               {'status':'completed','http_available':True,'redirects_to_https':False,'served_over_http':True,'hsts':None})
        r=SSLAnalyzer().analyze_certificate('example.com')
        self.assertEqual([f['title'] for f in r['findings']],['Old TLS versions accepted','Plain http does not redirect'])
        self.assertEqual((r['policy_version'],r['assessment']['score'],r['certificate_profile']['validation']),('ssl-evidence-v3',100,'domain'))
        t.doCleanups()

class EndpointTests(unittest.TestCase):
    def setUp(self):
        tree=ast.parse((ROOT/'app.py').read_text());fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='api_ssl_checker');fn.decorator_list=[]
        self.app=Flask(__name__);self.factory=Mock();ns={'request':request,'jsonify':jsonify,'SSLAnalyzer':self.factory,'UnsafeTargetError':UnsafeTargetError,'log_activity':Mock(),'current_user':SimpleNamespace(username='tester'),'app':self.app}
        exec(compile(ast.fix_missing_locations(ast.Module(body=[fn],type_ignores=[])),'endpoint','exec'),ns)
        self.app.add_url_rule('/api/ssl-checker',view_func=ns['api_ssl_checker'],methods=['POST']);self.client=self.app.test_client()
    def test_bad_payload_cannot_start(self):
        for data in ({},[],{'domain':3},{'domain':'x'*2049}):self.assertEqual(self.client.post('/api/ssl-checker',json=data).status_code,400)
        self.factory.assert_not_called()
    def test_no_store_result_and_private_policy_error(self):
        self.factory.return_value.analyze_certificate.return_value={'valid':None,'status':'unavailable'}
        r=self.client.post('/api/ssl-checker',json={'domain':'example.com'});self.assertEqual(r.status_code,200);self.assertEqual(r.headers['Cache-Control'],'no-store')
        self.factory.return_value.analyze_certificate.side_effect=UnsafeTargetError('secret')
        r=self.client.post('/api/ssl-checker',json={'domain':'example.com'});self.assertEqual(r.status_code,400);self.assertNotIn('secret',r.get_data(as_text=True))
    def test_template_renders_native_assets(self):
        self.app.jinja_loader=ChoiceLoader([DictLoader({'base.html':'{% block head_extra %}{% endblock %}{% block content %}{% endblock %}'}),FileSystemLoader(str(ROOT/'templates'))])
        with self.app.test_request_context('/'):soup=BeautifulSoup(render_template('ssl_checker.html'),'html.parser')
        self.assertTrue(soup.find('script',src=lambda s:s and s.split('?')[0]=='/static/ssl_workspace.js'));self.assertFalse(soup.select('[onclick]'))

if __name__=='__main__':unittest.main()
