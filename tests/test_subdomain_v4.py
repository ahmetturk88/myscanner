"""subdomain-evidence-v4: threat lists per name, takeover evidence, certificate problems, and who sees takeover names."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import test_task_ownership  # noqa: F401  (sets up the test database)
from extensions import db
from models import BusinessDomain, BusinessMember, BusinessWorkspace, User
from services import subdomain_takeover as takeover
from services.simple_report_view import plain_subdomain_report

FAR = 10 ** 12  # a deadline that never passes in a test


def row(host, cname=None, tls=None):
    return {'full_domain': host, 'dns': {'CNAME': {'status': 'completed' if cname else 'no_record', 'values': [cname + '.'] if cname else []}},
            'tls': tls or {'status': 'not_requested'}}


def checks(plain):
    return {c['name']: (c['state'], c['result']) for c in plain['checks']}


class ProviderTests(unittest.TestCase):
    def test_providers_by_cname_suffix(self):
        self.assertEqual(takeover.provider_for('shop-old.azurewebsites.net.')[0], 'Microsoft Azure')
        self.assertEqual(takeover.provider_for('acme.github.io')[0], 'GitHub Pages')
        self.assertEqual(takeover.provider_for('files.s3.amazonaws.com')[0], 'Amazon S3')
        # Other Amazon names can't be claimed by name, and an unknown provider is never a finding.
        self.assertIsNone(takeover.provider_for('my-lb-123.eu-west-1.elb.amazonaws.com'))
        self.assertIsNone(takeover.provider_for('example.netlify.app'))

    def test_missing_target_at_a_registrable_provider_is_evidence(self):
        rows = [row('old.example.com', 'gone.azurewebsites.net'), row('live.example.com', 'live.azurewebsites.net'),
                row('www.example.com', 'example.com')]
        records = {'gone.azurewebsites.net': 'not_found', 'live.azurewebsites.net': 'completed'}
        with patch('services.web_assessment.dns_records', side_effect=lambda name, kinds, deadline: {
                k: {'status': records[name], 'values': []} for k in kinds}):
            self.assertEqual(takeover.check(rows, FAR), 2)
        self.assertEqual(rows[0]['takeover'], {'provider': 'Microsoft Azure', 'target': 'gone.azurewebsites.net', 'evidence': 'cname_target_missing',
                                               'confidence': 'strong'})
        self.assertNotIn('takeover', rows[1])
        self.assertNotIn('takeover', rows[2])

    def test_a_dns_failure_is_not_a_missing_target(self):
        rows = [row('old.example.com', 'gone.azurewebsites.net')]
        with patch('services.web_assessment.dns_records', return_value={'A': {'status': 'unavailable'}, 'AAAA': {'status': 'not_found'}}):
            takeover.check(rows, FAR)
        self.assertNotIn('takeover', rows[0])

    def test_unclaimed_provider_page_is_evidence(self):
        pages = {'http://docs.example.com/': "<h1>404</h1><p>There isn&#39;t a GitHub Pages site here.</p>",
                 'http://blog.example.com/': '<h1>Acme blog</h1>'}

        class Session:
            def __init__(self, **kwargs):
                self.headers = {}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def get(self, url, **kwargs):
                return SimpleNamespace(text=pages.get(url, ''), close=lambda: None)
        rows = [row('docs.example.com', 'acme.github.io'), row('blog.example.com', 'acme-blog.github.io')]
        with patch('services.safe_http.PublicHTTPSession', Session):
            takeover.check(rows, FAR)
        self.assertEqual((rows[0]['takeover']['evidence'], rows[0]['takeover']['confidence']), ('provider_unclaimed_page', 'possible'))
        self.assertNotIn('takeover', rows[1])

    def test_checks_are_bounded(self):
        rows = [row(f'n{i}.example.com', f'n{i}.azurewebsites.net') for i in range(15)]
        with patch('services.web_assessment.dns_records', return_value={'A': {'status': 'completed'}, 'AAAA': {'status': 'completed'}}):
            self.assertEqual(takeover.check(rows, FAR), takeover.MAX_CHECKS)


class ThreatListTests(unittest.TestCase):
    def test_only_the_exact_name_or_a_path_under_it_counts(self):
        rows = [row('bad.example.com'), row('path.example.com'), row('fine.example.com'), row('malware.example.com')]
        usom = {'http://bad.example.com/': {'status': 'matched', 'entry': 'bad.example.com'},
                'http://path.example.com/': {'status': 'matched', 'entry': 'path.example.com/login'},
                # the whole domain listed: that's the domain tool's verdict, not this name's
                'http://fine.example.com/': {'status': 'matched', 'entry': 'example.com'},
                'http://malware.example.com/': {'status': 'not_found'}}
        with patch('services.usom.check', side_effect=lambda url: usom[url]), \
                patch('services.urlhaus_feed.check_host', side_effect=lambda h: {'status': 'matched' if h.startswith('malware') else 'not_found'}):
            status = takeover.threat_lists(rows)
        self.assertEqual(status, {'usom': 'not_found', 'urlhaus': 'not_found'})
        self.assertEqual([r.get('listed_on') for r in rows], [['USOM'], ['USOM'], None, ['URLhaus']])

    def test_missing_lists_are_reported(self):
        with patch('services.usom.check', return_value={'status': 'unavailable'}), \
                patch('services.urlhaus_feed.check_host', return_value={'status': 'unavailable'}):
            self.assertEqual(takeover.threat_lists([row('a.example.com')]), {'usom': 'unavailable', 'urlhaus': 'unavailable'})


class ViewerTests(unittest.TestCase):
    def result(self):
        at_risk = dict(row('old.example.com', 'gone.azurewebsites.net'),
                       takeover={'provider': 'Microsoft Azure', 'target': 'gone.azurewebsites.net', 'evidence': 'cname_target_missing'})
        rows = [at_risk, row('www.example.com')]
        return {'domain': 'example.com', 'results': rows, 'subdomains': {'dns_only': rows}}

    def test_strangers_learn_only_the_count(self):
        result = takeover.for_viewer(self.result(), owner=False)
        self.assertEqual(result['takeover'], {'count': 1, 'owner': False, 'details': []})
        self.assertNotIn('takeover', str(result['results']))
        self.assertNotIn('takeover', str(result['subdomains']))
        plain = plain_subdomain_report(dict(result, total_found=2, total_checked=10, assessment_status='completed'))
        self.assertEqual((plain['tone'], plain['label']), ('caution', 'TAKEOVER RISK'))
        self.assertNotIn('old.example', str(plain))

    def test_the_verified_owner_gets_names_and_evidence(self):
        result = takeover.for_viewer(self.result(), owner=True)
        self.assertEqual(result['takeover']['details'][0]['host'], 'old.example.com')
        plain = plain_subdomain_report(dict(result, total_found=2, total_checked=10, assessment_status='completed'))
        self.assertIn('old[.]example[.]com can be taken over', [r['title'] for r in plain['reasons']])
        self.assertIn('Microsoft Azure', str(plain['reasons']))


class GitHubPagesTests(unittest.TestCase):
    # github.com itself showed GitHub's unclaimed page in our measurement: a verified domain can't be claimed.
    def result(self):
        rows = [dict(row('brandguide.example.com', 'example.github.io'),
                     takeover={'provider': 'GitHub Pages', 'target': 'example.github.io', 'evidence': 'provider_unclaimed_page', 'confidence': 'possible'})]
        return {'domain': 'example.com', 'results': rows, 'total_found': 1, 'total_checked': 10, 'assessment_status': 'completed'}

    def test_possible_findings_never_change_the_verdict_or_reach_strangers(self):
        public = takeover.for_viewer(self.result(), owner=False)
        self.assertEqual(public['takeover'], {'count': 0, 'owner': False, 'details': []})
        plain = plain_subdomain_report(public)
        self.assertEqual(plain['label'], 'DISCOVERY')
        self.assertNotIn('GitHub', str(plain))

    def test_the_owner_gets_advice(self):
        plain = plain_subdomain_report(takeover.for_viewer(self.result(), owner=True))
        self.assertEqual(plain['label'], 'DISCOVERY')
        self.assertIn('brandguide[.]example[.]com points to an unused GitHub Pages address', [r['title'] for r in plain['reasons']])


class PlainReportTests(unittest.TestCase):
    def base(self, **changes):
        data = {'domain': 'example.com', 'total_found': 5, 'active_count': 3, 'total_checked': 120, 'assessment_status': 'completed',
                'wildcard': {'detected': False}, 'lists': {'usom': 'not_found', 'urlhaus': 'not_found'}, 'listed': [],
                'takeover': {'count': 0, 'owner': False, 'details': []}, 'certificate_problems': []}
        data.update(changes)
        return plain_subdomain_report(data)

    def test_clean_discovery_stays_informational(self):
        plain = self.base()
        self.assertEqual((plain['tone'], plain['label']), ('info', 'DISCOVERY'))
        rows = checks(plain)
        self.assertEqual((rows['On threat lists'], rows['Takeover risk'], rows['Certificate problems']),
                         (('ok', 'None'), ('ok', 'None found'), ('ok', 'None')))

    def test_listed_subdomain_is_danger_and_named(self):
        plain = self.base(listed=['pay.example.com'])
        self.assertEqual((plain['tone'], plain['label'], plain['headline']), ('danger', 'LISTED SUBDOMAIN', '1 subdomain is listed as harmful'))
        self.assertIn('pay[.]example[.]com', plain['reasons'][0]['detail'])
        self.assertEqual(checks(plain)['On threat lists'], ('bad', '1'))

    def test_certificate_problems(self):
        plain = self.base(certificate_problems=[{'host': 'old.example.com', 'problem': 'invalid'},
                                                {'host': 'shop.example.com', 'problem': 'expires_soon', 'days': 3}])
        self.assertEqual(plain['tone'], 'info')
        # Mail and VPN names often don't serve a matching certificate: a fact, not an alarm.
        self.assertEqual(checks(plain)['Certificate problems'], ('info', '2'))
        self.assertIn('Certificates that don’t verify', [r['title'] for r in plain['reasons']])

    def test_missing_lists_are_partly_checked(self):
        self.assertEqual(checks(self.base(lists={'usom': 'unavailable', 'urlhaus': 'not_found'}))['On threat lists'], ('na', 'Partly checked'))


class OwnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = test_task_ownership._import_production_app()[1].app
        with cls.app.app_context():
            db.create_all()

    def setUp(self):
        from datetime import datetime, timezone
        with self.app.app_context():
            for model in (BusinessMember, BusinessDomain, BusinessWorkspace):
                model.query.delete()
            User.query.filter(User.email.like('%@sub.invalid')).delete(synchronize_session=False)
            db.session.commit()
            users = [User(username=n + 'sub', email=n + '@sub.invalid', password_hash='unused', is_verified=True)
                     for n in ('owner', 'teammate', 'invited', 'stranger')]
            db.session.add_all(users)
            db.session.commit()
            self.ids = {u.username[:-3]: u.id for u in users}
            workspace = BusinessWorkspace(owner_id=self.ids['owner'], name='Acme', status='pilot')
            db.session.add(workspace)
            db.session.commit()
            now = datetime.now(timezone.utc).replace(tzinfo=None)
            db.session.add_all([BusinessDomain(workspace_id=workspace.id, domain='example.com', token='t1', verified_at=now),
                                BusinessDomain(workspace_id=workspace.id, domain='pending.com', token='t2'),
                                BusinessMember(workspace_id=workspace.id, email='teammate@sub.invalid', user_id=self.ids['teammate'],
                                               token='m1', accepted_at=now),
                                BusinessMember(workspace_id=workspace.id, email='invited@sub.invalid', user_id=self.ids['invited'], token='m2')])
            db.session.commit()

    def test_owner_and_accepted_teammate_only_for_verified_domains(self):
        from services.business import verified_owner
        with self.app.app_context():
            self.assertTrue(verified_owner(self.ids['owner'], 'example.com'))
            self.assertTrue(verified_owner(self.ids['owner'], 'shop.example.com'))
            self.assertTrue(verified_owner(self.ids['teammate'], 'example.com'))
            self.assertFalse(verified_owner(self.ids['invited'], 'example.com'))
            self.assertFalse(verified_owner(self.ids['stranger'], 'example.com'))
            self.assertFalse(verified_owner(self.ids['owner'], 'pending.com'))
            self.assertFalse(verified_owner(self.ids['owner'], 'badexample.com'))
            self.assertFalse(verified_owner(None, 'example.com'))


if __name__ == '__main__':
    unittest.main()
