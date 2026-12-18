"""The history keeps every tool's checks, says what kind each one is, and never keeps passwords or messages."""
from session_login import login_id
import json
import unittest
from unittest.mock import patch

import test_task_ownership  # noqa: F401  (sets up the test database)
from extensions import db
from models import User
from services import saved_reports


def plain(tone='caution', host='example.com', **extra):
    return {'tone': tone, 'label': 'X', 'headline': 'Something to look at', 'summary': 'Summary.',
            'url': {'prefix': '', 'host': host, 'rest': ' · IPv4'}, 'reasons': [], 'actions': [], 'checks': []} | extra


class SavedReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = test_task_ownership._import_production_app()[1].app
        with cls.app.app_context():
            db.create_all()

    def setUp(self):
        from models import AuthRateLimit, SavedReport, Scan
        self.context = self.app.app_context()
        self.context.push()
        AuthRateLimit.query.delete()
        SavedReport.query.delete()
        Scan.query.filter(Scan.url.like('https://history.example/%')).delete(synchronize_session=False)
        User.query.filter(User.email.like('%@history.invalid')).delete(synchronize_session=False)
        db.session.commit()
        self.user = User(username='historyuser', email='u@history.invalid', password_hash='unused', is_verified=True)
        self.other = User(username='historyother', email='o@history.invalid', password_hash='unused', is_verified=True)
        db.session.add_all([self.user, self.other])
        db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as session:
            session['_user_id'] = login_id(self.user.id)
            session['_fresh'] = True

    def tearDown(self):
        db.session.remove()
        self.context.pop()

    def csrf(self):
        from flask import g
        g.pop('csrf_token', None)
        page = self.client.get('/message-check').get_data(as_text=True)
        return page.split('name="csrf-token" content="')[1].split('"')[0]

    def test_every_tool_but_passwords_is_saved_with_its_kind(self):
        from models import SavedReport
        self.assertIsNone(saved_reports.save(self.user.id, 'password', plain()))
        self.assertIsNone(saved_reports.save(self.user.id, 'unknown_tool', plain()))
        self.assertIsNone(saved_reports.save(self.user.id, 'email', {'no': 'headline'}))
        row = saved_reports.save(self.user.id, 'ip', plain(host='203.0.113.9'))
        self.assertEqual((row.kind, row.target, row.tone), ('ip', '203.0.113.9', 'caution'))
        self.assertEqual(saved_reports.save(self.user.id, 'subdomain_discovery', plain()).kind, 'subdomains')
        self.assertEqual(SavedReport.query.count(), 2)

    def test_a_message_keeps_its_verdict_never_the_message(self):
        from models import SavedReport
        message = plain(tone='danger', host='Message', ai_summary='Ali says pay 500 TL to TR12 3456',
                        ai_reasons=['It quotes 0532 123 45 67'], share_text='Careful')
        saved_reports.save(self.user.id, 'message', message, source_key='message:abc')
        saved_reports.save(self.user.id, 'message', message | {'tone': 'caution'}, source_key='message:abc')
        row = SavedReport.query.one()  # the same message checked again replaces its entry
        self.assertEqual((row.kind, row.target, row.tone), ('message', '', 'caution'))
        for private in ('Ali', '0532', 'TR12', 'ai_summary', 'Careful'):
            self.assertNotIn(private, row.plain)

    def test_the_quick_tools_save_through_their_endpoint(self):
        from models import SavedReport
        result = {'ip': '8.8.8.8', 'plain': plain(host='8.8.8.8')}
        with patch('app.IPAnalyzer') as analyzer, patch('services.ip_report_view.plain_ip_report', return_value=result['plain']):
            analyzer.return_value.analyze_ip.return_value = dict(result)
            response = self.client.post('/api/check-ip', json={'ip': '8.8.8.8'}, headers={'X-CSRFToken': self.csrf()})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(SavedReport.query.filter_by(user_id=self.user.id, kind='ip').count(), 1)

    def test_the_history_mixes_tools_and_only_shows_your_own(self):
        from models import Scan
        db.session.add(Scan(url='https://history.example/a', user_id=self.user.id, status='completed', verdict='harmless',
                            result='URL analysis: completed. Verdict: harmless.'))
        db.session.commit()
        saved_reports.save(self.user.id, 'email', plain(tone='danger', host='bad.example'))
        theirs = saved_reports.save(self.other.id, 'domain', plain())
        data = self.client.get('/api/reports/recent').get_json()['reports']
        kinds = {(r['kind'], r['kind_label'], r['verdict']) for r in data}
        self.assertIn(('link', 'Link', 'harmless'), kinds)
        self.assertIn(('email', 'Email address', 'high_risk'), kinds)
        self.assertNotIn('domain', {r['kind'] for r in data})
        mine = next(r for r in data if r['kind'] == 'email')
        self.assertEqual(mine['href'], f'/reports/saved/{mine["id"]}')
        self.assertEqual(self.client.get(f'/reports/saved/{theirs.id}').status_code, 404)
        self.assertEqual(self.client.get(f'/api/reports/saved/{theirs.id}').status_code, 404)
        page = self.client.get(mine['href']).get_data(as_text=True)
        self.assertIn('Email address', page)
        self.assertIn('Something to look at', page)
        only = self.client.get('/api/reports/recent?kind=email').get_json()['reports']
        self.assertEqual([r['kind'] for r in only], ['email'])
        # The older app's list stays links only, so it never opens a saved report as a link scan.
        self.assertTrue(all('kind' not in r for r in self.client.get('/api/recent_scans').get_json()['scans']))

    def test_delete_one_report_or_the_whole_account(self):
        from models import SavedReport
        row = saved_reports.save(self.user.id, 'qr', plain())
        theirs = saved_reports.save(self.other.id, 'qr', plain())
        token = self.csrf()
        self.assertEqual(self.client.post(f'/api/reports/saved/{theirs.id}/delete', headers={'X-CSRFToken': token}).status_code, 404)
        self.assertEqual(self.client.post(f'/api/reports/saved/{row.id}/delete', headers={'X-CSRFToken': token}).status_code, 200)
        self.assertIsNone(db.session.get(SavedReport, row.id))
        saved_reports.save(self.other.id, 'ssl', plain())
        from services.account_deletion import delete_account
        self.assertTrue(delete_account(self.other.id))
        self.assertEqual(SavedReport.query.filter_by(user_id=self.other.id).count(), 0)

    def test_reports_older_than_a_year_are_pruned(self):
        from datetime import datetime, timedelta, timezone
        from models import SavedReport
        row = saved_reports.save(self.user.id, 'domain', plain())
        row.created_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=366)
        db.session.commit()
        saved_reports.save(self.user.id, 'domain', plain())
        self.assertEqual(saved_reports.prune(), 1)
        self.assertEqual(SavedReport.query.count(), 1)

    def test_queued_jobs_save_when_they_finish(self):
        from models import SavedReport
        from services import evidence_jobs
        with patch.dict(evidence_jobs.RUNNERS, {'site': lambda params, user_id: {'plain': plain(host='shop.example')}}):
            out = evidence_jobs.run_evidence_job('site', {}, self.user.id)
        self.assertEqual(out['status'], 'completed')
        row = SavedReport.query.filter_by(user_id=self.user.id).one()
        self.assertEqual((row.kind, row.target), ('site', 'shop.example'))
        self.assertEqual(json.loads(row.plain)['headline'], 'Something to look at')

    def test_the_whole_report_is_kept_and_reopens_on_its_tool_page(self):
        result = {'email': 'a@bad.example', 'plain': plain(tone='danger', host='bad.example'), 'dns_evidence': {'mx': 'x'},
                  'ai_receipt': 'old', 'pdf_receipt': 'old',
                  '_pdf_source': {'email': 'a@bad.example', 'domain': 'bad.example', 'verdict': 'risky'}}
        row = saved_reports.save(self.user.id, 'email', result['plain'], result=result)
        self.assertNotIn('"old"', row.result)  # receipts are never kept: they are made afresh
        page = self.client.get(f'/reports/saved/{row.id}')
        self.assertEqual((page.status_code, page.headers['Location']), (302, f'/email-check?report={row.id}'))
        self.assertEqual(self.client.get(f'/reports/saved/{row.id}?summary=1').status_code, 200)
        data = self.client.get(f'/api/reports/saved/{row.id}').get_json()
        self.assertEqual(data['result']['dns_evidence'], {'mx': 'x'})
        self.assertNotIn('_pdf_source', data['result'])
        for key in ('ai_receipt', 'pdf_receipt'):
            self.assertIsInstance(data['result'][key], str)
            self.assertNotEqual(data['result'][key], 'old')
        self.assertIn('saved_view.js', self.client.get(f'/email-check?report={row.id}').get_data(as_text=True))

    def test_a_kept_message_report_has_nothing_of_the_message(self):
        result = {'plain': plain(tone='danger', host='Message', ai_summary='Ali'), 'text': 'Ali: pay 500 TL', 'token': 'signed',
                  'numbers': [{'shown': '0532 *** ** 67'}], 'sender': 'Ali', 'links': [{'shown': 'bad.example'}]}
        row = saved_reports.save(self.user.id, 'message', result['plain'], source_key='message:x', result=result)
        for private in ('pay 500', 'signed', '0532', 'Ali'):
            self.assertNotIn(private, row.result)
        self.assertIn('bad.example', row.result)

    def test_clear_history_and_choose_how_long_it_is_kept(self):
        from datetime import datetime, timedelta, timezone
        from models import SavedReport, Scan
        old = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=40)
        db.session.add_all([Scan(url='https://history.example/old', user_id=self.user.id, status='completed', verdict='harmless', result='x', date_posted=old),
                            Scan(url='https://history.example/new', user_id=self.user.id, status='completed', verdict='harmless', result='x'),
                            Scan(url='https://history.example/run', user_id=self.user.id, status='running', verdict='pending', result='x', date_posted=old)])
        db.session.commit()
        row = saved_reports.save(self.user.id, 'ip', plain())
        row.created_at = old
        db.session.commit()
        saved_reports.save(self.user.id, 'ip', plain())
        theirs = saved_reports.save(self.other.id, 'ip', plain())
        token = self.csrf()
        self.assertEqual(self.client.post('/api/account/history', json={'days': 7}, headers={'X-CSRFToken': token}).status_code, 400)
        self.assertEqual(self.client.post('/api/account/history', json={'days': 30}, headers={'X-CSRFToken': token}).get_json()['days'], 30)
        self.assertEqual(saved_reports.prune_chosen(), 2)  # the old scan and the old report; a running scan stays
        urls = {s.url for s in Scan.query.filter_by(user_id=self.user.id)}
        self.assertEqual(urls, {'https://history.example/new', 'https://history.example/run'})
        self.assertEqual(SavedReport.query.filter_by(user_id=self.user.id).count(), 1)
        self.assertEqual(self.client.post('/api/account/history/clear', headers={'X-CSRFToken': token}).get_json()['deleted'], 2)
        self.assertEqual(SavedReport.query.filter_by(user_id=self.user.id).count(), 0)
        self.assertIsNotNone(db.session.get(SavedReport, theirs.id))  # nobody else's history is touched


if __name__ == '__main__':
    unittest.main()
