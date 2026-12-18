"""The URL judge in shadow mode: which scans it sees, what it is sent, and that its answer stays behind the scenes."""
from session_login import login_id
import json
import unittest
from unittest.mock import patch

import test_task_ownership  # noqa: F401  (sets up the test database)
from extensions import db
from models import User
from services import url_judge

RAW = {
    'local_analysis': {'urlvet': {'rank': 0}},
    'deep_analysis': {'page_content': {'title': 'Garanti BBVA Giriş - call 0532 123 45 67', 'scam_signals': ['login_form']},
                      'behavior': {'final_url': 'https://garanti-giris.example/login?session=SECRET123'},
                      'whois': {'age_days': 12}},
    'aggregate_assessment': {'verdict': 'suspicious', 'reasons': [{'code': 'new_domain', 'message': 'The site was registered less than a year ago.'}]},
}
URL = 'https://garanti-giris.example/tr/login?email=person@mail.example&token=SECRET123#frag'


def answer(**fields):
    return json.dumps({'kind': 'bank', 'impersonated_brand': 'Garanti BBVA', 'verdict': 'malicious',
                       'reasons': ['A bank login on an unrelated address.']} | fields)


class JudgeTests(unittest.TestCase):
    def test_the_same_scans_are_sampled_and_zero_turns_it_off(self):
        with patch.dict('os.environ', {'URL_JUDGE_PERCENT': '20'}):
            self.assertEqual(sum(url_judge.sampled(i) for i in range(1000)), 200)
            self.assertTrue(url_judge.sampled(119))
            self.assertFalse(url_judge.sampled(120))
        with patch.dict('os.environ', {'URL_JUDGE_PERCENT': '0'}):
            self.assertFalse(any(url_judge.sampled(i) for i in range(100)))
        with patch.dict('os.environ', {'URL_JUDGE_PERCENT': 'lots'}):
            self.assertFalse(url_judge.sampled(1))

    def test_the_provider_never_gets_the_query_string_or_personal_data(self):
        seen = {}

        def ask(system, text, image):
            seen.update(system=system, text=text, image=image)
            return answer()
        result, provider = url_judge.judge(URL, RAW, text='Sign in. Card 4111 1111 1111 1111, mail person@mail.example', ask=ask)
        self.assertEqual((result['verdict'], result['brand'], result['kind'], provider), ('malicious', 'Garanti BBVA', 'bank', 'test'))
        for secret in ('SECRET123', 'token=', 'email=', 'frag', 'person@mail.example', '4111 1111', '45 67'):
            self.assertNotIn(secret, seen['text'])
        self.assertIn('garanti-giris.example/tr/login', seen['text'])
        self.assertIn('"final_address": "garanti-giris.example/login"', seen['text'])
        self.assertIn('"domain_age_days": 12', seen['text'])
        self.assertIn('untrusted data', seen['system'] + seen['text'])

    def test_only_a_valid_answer_counts(self):
        self.assertIsNone(url_judge.parse('nope'))
        self.assertIsNone(url_judge.parse('{"verdict": "fine"}'))
        parsed = url_judge.parse(answer(kind='spaceship', impersonated_brand='null', reasons=['a', 3, 'b', 'c', 'd']))
        self.assertEqual((parsed['kind'], parsed['brand'], parsed['reasons']), ('other', None, ['a', 'b', 'c']))
        self.assertEqual(url_judge.judge(URL, RAW, ask=lambda *a: 1 / 0), (None, ''))

    def test_an_adult_page_is_judged_without_its_screenshot(self):
        raw = {'deep_analysis': {'page_content': {'scam_signals': ['adult_content']}}}
        with patch('services.url_screenshot.screenshot_path') as path:
            self.assertIsNone(url_judge.screenshot(5, raw))
            path.assert_not_called()

    def test_sides(self):
        self.assertTrue(url_judge.agrees('high_risk', 'malicious'))
        self.assertTrue(url_judge.agrees('harmless', 'harmless'))
        self.assertFalse(url_judge.agrees('harmless', 'malicious'))
        self.assertFalse(url_judge.agrees('suspicious', 'harmless'))


class StoredTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = test_task_ownership._import_production_app()[1].app
        with cls.app.app_context():
            db.create_all()

    def setUp(self):
        from models import Scan, UrlJudgement
        self.context = self.app.app_context()
        self.context.push()
        UrlJudgement.query.delete()
        Scan.query.filter(Scan.url.like('https://judge.example/%')).delete(synchronize_session=False)
        User.query.filter(User.email.like('%@judge.invalid')).delete(synchronize_session=False)
        db.session.commit()
        self.user = User(username='judgeuser', email='u@judge.invalid', password_hash='unused', is_verified=True)
        db.session.add(self.user)
        db.session.commit()
        self.scan = Scan(url='https://judge.example/a?x=1', user_id=self.user.id, status='completed', verdict='harmless',
                         result='x', raw_report=json.dumps(RAW))
        db.session.add(self.scan)
        db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as session:
            session['_user_id'] = login_id(self.user.id)
            session['_fresh'] = True

    def tearDown(self):
        db.session.remove()
        self.context.pop()

    def test_the_task_records_once_and_never_touches_the_scan(self):
        from models import UrlJudgement
        import tasks
        scan_id = self.scan.id
        env = {'URL_JUDGE_PERCENT': '100', 'MESSAGE_CHECK_AI': '1'}
        with patch.dict('os.environ', env), patch('services.url_screenshot.rendered_text', return_value='Login'), \
                patch('services.url_judge.judge', return_value=(url_judge.parse(answer()), 'gemini')) as judge:
            self.assertEqual(tasks.judge_url_scan.run(scan_id)['status'], 'recorded')
            self.assertEqual(tasks.judge_url_scan.run(scan_id)['status'], 'skipped')  # a retry asks no one
        self.assertEqual(judge.call_count, 1)
        row = UrlJudgement.query.filter_by(scan_id=scan_id).one()
        self.assertEqual((row.scanner_verdict, row.ai_verdict, row.brand, row.provider), ('harmless', 'malicious', 'Garanti BBVA', 'gemini'))
        db.session.expire_all()
        from models import Scan
        self.assertEqual(db.session.get(Scan, scan_id).verdict, 'harmless')  # the result people see is unchanged
        with patch.dict('os.environ', {'URL_JUDGE_PERCENT': '100', 'MESSAGE_CHECK_AI': '0'}), \
                patch('services.url_judge.judge') as off:
            UrlJudgement.query.delete()
            db.session.commit()
            self.assertEqual(tasks.judge_url_scan.run(scan_id)['status'], 'skipped')
        off.assert_not_called()

    def test_queueing_never_fails_the_scan(self):
        import tasks
        with patch.dict('os.environ', {'URL_JUDGE_PERCENT': '100'}), \
                patch.object(tasks.judge_url_scan, 'delay', side_effect=RuntimeError('no broker')):
            tasks.queue_url_judge(7)  # no exception
        with patch.dict('os.environ', {'URL_JUDGE_PERCENT': '0'}), patch.object(tasks.judge_url_scan, 'delay') as delay:
            tasks.queue_url_judge(7)
        delay.assert_not_called()

    def test_admin_page_and_deletion(self):
        from flask import g
        from models import UrlJudgement
        url_judge.record(self.scan, url_judge.parse(answer()), 'gemini')
        self.assertEqual(self.client.get('/admin/url-judge').status_code, 404)
        self.user.is_admin = True
        db.session.commit()
        g.pop('_login_user', None)
        page = self.client.get('/admin/url-judge').get_data(as_text=True)
        self.assertIn('Judged: <b>1</b>', page)
        self.assertIn('judge.example', page)
        self.assertNotIn('x=1', page)
        self.assertIn('imitates Garanti BBVA', page)
        from services.account_deletion import delete_account
        self.assertTrue(delete_account(self.user.id))
        self.assertEqual(UrlJudgement.query.count(), 0)

    def test_old_rows_are_pruned(self):
        from datetime import datetime, timedelta, timezone
        from models import UrlJudgement
        row = url_judge.record(self.scan, url_judge.parse(answer()), 'gemini')
        row.created_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=91)
        db.session.commit()
        self.assertEqual(url_judge.prune(), 1)
        self.assertEqual(UrlJudgement.query.count(), 0)


if __name__ == '__main__':
    unittest.main()
