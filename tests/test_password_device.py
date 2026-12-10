"""The website's password check runs in the browser; the server builds the report from results only."""
import unittest

import test_task_ownership  # noqa: F401  (sets up the test database)
from extensions import db
from models import User
from services.password_analyzer import PasswordAnalyzer, device_summary, pattern_codes, turkish_words
from services.simple_report_view import guess_time, plain_password_report


def body(**changes):
    data = {'length': 12, 'rank': 1, 'guesses_log10': 6.2, 'patterns': ['turkish', 'regex'], 'pwned': {'status': 'found', 'count': 120}}
    data.update(changes)
    return data


class DeviceSummaryTests(unittest.TestCase):
    def test_results_build_the_same_report(self):
        result = device_summary(body())
        self.assertEqual(result['verdict'], 'exposed')
        self.assertEqual(result['local_strength']['strength'], 'Weak')
        self.assertEqual([f['code'] for f in result['local_strength']['findings']], ['regex', 'turkish'])
        self.assertIn('never left your device', result['privacy']['server_processing'])
        plain = plain_password_report(result)
        self.assertEqual(plain['label'], 'LEAKED')
        self.assertIn('It uses common Turkish words', [r['title'] for r in plain['reasons']])
        self.assertIn({'name': 'Time to guess', 'state': 'warn', 'result': '2 minutes'}, plain['checks'])
        self.assertEqual(plain['share_text'], '')

    def test_unknown_strength_and_skipped_leak_check(self):
        result = device_summary(body(rank=None, guesses_log10=None, patterns=[], pwned={'status': 'skipped'}))
        self.assertEqual((result['local_strength']['status'], result['pwned']['status']), ('unavailable', 'skipped'))
        self.assertEqual(plain_password_report(result)['label'], 'NOT SURE')

    def test_malformed_results_are_refused(self):
        for bad in (None, [], body(length=0), body(length=129), body(length=True), body(rank=5), body(rank=True),
                    body(guesses_log10='9'), body(patterns=['password']), body(patterns='turkish'),
                    body(pwned={'status': 'found'}), body(pwned={'status': 'found', 'count': 0}), body(pwned={'status': 'maybe'}),
                    body(pwned='found')):
            with self.assertRaises(ValueError, msg=repr(bad)):
                device_summary(bad)

    def test_guess_time_in_plain_words(self):
        self.assertEqual(guess_time(2), 'Less than a second')
        self.assertEqual(guess_time(4), '1 second')
        self.assertEqual(guess_time(8), '2 hours')
        self.assertEqual(guess_time(11), '3 months')
        self.assertEqual(guess_time(12.5), '10 years')
        self.assertEqual(guess_time(20), 'Centuries')
        self.assertIsNone(guess_time(None))

    def test_turkish_and_personal_patterns(self):
        words = turkish_words()
        self.assertIn('galatasaray', words)
        from zxcvbn import zxcvbn
        self.assertIn('turkish', pattern_codes(zxcvbn('Fenerbahce1907', user_inputs=words)['sequence']))
        self.assertIn('personal', pattern_codes(zxcvbn('ahmet88!', user_inputs=['ahmet88'] + words)['sequence'], personal={'ahmet88'}))

    def test_older_app_path_also_knows_turkish_words(self):
        result = PasswordAnalyzer().comprehensive_analysis('galatasaray123', check_breaches=False)
        self.assertIn('turkish', [f['code'] for f in result['local_strength']['findings']])
        self.assertNotIn('galatasaray', repr(result))


class EndpointTests(unittest.TestCase):
    def test_summary_endpoint_takes_results_never_a_password(self):
        app = test_task_ownership._import_production_app()[1].app
        with app.app_context():
            db.create_all()
            User.query.filter_by(email='pd@pw.invalid').delete()
            db.session.commit()
            user = User(username='pduser', email='pd@pw.invalid', password_hash='unused', is_verified=True)
            db.session.add(user)
            db.session.commit()
            client = app.test_client()
            with client.session_transaction() as session:
                session['_user_id'] = str(user.id)
                session['_fresh'] = True
            from flask import g
            g.pop('csrf_token', None)
            page = client.get('/password-check').get_data(as_text=True)
            self.assertIn('data-hints="pduser"', page)  # the email name 'pd' is too short to matter
            self.assertIn('vendor/zxcvbn-4.4.2.js', page)
            self.assertNotIn('MYSCANNER_AI_WIDGET = true', page)
            token = page.split('name="csrf-token" content="')[1].split('"')[0]
            reply = client.post('/api/password-summary', json=body(), headers={'X-CSRFToken': token})
            self.assertEqual(reply.status_code, 200)
            self.assertEqual(reply.headers['Cache-Control'], 'no-store')
            self.assertEqual(reply.get_json()['plain']['label'], 'LEAKED')
            self.assertNotIn('ai_receipt', reply.get_json())
            refused = client.post('/api/password-summary', json={'password': 'hunter2'}, headers={'X-CSRFToken': token})
            self.assertEqual(refused.status_code, 400)
            db.session.remove()


if __name__ == '__main__':
    unittest.main()
