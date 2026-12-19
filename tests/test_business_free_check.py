"""MyScanner İşletme free check: domain input, counts without names, limits, who may open a check, PDF. No network."""
from session_login import login_id
import json
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

from bs4 import BeautifulSoup

import test_task_ownership  # noqa: F401  (sets up the test database)
from extensions import db
from models import AuthRateLimit, BusinessFreeCheck, BusinessLead, User
from services import business_free_check as free
from services.business_free_check_page import CONTENT

T0 = datetime(2026, 12, 19, 9, 0)
OWN = {'NS': ['ns1.hosting.example', 'ns2.hosting.example'], 'A': ['198.51.100.1'], 'AAAA': [], 'MX': []}
IMITATIONS = {'magazam-giris.com', 'magazam.net', 'magazarn.com.tr', 'magazam-odeme.shop'}


def lookalike_probes(existing=IMITATIONS, live=('magazam-giris.com', 'magazam-odeme.shop'), dangerous=('magazam-giris.com',),
                     mine=('magazam.net',), dns_down=False):
    def resolve(name):
        if dns_down:
            return None
        return ['203.0.113.9'] if name in existing else []

    def inspect(name, label):
        return {'live': name in live, 'title': '', 'brand': name in dangerous, 'asks': False}

    def records(name):
        if name == 'magazam.com.tr' or name in mine:
            return OWN
        return {'NS': ['ns.elsewhere.example'], 'A': ['203.0.113.9'], 'AAAA': [], 'MX': []}

    return {'resolve': resolve, 'inspect': inspect, 'records': records, 'ct': lambda label: set()}


def all_probes(**lookalike):
    return {'mail': lambda d: {'status': 'completed', 'spf': 'v=spf1 -all', 'dmarc_policy': 'none', 'protected': False},
            'tls': lambda d: {'valid': True, 'days_remaining': 60, 'issuer': 'Example CA', 'certificate_sha256': 'ab' * 32},
            'registration': lambda d: {'_whois_status': 'assessed', 'days_until_expiry': 20, 'registrar': 'Example',
                                       'expires': '2027-01-08T00:00:00Z'},
            'lookalike': lookalike_probes(**lookalike)}


class CheckTests(unittest.TestCase):
    def test_the_registrable_domain_is_checked(self):
        self.assertEqual(free.normalize('https://shop.Magazam.com.tr/sepet?x=1'), 'magazam.com.tr')
        self.assertEqual(free.normalize('www.magazam.com'), 'magazam.com')
        for bad, code in (('not a domain', 'bad_domain'), ('localhost', 'bad_domain'), ('', 'bad_domain'),
                          ('magazam.blogspot.com', 'shared'), ('magazam.github.io', 'shared')):
            with self.assertRaises(free.FreeCheckError) as raised:
                free.normalize(bad)
            self.assertEqual(str(raised.exception), code, bad)

    def test_look_alikes_are_counted_never_named(self):
        found = free.count_lookalikes('magazam.com.tr', lookalike_probes())
        self.assertEqual(found['state'], 'bad')
        self.assertEqual(found['registered'], 4)
        self.assertEqual(found['maybe_yours'], 1)
        self.assertEqual((found['live'], found['dangerous'], found['inspected']), (2, 1, 3))
        self.assertGreater(found['checked'], 100)
        text = json.dumps(free.run('magazam.com.tr', all_probes()))
        for name in IMITATIONS:
            self.assertNotIn(name, text)
        self.assertNotIn('ab' * 32, text)  # the certificate fingerprint is not kept

    def test_no_conclusion_without_dns_and_ok_when_nothing_is_registered(self):
        self.assertEqual(free.count_lookalikes('magazam.com.tr', lookalike_probes(dns_down=True))['state'], 'na')
        self.assertEqual(free.count_lookalikes('magazam.com.tr', lookalike_probes(existing=set()))['state'], 'ok')
        only_ours = free.count_lookalikes('magazam.com.tr', lookalike_probes(existing={'magazam.net'}, live=()))
        self.assertEqual((only_ours['state'], only_ours['maybe_yours']), ('ok', 1))

    def test_a_broken_check_is_not_checked_never_ok(self):
        def broken(domain):
            raise OSError('down')
        results = free.run('magazam.com.tr', {'mail': broken, 'tls': broken, 'registration': broken,
                                              'lookalike': lookalike_probes(dns_down=True)})
        self.assertEqual({r['state'] for r in results.values()}, {'na'})
        self.assertIsNone(free.score(results))
        self.assertEqual(free.summary(results, CONTENT['en']), CONTENT['en']['summary_partial'])  # never "no problem"

    def test_score_rows_and_what_to_do_in_every_language(self):
        results = free.run('magazam.com.tr', all_probes())
        self.assertEqual(free.problems(results), ['lookalikes', 'mail', 'registration'])
        self.assertEqual(free.score(results), 100 - 30 - 10 - 10)
        self.assertEqual(free.summary(results, CONTENT['tr']), '3 konu ilginizi bekliyor.')
        one = {**results, 'mail': {'state': 'ok'}, 'registration': {'state': 'ok'}}
        self.assertEqual(free.summary(one, CONTENT['en']), '1 item needs your attention.')
        for lang, text in CONTENT.items():
            rows = free.rows(results, text)
            self.assertEqual([r['state'] for r in rows], ['bad', 'warn', 'ok', 'warn'])
            for row in rows:
                for line in row['lines']:
                    self.assertNotIn('{', line, (lang, line))
            self.assertEqual(len(free.todo(results, text)), 3)
            self.assertIn(text['look_hidden'], rows[0]['lines'])
        tr = free.rows(results, CONTENT['tr'])
        self.assertIn('4 taklit ad kayıtlı', tr[0]['lines'][0])
        self.assertIn('DMARC politikası: none (sadece izliyor)', tr[1]['lines'][1])
        self.assertEqual(tr[2]['lines'], ['Geçerli, 60 gün kaldı.'])
        self.assertIn('20 gün sonra bitiyor', tr[3]['lines'][0])

    def test_every_language_has_the_same_page_keys(self):
        page_keys = set(CONTENT['en']) - {key for key in CONTENT['en'] if key.startswith('pdf_')} - {'verdicts'}
        self.assertEqual(set(CONTENT['tr']), set(CONTENT['en']))
        self.assertLessEqual(page_keys, set(CONTENT['ar']))
        for lang in CONTENT:
            self.assertEqual(set(CONTENT[lang]['errors']), set(CONTENT['en']['errors']))


class RouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = test_task_ownership._import_production_app()[1].app
        with cls.app.app_context():
            db.create_all()

    def setUp(self):
        self.client = self.app.test_client()
        with self.app.app_context():
            for model in (BusinessFreeCheck, BusinessLead, AuthRateLimit):
                model.query.delete()
            User.query.filter(User.email.like('%@free.invalid')).delete(synchronize_session=False)
            db.session.commit()
            users = [User(username=name, email=name + '@free.invalid', password_hash='unused', is_verified=name != 'unverified')
                     for name in ('owner', 'other', 'unverified')]
            db.session.add_all(users)
            db.session.commit()
            self.ids = {u.username: u.id for u in users}

    def login(self, name):
        with self.client.session_transaction() as session:
            session['_user_id'] = login_id(self.ids[name])
            session['_fresh'] = True

    def token(self):
        page = BeautifulSoup(self.client.get('/isletme/ucretsiz-kontrol').data, 'html.parser')
        return page.find('input', attrs={'name': 'csrf_token'})['value']

    def start(self, domain='magazam.com.tr'):
        return self.client.post('/isletme/ucretsiz-kontrol?lang=tr', data={'csrf_token': self.token(), 'domain': domain})

    def test_the_page_is_public_but_a_check_needs_a_verified_account(self):
        for lang, words in (('tr', 'Ücretsiz kontrol et'), ('en', 'Sign in'), ('ar', 'تسجيل الدخول')):
            page = self.client.get(f'/isletme/ucretsiz-kontrol?lang={lang}')
            self.assertEqual(page.status_code, 200)
            self.assertIn(CONTENT[lang]['login_needed'], page.get_data(as_text=True))
        self.assertNotIn('name="domain"', self.client.get('/isletme/ucretsiz-kontrol').get_data(as_text=True))
        self.login('unverified')
        self.assertIn(CONTENT['tr']['verify_needed'], self.client.get('/isletme/ucretsiz-kontrol?lang=tr').get_data(as_text=True))
        self.assertIn('/isletme/ucretsiz-kontrol', self.client.get('/sitemap.xml').get_data(as_text=True))
        self.assertIn('/isletme/ucretsiz-kontrol', self.client.get('/isletme?lang=tr').get_data(as_text=True))

    def test_a_check_is_queued_opened_only_by_its_owner_and_finished_by_the_worker(self):
        self.login('owner')
        with patch('celery_app.require_broker'), patch('tasks.business_free_check.apply_async') as send:
            response = self.start('https://www.magazam.com.tr/')
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            row = BusinessFreeCheck.query.one()
            self.assertEqual((row.domain, row.status, row.user_id, row.lang), ('magazam.com.tr', 'queued', self.ids['owner'], 'tr'))
            token, row_id = row.token, row.id
        send.assert_called_once_with(args=[row_id])
        self.assertTrue(response.headers['Location'].endswith('/isletme/ucretsiz-kontrol/' + token))
        waiting = self.client.get(f'/isletme/ucretsiz-kontrol/{token}?lang=tr').get_data(as_text=True)
        self.assertIn('Kontrol ediliyor', waiting)
        self.assertEqual(self.client.get(f'/isletme/ucretsiz-kontrol/{token}/durum').get_json(), {'state': 'queued'})
        self.assertEqual(self.client.get(f'/isletme/ucretsiz-kontrol/{token}/pdf').status_code, 404)
        with self.app.app_context():
            free.finish(row_id, all_probes())
        page = self.client.get(f'/isletme/ucretsiz-kontrol/{token}?lang=tr').get_data(as_text=True)
        self.assertIn('4 taklit ad kayıtlı', page)
        self.assertIn('3 konu ilginizi bekliyor.', page)
        self.assertIn('/isletme/panel?domain=magazam.com.tr', page)
        self.assertIn('src=free-check', page)
        for name in IMITATIONS:
            self.assertNotIn(name, page)
        for lang in ('tr', 'en', 'ar'):
            pdf = self.client.get(f'/isletme/ucretsiz-kontrol/{token}/pdf?lang={lang}')
            self.assertEqual((pdf.status_code, pdf.mimetype), (200, 'application/pdf'))
            self.assertTrue(pdf.data.startswith(b'%PDF'))
        self.login('other')
        for path in ('', '/durum', '/pdf'):
            self.assertEqual(self.client.get(f'/isletme/ucretsiz-kontrol/{token}{path}').status_code, 404)
        self.client.get('/logout')
        with self.client.session_transaction() as session:
            session.clear()
        self.assertEqual(self.client.get(f'/isletme/ucretsiz-kontrol/{token}').status_code, 302)

    def test_three_a_day_and_a_recent_check_is_reused_without_counting(self):
        self.login('owner')
        with patch('celery_app.require_broker'), patch('tasks.business_free_check.apply_async') as send:
            for domain in ('one.com', 'two.com', 'three.com'):
                self.assertEqual(self.start(domain).status_code, 302)
            refused = self.start('four.com')
        self.assertEqual(refused.status_code, 400)
        self.assertIn(CONTENT['tr']['errors']['limit'], refused.get_data(as_text=True))
        self.assertEqual(send.call_count, 3)
        with self.app.app_context():
            row = BusinessFreeCheck.query.filter_by(domain='one.com').one()
            row.status, row.result, row.finished_at = 'done', json.dumps(free.run('one.com', all_probes())), free._now()
            db.session.commit()
        self.login('other')
        with patch('celery_app.require_broker'), patch('tasks.business_free_check.apply_async') as send:
            self.assertEqual(self.start('one.com').status_code, 302)
        send.assert_not_called()
        with self.app.app_context():
            copy = BusinessFreeCheck.query.filter_by(user_id=self.ids['other']).one()
            self.assertEqual((copy.status, copy.reused), ('done', True))
        self.login('owner')  # the reused check did not use one of today's checks, and the limit is per person
        with patch('celery_app.require_broker'), patch('tasks.business_free_check.apply_async'):
            self.assertEqual(self.start('one.com').status_code, 302)

    def test_bad_input_and_a_missing_queue_are_explained(self):
        self.login('owner')
        bad = self.start('magazam.blogspot.com')
        self.assertEqual(bad.status_code, 400)
        self.assertIn(CONTENT['tr']['errors']['shared'], bad.get_data(as_text=True))
        with patch('celery_app.require_broker', side_effect=RuntimeError('no broker')):
            down = self.start()
        self.assertIn(CONTENT['tr']['errors']['unavailable'], down.get_data(as_text=True))
        with self.app.app_context():
            self.assertEqual(BusinessFreeCheck.query.count(), 0)
            self.assertEqual(AuthRateLimit.query.count(), 0)  # nothing counted when the check could not start

    def test_an_unfinished_check_fails_after_ten_minutes(self):
        row = BusinessFreeCheck(token='t', user_id=1, domain='x.com', status='running', created_at=T0)
        self.assertEqual(free.state_of(row, T0 + timedelta(minutes=5)), 'running')
        self.assertEqual(free.state_of(row, T0 + timedelta(minutes=11)), 'failed')

    def test_the_help_form_remembers_the_free_check(self):
        page = self.client.get('/isletme?lang=tr&src=free-check&website=magazam.com.tr').get_data(as_text=True)
        self.assertIn('value="magazam.com.tr"', page)
        with self.client.session_transaction() as session:
            self.assertEqual(session['business_source'], 'free-check')

    def test_account_deletion_removes_free_checks(self):
        from services.account_deletion import _delete_business_data
        with self.app.app_context():
            db.session.add(BusinessFreeCheck(token='gone', user_id=self.ids['owner'], domain='x.com'))
            db.session.commit()
            _delete_business_data(self.ids['owner'], 'owner@free.invalid')
            db.session.commit()
            self.assertEqual(BusinessFreeCheck.query.filter_by(user_id=self.ids['owner']).count(), 0)


if __name__ == '__main__':
    unittest.main()
