"""share-link-v1: a public report link is made only by its owner, shows a cut-down copy, and can end."""
from session_login import login_id
import json
import unittest
from datetime import timedelta
from unittest.mock import patch

import test_task_ownership  # noqa: F401  (sets up the test database)
from extensions import db
from models import User
from services import public_share, saved_reports


def plain(**extra):
    return {'tone': 'caution', 'label': 'BE CAREFUL', 'headline': 'Be careful with this link',
            'summary': 'It was sent to ali@example.invalid from https://bad.example/reset?token=abc123.',
            'url': {'prefix': 'https://', 'host': 'bad.example', 'rest': '/reset?token=abc123'},
            'reasons': [{'tone': 'warn', 'title': 'A short link hides where it goes',
                         'detail': 'https://bad.example/reset?token=abc123 looks like bank.example but is a different site.'}],
            'checks': [{'name': 'Threat lists', 'state': 'ok', 'result': 'Not listed'}],
            'actions': ['Secret action'], 'share_text': 'shared text', 'tally': '1 fine'} | extra


class PublicShareTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = test_task_ownership._import_production_app()[1].app
        with cls.app.app_context():
            db.create_all()

    def setUp(self):
        from models import AuthRateLimit, SavedReport, ShareLink
        self.context = self.app.app_context()
        self.context.push()
        AuthRateLimit.query.delete()
        ShareLink.query.delete()
        SavedReport.query.delete()
        User.query.filter(User.email.like('%@share.invalid')).delete(synchronize_session=False)
        db.session.commit()
        self.user = User(username='shareuser', email='u@share.invalid', password_hash='unused', is_verified=True)
        self.other = User(username='shareother', email='o@share.invalid', password_hash='unused', is_verified=True)
        db.session.add_all([self.user, self.other])
        db.session.commit()
        self.report = saved_reports.save(self.user.id, 'domain', plain(url={'prefix': '', 'host': 'bad.example', 'rest': ''}))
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

    def visit(self, path, **headers):
        # The test keeps one app context open; a real visitor's request starts with an empty g.
        from flask import g
        keys = ('_login_user', 'site_language', 'site_language_chosen')
        for key in keys:
            g.pop(key, None)
        response = self.app.test_client().get(path, headers=headers)
        for key in keys:
            g.pop(key, None)
        return response

    def share(self, kind='domain', number=None):
        return self.client.post('/api/shares', json={'kind': kind, 'id': number or self.report.id},
                                headers={'X-CSRFToken': self.csrf()})

    def test_the_owner_makes_a_link_and_anyone_can_open_it(self):
        from models import ShareLink
        made = self.share()
        self.assertEqual(made.status_code, 201)
        url = made.json['url']
        token = url.rsplit('/s/', 1)[1]
        row = ShareLink.query.one()
        self.assertNotIn(token, json.dumps([row.token_hash, row.snapshot]))  # only the hash is kept
        self.assertEqual(row.token_hash, public_share.token_hash(token))
        page = self.visit(f'/s/{token}')
        self.assertEqual(page.status_code, 200)
        self.assertIn('noindex', page.headers['X-Robots-Tag'])
        self.assertEqual(page.headers['Referrer-Policy'], 'no-referrer')
        html = page.get_data(as_text=True)
        self.assertIn('Be careful with this link', html)
        self.assertIn('bad.example', html)
        for private in ('abc123', 'reset?', 'ali@example.invalid', 'shareuser', 'Secret action', 'shared text'):
            self.assertNotIn(private, html)
            self.assertNotIn(private, row.snapshot)

    def test_the_page_follows_the_readers_language(self):
        token = self.share().json['url'].rsplit('/s/', 1)[1]
        arabic = self.visit(f'/s/{token}', **{'Accept-Language': 'ar'}).get_data(as_text=True)
        self.assertIn('dir="rtl"', arabic)
        self.assertIn('لماذا هذه النتيجة', arabic)
        turkish = self.visit(f'/s/{token}', **{'Accept-Language': 'tr'}).get_data(as_text=True)
        self.assertIn('Neleri kontrol ettik', turkish)

    def test_only_the_owners_link_domain_ip_and_url_reports(self):
        with self.client.session_transaction() as session:
            session['_user_id'] = login_id(self.other.id)
        self.assertEqual(self.share().status_code, 400)  # someone else's report
        with self.client.session_transaction() as session:
            session['_user_id'] = login_id(self.user.id)
        email = saved_reports.save(self.user.id, 'email', plain())
        self.assertEqual(self.share('email', email.id).status_code, 400)
        self.assertEqual(self.share('ip', self.report.id).status_code, 400)  # the kind must match the report
        self.assertEqual(self.share('url', 999999).status_code, 400)

    def test_signed_out_visitors_cannot_make_links(self):
        response = self.app.test_client().post('/api/shares', json={'kind': 'domain', 'id': self.report.id})
        self.assertIn(response.status_code, (302, 400, 401))

    def test_stopped_expired_replaced_and_deleted_links_end(self):
        from models import ShareLink
        first = self.share().json
        second = self.share().json  # sharing again ends the first link
        self.assertEqual(self.visit(first['url'].split('localhost')[1]).status_code, 404)
        self.assertEqual(self.visit(second['url'].split('localhost')[1]).status_code, 200)
        self.assertEqual([link['id'] for link in self.client.get('/api/shares').json['links']], [second['id']])
        self.assertEqual(self.client.post(f"/api/shares/{second['id']}/revoke", headers={'X-CSRFToken': self.csrf()}).status_code, 200)
        self.assertEqual(self.visit(second['url'].split('localhost')[1]).status_code, 404)
        third = self.share().json
        row = db.session.get(ShareLink, third['id'])
        row.expires_at = public_share._now() - timedelta(seconds=1)
        db.session.commit()
        self.assertEqual(self.visit(third['url'].split('localhost')[1]).status_code, 404)
        fourth = self.share().json
        saved_reports.delete(self.user, self.report.id)
        self.assertEqual(self.visit(fourth['url'].split('localhost')[1]).status_code, 404)

    def test_an_expired_link_says_so_in_the_readers_language(self):
        page = self.visit('/s/' + 'x' * 24, **{'Accept-Language': 'ar'})
        self.assertEqual(page.status_code, 404)
        self.assertIn('انتهت صلاحية هذا الرابط', page.get_data(as_text=True))

    def test_account_deletion_removes_links(self):
        from models import ShareLink
        from services.account_deletion import delete_account
        self.share()
        delete_account(self.user.id)
        self.assertEqual(ShareLink.query.count(), 0)

    def test_link_making_is_rate_limited(self):
        with patch('services.public_share.create', side_effect=public_share.ShareRefused('x')):
            codes = [self.share().status_code for _ in range(21)]
        self.assertEqual(codes[-1], 429)

    def test_a_link_scan_shares_its_host_only(self):
        from models import Scan, ShareLink
        scan = Scan(url='https://shop.example/pay?order=8812&mail=a@b.example', user_id=self.user.id, status='completed',
                    verdict='harmless', result='saved',
                    raw_report=json.dumps({'local_analysis': {'security_score': 50}, 'deep_analysis': {}}))
        db.session.add(scan)
        db.session.commit()
        made = self.share('url', scan.id)
        self.assertEqual(made.status_code, 201, made.json)
        row = db.session.get(ShareLink, made.json['id'])
        self.assertEqual((row.kind, row.host), ('url', 'shop.example'))
        for private in ('8812', 'order=', 'a@b.example', '/pay'):
            self.assertNotIn(private, row.snapshot)
        Scan.query.filter_by(id=scan.id).delete()
        db.session.commit()

    def test_scrub_keeps_hosts_only(self):
        self.assertEqual(public_share.scrub('Go to hxxps://a.example/x?y=1 or b.example/login now', 200), 'Go to a.example or b.example now')
        self.assertEqual(public_share.scrub('Mail me@x.example', 200), 'Mail [email]')
        self.assertEqual(public_share.scrub('It used TLS 1.3 and TLSv1.2.', 200), 'It used TLS 1.3 and TLSv1.2.')


if __name__ == '__main__':
    unittest.main()
