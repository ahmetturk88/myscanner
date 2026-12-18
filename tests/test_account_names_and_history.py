"""Usernames that look like email addresses, and the website's history controls.

Someone typed their email address into the username box and it then showed in the greeting. Sign-up now refuses
"@" in a username, and older accounts show only the part before "@". The website also gets the app's history
settings: how long reports are kept, and deleting all of them (KVKK: the right to have data deleted).
All names and addresses here are made up.
"""
from datetime import datetime, timezone
from unittest.mock import patch
import unittest

from bs4 import BeautifulSoup

from extensions import db
from models import SavedReport, Scan, User
import test_task_ownership

EMAIL = 'person@example.com'
PASSWORD = 'Original#2026'


class AccountNamesAndHistoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_task_ownership.TaskOwnershipTests.setUpClass()
        cls.production = test_task_ownership.TaskOwnershipTests.production

    @classmethod
    def tearDownClass(cls):
        test_task_ownership.TaskOwnershipTests.tearDownClass()

    def setUp(self):
        self.app = self.production.app
        with self.app.app_context():
            db.drop_all(); db.create_all()
            user = User(username='old.name@example.com', email=EMAIL, is_verified=True)
            user.set_password(PASSWORD); db.session.add(user); db.session.commit()
            self.user_id = user.id
        self.sent = []
        patcher = patch.object(self.production, 'send_email', side_effect=lambda *a, **k: self.sent.append(a) or True)
        patcher.start(); self.addCleanup(patcher.stop)

    def tearDown(self):
        with self.app.app_context():
            db.session.remove(); db.drop_all()

    def client(self, signed_in=True):
        client = self.app.test_client()
        client.csrf = BeautifulSoup(client.get('/login').data, 'html.parser').find('meta', {'name': 'csrf-token'})['content']
        if signed_in:
            client.post('/login', data={'email': EMAIL, 'password': PASSWORD, 'csrf_token': client.csrf})
        return client

    def test_sign_up_refuses_an_email_address_as_the_username(self):
        client = self.client(signed_in=False)
        page = client.post('/register', data={'username': 'someone@example.org', 'email': 'someone@example.org',
                                              'password': 'Another#2026x', 'confirm_password': 'Another#2026x',
                                              'csrf_token': client.csrf}, follow_redirects=True).get_data(as_text=True)
        self.assertIn('Your username can’t be an email address.', page)
        with self.app.app_context():
            self.assertEqual(User.query.count(), 1)
        arabic = client.get('/register?lang=ar').get_data(as_text=True)
        self.assertIn('pattern="[^@]+"', arabic)

    def test_an_old_email_username_shows_only_the_part_before_the_at_sign(self):
        with self.app.app_context():
            user = db.session.get(User, self.user_id)
            self.assertEqual(user.display_name, 'old.name')
            self.assertEqual(User(username='plain').display_name, 'plain')
            self.assertEqual(User(username='@').display_name, 'there')
        client = self.client()
        for path in ('/', '/dashboard-v2'):
            page = client.get(path, follow_redirects=True).get_data(as_text=True)
            self.assertNotIn('old.name@example.com', page, path)
            self.assertIn('old.name', page, path)
        # The profile's account details still list the username as it is; its heading and the menu don't.
        profile = BeautifulSoup(client.get('/profile').data, 'html.parser')
        self.assertEqual(profile.find('h1').get_text(strip=True), 'old.name')
        self.assertEqual(profile.find(class_='shell-username').get_text(strip=True), 'old.name')
        client.post('/forgot-password', data={'email': EMAIL, 'csrf_token': client.csrf})
        self.assertTrue(self.sent)
        self.assertNotIn('old.name@example.com', ' '.join(str(part) for part in self.sent[-1][1:]))

    def _reports(self):
        with self.app.app_context():
            db.session.add(Scan(url='https://example.com/', verdict='clean', result='clean', status='completed', user_id=self.user_id))
            db.session.add(SavedReport(user_id=self.user_id, kind='email', target='example.com', tone='safe',
                                       plain='{}', created_at=datetime.now(timezone.utc).replace(tzinfo=None)))
            db.session.commit()

    def test_the_profile_page_sets_how_long_history_is_kept(self):
        client = self.client()
        page = BeautifulSoup(client.get('/profile').data, 'html.parser')
        self.assertEqual(page.find('input', {'name': 'days', 'checked': True})['value'], 'standard')
        reply = client.post('/account/history-settings', data={'days': '30', 'csrf_token': client.csrf}, follow_redirects=True)
        self.assertIn('Saved. This applies in the app too.', reply.get_data(as_text=True))
        with self.app.app_context():
            self.assertEqual(db.session.get(User, self.user_id).history_days, 30)
        page = BeautifulSoup(client.get('/profile').data, 'html.parser')
        self.assertEqual(page.find('input', {'name': 'days', 'checked': True})['value'], '30')
        client.post('/account/history-settings', data={'days': '7', 'csrf_token': client.csrf})
        with self.app.app_context():
            self.assertEqual(db.session.get(User, self.user_id).history_days, 30, 'only the offered choices')
        client.post('/account/history-settings', data={'days': 'standard', 'csrf_token': client.csrf})
        with self.app.app_context():
            self.assertIsNone(db.session.get(User, self.user_id).history_days)

    def test_deleting_all_history_needs_the_box_ticked(self):
        self._reports()
        client = self.client()
        reply = client.post('/account/history-clear', data={'csrf_token': client.csrf}, follow_redirects=True)
        self.assertIn('Tick the box', reply.get_data(as_text=True))
        with self.app.app_context():
            self.assertEqual(Scan.query.count(), 1)
        reply = client.post('/account/history-clear', data={'understand': 'yes', 'csrf_token': client.csrf}, follow_redirects=True)
        self.assertIn('Your history was deleted, in the app too.', reply.get_data(as_text=True))
        with self.app.app_context():
            self.assertEqual(Scan.query.count(), 0)
            self.assertEqual(SavedReport.query.count(), 0)

    def test_history_forms_need_sign_in_and_the_form_token(self):
        self._reports()
        anonymous = self.client(signed_in=False)
        anonymous.post('/account/history-clear', data={'understand': 'yes', 'csrf_token': anonymous.csrf})
        client = self.client()
        client.post('/account/history-clear', data={'understand': 'yes'})  # no form token: refused
        with self.app.app_context():
            self.assertEqual(Scan.query.count(), 1)

    def test_the_history_card_is_translated(self):
        client = self.client()
        arabic = client.get('/profile?lang=ar').get_data(as_text=True)
        self.assertIn('احذف التقارير تلقائيًا بعد', arabic)
        self.assertIn('احذف كل السجل', arabic)
        turkish = client.get('/profile?lang=tr').get_data(as_text=True)
        self.assertIn('Tüm geçmişi sil', turkish)


if __name__ == '__main__':
    unittest.main()
