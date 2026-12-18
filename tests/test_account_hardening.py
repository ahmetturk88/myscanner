"""Account review before the live account test: a password change signs out every browser, sign-up and sign-in
never tell whether an address has an account, and failed sign-ins never log the address."""
from unittest.mock import patch
import unittest

from bs4 import BeautifulSoup

from extensions import db
from models import User
import test_task_ownership

EMAIL = 'person@example.com'
PASSWORD = 'Original#2026'


class AccountHardeningTests(unittest.TestCase):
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
            user = User(username='person', email=EMAIL, is_verified=True)
            user.set_password(PASSWORD); db.session.add(user); db.session.commit()
            self.user_id = user.id
        self.sent = []
        patcher = patch.object(self.production, 'send_email', side_effect=lambda *a, **k: self.sent.append(a) or True)
        patcher.start(); self.addCleanup(patcher.stop)

    def tearDown(self):
        with self.app.app_context():
            db.session.remove(); db.drop_all()

    def client(self):
        client = self.app.test_client()
        client.csrf = BeautifulSoup(client.get('/login').data, 'html.parser').find('meta', {'name': 'csrf-token'})['content']
        return client

    def sign_in(self, client, remember=False):
        data = {'email': EMAIL, 'password': PASSWORD, 'csrf_token': client.csrf, **({'remember': 'on'} if remember else {})}
        return client.post('/login', data=data)

    def signed_in(self, client):
        return client.get('/profile').status_code == 200

    def test_a_password_reset_signs_out_every_browser_and_remember_me_cookie(self):
        thief = self.client()
        self.sign_in(thief, remember=True)
        self.assertTrue(self.signed_in(thief))
        thief.delete_cookie('session')
        self.assertTrue(self.signed_in(thief), 'the remember-me cookie alone signs in')
        # The owner resets the password from another browser.
        owner = self.client()
        owner.post('/forgot-password', data={'email': EMAIL, 'csrf_token': owner.csrf})
        link = '/reset-password/' + self.sent[-1][2].split('/reset-password/')[1].split()[0]
        owner.post(link, data={'password': 'Changed#2026x', 'confirm_password': 'Changed#2026x', 'csrf_token': owner.csrf})
        self.assertFalse(self.signed_in(thief), 'the old session is signed out')
        thief.delete_cookie('session')
        self.assertFalse(self.signed_in(thief), 'the old remember-me cookie is refused too')

    def test_a_session_with_only_the_bare_id_is_refused(self):
        client = self.client()
        with client.session_transaction() as session:
            session['_user_id'] = str(self.user_id); session['_fresh'] = True
        self.assertFalse(self.signed_in(client))
        with client.session_transaction() as session:
            session['_user_id'] = f'{self.user_id}:{"0" * 24}'
        self.assertFalse(self.signed_in(client))

    def test_sign_up_answers_the_same_for_a_taken_address_and_tells_only_its_owner(self):
        client = self.client()
        form = {'username': 'newcomer', 'email': EMAIL, 'password': 'Another#2026x', 'confirm_password': 'Another#2026x',
                'csrf_token': client.csrf}
        taken = client.post('/register', data=form, follow_redirects=True).get_data(as_text=True)
        self.assertNotIn('already registered', taken)
        self.assertIn('Account created!', taken)
        self.assertEqual(self.sent[-1][0], EMAIL)
        self.assertEqual(self.sent[-1][1], 'Someone tried to sign up to MyScanner with your email')
        with self.app.app_context():
            self.assertEqual(User.query.count(), 1)
            self.assertTrue(User.query.one().check_password(PASSWORD), 'nothing about the account changed')
        fresh = self.client()
        new = fresh.post('/register', data=dict(form, email='new@example.com', csrf_token=fresh.csrf), follow_redirects=True)
        self.assertIn('Account created!', new.get_data(as_text=True))

    def test_sign_up_with_an_unverified_address_sends_a_new_verification_link(self):
        with self.app.app_context():
            db.session.get(User, self.user_id).is_verified = False; db.session.commit()
        client = self.client()
        client.post('/register', data={'username': 'again', 'email': EMAIL, 'password': 'Another#2026x',
                                       'confirm_password': 'Another#2026x', 'csrf_token': client.csrf})
        self.assertIn('/verify/', self.sent[-1][2])

    def test_unknown_addresses_cost_a_real_password_check_and_never_reach_the_log(self):
        client = self.client()
        with patch.object(User, 'waste_password_check') as waste, self.assertLogs(self.app.logger, 'WARNING') as logs:
            client.post('/login', data={'email': 'ghost@example.com', 'password': 'Whatever#1', 'csrf_token': client.csrf})
        waste.assert_called_once()
        self.assertNotIn('ghost@example.com', '\n'.join(logs.output))
        with patch.object(User, 'waste_password_check') as waste:
            client.post('/login', data={'email': EMAIL, 'password': 'Wrong#2026x', 'csrf_token': client.csrf})
            response = self.app.test_client().post('/api/mobile/v1/auth/login', json={'email': 'ghost@example.com', 'password': 'x'})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(waste.call_count, 1, 'only the unknown address wastes a check; a wrong password already did the work')
        User.waste_password_check('anything')  # and the real one runs without error

    def test_get_id_carries_a_mark_that_changes_with_the_password(self):
        with self.app.app_context():
            user = db.session.get(User, self.user_id)
            before = user.get_id()
            self.assertTrue(before.startswith(f'{self.user_id}:'))
            self.assertIs(User.from_login_id(before), user)
            user.set_password('Changed#2026x')
            self.assertNotEqual(user.get_id(), before)
            self.assertIsNone(User.from_login_id(before))
            for bad in ('', 'abc:def', f'{self.user_id}', '999:x'):
                self.assertIsNone(User.from_login_id(bad))


if __name__ == '__main__':
    unittest.main()
