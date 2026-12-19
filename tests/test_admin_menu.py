"""The admin menu: every admin page in one place, shown only to admin accounts."""
from session_login import login_id
import re
import unittest

from flask import g

import test_task_ownership  # noqa: F401  (sets up the test database)
from extensions import db
from models import User


class AdminMenuTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = test_task_ownership._import_production_app()[1].app
        with cls.app.app_context():
            db.create_all()

    def setUp(self):
        self.context = self.app.app_context()
        self.context.push()
        User.query.filter(User.email.like('%@adminmenu.invalid')).delete(synchronize_session=False)
        db.session.commit()
        self.user = User(username='menuuser', email='u@adminmenu.invalid', password_hash='unused', is_verified=True)
        db.session.add(self.user)
        db.session.commit()
        self.client = self.app.test_client()

    def tearDown(self):
        db.session.remove()
        self.context.pop()

    def sign_in(self):
        with self.client.session_transaction() as session:
            session['_user_id'] = login_id(self.user.id)
            session['_fresh'] = True

    def test_visitors_and_users_never_see_it(self):
        self.assertNotIn('admin-menu', self.client.get('/terms').get_data(as_text=True))
        self.sign_in()
        self.assertNotIn('admin-menu', self.client.get('/terms').get_data(as_text=True))

    def test_an_admin_sees_every_admin_page_and_each_opens(self):
        self.user.is_admin = True
        db.session.commit()
        self.sign_in()
        page = self.client.get('/terms').get_data(as_text=True)
        menu = page.split('class="admin-menu"', 1)[1].split('</details>', 1)[0]
        links = re.findall(r'href="(/[^"]+)"', menu)
        self.assertEqual(len(links), 11)
        pages = {rule.rule for rule in self.app.url_map.iter_rules()
                 if rule.rule.startswith('/admin') and 'GET' in rule.methods and '<' not in rule.rule
                 and rule.rule not in ('/admin/proxy-info', '/admin/logs/export', '/admin/runtime-info')}
        self.assertEqual(set(links), pages)  # a new admin page must be added to the menu
        for link in links:
            g.pop('_login_user', None)
            self.assertEqual(self.client.get(link).status_code, 200, link)


if __name__ == '__main__':
    unittest.main()
