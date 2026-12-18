"""#98: the full technical evidence is for experts and stays English, as in the app (#87); its heading,
the "for experts" note and the page's own buttons follow the page language."""
from session_login import login_id
import re
import unittest
from pathlib import Path

from bs4 import BeautifulSoup

from extensions import db
from models import User
import test_task_ownership

ROOT = Path(__file__).resolve().parent.parent
PAGES = {'/ip-check': 'ip-tech', '/domain-lookup': 'domain-tech', '/email-check': 'email-tech', '/file-scanner': 'file-tech',
         '/password-check': 'password-tech', '/site-scanner': 'site-tech', '/ssl-checker': 'ssl-tech'}
ARABIC = re.compile(r'[؀-ۿ]')
TURKISH = re.compile(r'[çğıİöşüÇĞÖŞÜ]')


class EvidenceStaysEnglishTests(unittest.TestCase):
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
            user = User(username='expert', email='expert@example.invalid', is_verified=True); user.set_password('Expert#2026x')
            db.session.add(user); db.session.commit(); self.user = user.id
        self.client = self.app.test_client()
        with self.client.session_transaction() as session:
            session['_user_id'] = login_id(self.user); session['_fresh'] = True

    def tearDown(self):
        with self.app.app_context():
            db.session.remove(); db.drop_all()

    def test_evidence_is_english_and_its_heading_and_buttons_are_not(self):
        for path, tech in PAGES.items():
            english = BeautifulSoup(self.client.get(path + '?lang=en').data, 'html.parser').find(id=tech)
            for lang, letters in (('ar', ARABIC), ('tr', TURKISH)):
                details = BeautifulSoup(self.client.get(f'{path}?lang={lang}').data, 'html.parser').find(id=tech)
                body = details.select_one(':scope > .rp-tech-body')
                self.assertEqual((body['translate'], body['lang'], body['dir']), ('no', 'en', 'ltr'), path)
                self.assertTrue(letters.search(details.summary.get_text()), (path, lang, details.summary.get_text()))
                for control in body.select('button, input[placeholder]'):
                    control.extract()
                english_body = english.select_one(':scope > .rp-tech-body')
                for control in english_body.select('button, input[placeholder]'):
                    control.extract()
                self.assertEqual(body.get_text(), english_body.get_text(), (path, lang))
                self.assertFalse(letters.search(body.get_text()), (path, lang))
        ip = BeautifulSoup(self.client.get('/ip-check?lang=ar').data, 'html.parser')
        domain = BeautifulSoup(self.client.get('/domain-lookup?lang=ar').data, 'html.parser')
        for control in (ip.find(id='ip-copy').get_text(), ip.find(id='ip-json').get_text(), domain.find(id='domain-copy').get_text(),
                        domain.find(id='domain-filter')['placeholder']):
            self.assertTrue(ARABIC.search(control), control)

    def test_the_link_report_evidence_is_marked_too(self):
        page = (ROOT / 'templates' / 'result.html').read_text(encoding='utf-8')
        self.assertIn('<details id="tech-evidence" class="rp-tech" hidden>', page)
        self.assertRegex(page, r'</summary>\s*<div class="rp-tech-body" translate="no" lang="en" dir="ltr">')

    def test_page_scripts_leave_the_evidence_alone_but_not_its_buttons(self):
        script = (ROOT / 'static' / 'site_i18n.js').read_text(encoding='utf-8')
        self.assertIn("const CONTROLS = new Set(['BUTTON', 'INPUT', 'SELECT']);", script)
        self.assertIn("if (flag === 'yes' || CONTROLS.has(node.tagName)) return false;", script)
