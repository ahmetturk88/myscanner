"""#97: every tool page explains the tool in the page language, from the same text the app shows."""
from session_login import login_id
import json
import re
from pathlib import Path

import unittest

from bs4 import BeautifulSoup

from extensions import db
from models import User
import test_task_ownership

from services.tool_about import HEADINGS, PARTS, texts, tool_about

ROOT = Path(__file__).resolve().parent.parent
PAGES = {'site': '/site-scanner', 'qr': '/qr-scanner', 'message': '/message-check', 'email': '/email-check',
         'password': '/password-check', 'file': '/file-scanner', 'ip': '/ip-check', 'domain': '/domain-lookup',
         'subdomain': '/subdomain-finder', 'ssl': '/ssl-checker'}


def test_the_app_and_the_site_show_the_same_text():
    site = json.loads((ROOT / 'services' / 'tool_about.json').read_text(encoding='utf-8'))
    app = json.loads((ROOT / 'mobile' / 'src' / 'lib' / 'tool-about.json').read_text(encoding='utf-8'))
    assert site == app


def test_every_tool_is_complete_in_every_language():
    assert set(texts()) == set(PAGES)
    for tool, entry in texts().items():
        assert set(entry) == set(HEADINGS), tool
        for lang, about in entry.items():
            for key in ('name', 'line', 'full'):
                assert isinstance(about[key], str) and about[key].strip(), (tool, lang, key)
            for part in PARTS:
                assert about[part] and all(isinstance(item, str) and item.strip() for item in about[part]), (tool, lang, part)
                assert len(about[part]) == len(entry['en'][part]), (tool, lang, part)


class ToolPageAboutTests(unittest.TestCase):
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
            user = User(username='reader', email='about@example.invalid', is_verified=True); user.set_password('About#2026x')
            db.session.add(user); db.session.commit(); self.user = user.id
        self.client = self.app.test_client()
        with self.client.session_transaction() as session:
            session['_user_id'] = login_id(self.user); session['_fresh'] = True

    def tearDown(self):
        with self.app.app_context():
            db.session.remove(); db.drop_all()

    def test_each_tool_page_explains_the_tool_in_its_language(self):
        for tool, path in PAGES.items():
            for lang in HEADINGS:
                page = self.client.get(f'{path}?lang={lang}')
                self.assertEqual(page.status_code, 200, (tool, lang))
                soup = BeautifulSoup(page.data, 'html.parser')
                sections = soup.select('section.tool-about')
                self.assertEqual(len(sections), 1, (tool, lang))
                section, about = sections[0], texts()[tool][lang]
                self.assertEqual((section['id'], section['lang'], section['translate']), (f'about-{tool}', lang, 'no'))
                self.assertEqual(section.h2.get_text(), about['name'])
                self.assertEqual(section.select_one('.tool-about-line').get_text(), about['line'])
                self.assertEqual(section.select_one('summary').get_text(), HEADINGS[lang]['open'])
                self.assertEqual(section.select_one('.tool-about-full p').get_text(), about['full'])
                for part in PARTS:
                    items = [li.get_text() for li in section.select(f'.tool-about-{part} li')]
                    self.assertEqual(items, about[part], (tool, lang, part))

    def test_an_unknown_language_falls_back_to_english(self):
        self.assertEqual(tool_about('ip', 'de')['name'], texts()['ip']['en']['name'])
        self.assertIsNone(tool_about('nothing', 'en'))


def test_about_steps_aside_once_a_report_is_shown():
    """The section shows before a check and hides while a report (plain report, result card, message answer) is on the page."""
    script = (ROOT / 'static' / 'tool_about.js').read_text(encoding='utf-8')
    assert """const REPORTS = '.rp[id$="-plain"], #result-card, #mc-simple';""" in script
    assert 'about.hidden = shown' in script and 'MutationObserver' in script
    partial = (ROOT / 'templates' / 'partials' / 'tool_about.html').read_text(encoding='utf-8')
    assert "filename='tool_about.js'" in partial
    for page in ('site_scanner', 'qr_scanner', 'message_check', 'email_check', 'password_check', 'file_scanner',
                 'ip_check', 'domain_lookup', 'subdomain_finder', 'ssl_checker'):
        html = (ROOT / 'templates' / f'{page}.html').read_text(encoding='utf-8')
        assert re.search(r'id="([a-z]+-plain|mc-simple)"', html), page
