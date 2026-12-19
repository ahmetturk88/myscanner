"""Content-Security-Policy (#34): scripts run only from our own origin or with the response's nonce.

Inline <script> blocks carry nonce="{{ csp_nonce }}", buttons use data-click/data-change (static/page_actions.js)
instead of on* attributes, and outside script/style files are served from our own server.
"""
from pathlib import Path
import logging
import re
import unittest

from bs4 import BeautifulSoup

import test_task_ownership

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = sorted((ROOT / 'templates').rglob('*.html'))


class TemplateRules(unittest.TestCase):
    def test_no_inline_event_handlers(self):
        for path in TEMPLATES:
            text = path.read_text(encoding='utf-8')
            with self.subTest(template=path.name):
                self.assertIsNone(re.search(r'<[^>]*\son[a-z]+\s*=\s*["\']', text))
                self.assertNotIn('javascript:', text)

    def test_every_inline_script_has_the_nonce(self):
        for path in TEMPLATES:
            for tag in re.findall(r'<script\b[^>]*>', path.read_text(encoding='utf-8')):
                if 'src=' not in tag:
                    with self.subTest(template=path.name, tag=tag):
                        self.assertIn('nonce="{{ csp_nonce }}"', tag)

    def test_only_google_fonts_come_from_outside(self):
        for path in TEMPLATES:
            text = path.read_text(encoding='utf-8')
            loaded = re.findall(r'<(?:script|img|iframe|source|video|audio|embed)\b[^>]*\ssrc="(https?://[^"/]+)', text)
            loaded += [m for tag in re.findall(r'<link\b[^>]*>', text) if 'stylesheet' in tag
                       for m in re.findall(r'href="(https?://[^"/]+)', tag)]
            for url in loaded:
                with self.subTest(template=path.name, url=url):
                    self.assertIn(url, ('https://fonts.googleapis.com', 'https://fonts.gstatic.com'))

    def test_icons_are_served_locally_with_licence(self):
        folder = ROOT / 'static' / 'vendor' / 'fontawesome-6.5.0'
        for name in ('css/fontawesome.min.css', 'css/solid.min.css', 'webfonts/fa-solid-900.woff2', 'LICENSE.txt'):
            self.assertTrue((folder / name).is_file(), name)
        # Only the solid set: the brands font (company logos) is not shipped.
        self.assertFalse(list(folder.rglob('*brands*')))

    def test_pages_register_the_actions_they_use(self):
        for path in TEMPLATES:
            text = path.read_text(encoding='utf-8')
            used = set(re.findall(r'data-(?:click|change|input|enter)="(\w+)"', text)) - {'reload', 'pick'}
            if not used:
                continue
            registered = set()
            for block in re.findall(r'PageActions\.register\(\{([^}]*)\}\)', text):
                registered.update(name.strip() for name in block.split(','))
            with self.subTest(template=path.name):
                self.assertEqual(used - registered, set())


class PolicyUnits(unittest.TestCase):
    def test_policy_blocks_inline_scripts_but_allows_the_nonce(self):
        from services.security_headers import csp_policy
        policy = csp_policy('abc123')
        directives = {part.split()[0]: part for part in policy.split('; ')}
        self.assertEqual(directives['script-src'], "script-src 'self' 'nonce-abc123'")
        self.assertNotIn('unsafe-inline', directives['script-src'])
        self.assertNotIn('unsafe-eval', policy)
        for rule in ("object-src 'none'", "base-uri 'self'", "form-action 'self'", "frame-ancestors 'none'"):
            self.assertIn(rule, policy)

    def test_only_the_password_leak_lookup_leaves_the_site(self):
        from services.security_headers import csp_policy
        policy = csp_policy('n')
        self.assertIn("connect-src 'self' https://api.pwnedpasswords.com;", policy)
        workspace = (ROOT / 'static' / 'password_workspace.js').read_text()
        self.assertIn("'https://api.pwnedpasswords.com/range/'+prefix", workspace)

    def test_modes(self):
        from flask import Response
        from services.security_headers import apply_security_headers, csp_mode
        self.assertEqual(csp_mode({}), 'report')
        self.assertEqual(csp_mode({'CSP_MODE': 'Enforce'}), 'enforce')
        self.assertEqual(csp_mode({'CSP_MODE': 'nonsense'}), 'report')
        enforced = apply_security_headers(Response(), False, False, 'enforce', 'n1').headers
        self.assertIn("'nonce-n1'", enforced['Content-Security-Policy'])
        self.assertNotIn('Content-Security-Policy-Report-Only', enforced)
        reported = apply_security_headers(Response(), False, False, 'report', 'n1').headers
        self.assertIn('Content-Security-Policy-Report-Only', reported)
        self.assertNotIn('Content-Security-Policy', reported)
        off = apply_security_headers(Response(), False, False, 'off', 'n1').headers
        self.assertFalse([h for h in off.keys() if h.startswith('Content-Security-Policy')])

    def test_reports_keep_no_queries_or_user_data(self):
        from services.security_headers import summarize_report
        report = {'csp-report': {'document-uri': 'https://myscanners.com/result/9?token=secret-value',
                                 'blocked-uri': 'https://evil.example/x.js?user=person', 'effective-directive': 'script-src-elem'}}
        self.assertEqual(summarize_report(report), [{'directive': 'script-src-elem', 'blocked': 'https://evil.example',
                                                     'page': '/result/9'}])
        modern = [{'type': 'csp-violation', 'body': {'documentURL': 'https://myscanners.com/', 'blockedURL': 'inline',
                                                     'effectiveDirective': 'script-src-elem'}}]
        self.assertEqual(summarize_report(modern)[0]['blocked'], 'inline')
        self.assertEqual(summarize_report('junk'), [])


class AppHeaders(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_task_ownership.TaskOwnershipTests.setUpClass()
        cls.app = test_task_ownership.TaskOwnershipTests.production.app

    @classmethod
    def tearDownClass(cls):
        test_task_ownership.TaskOwnershipTests.tearDownClass()

    def test_page_scripts_carry_this_responses_nonce(self):
        client = self.app.test_client()
        response = client.get('/login')
        header = response.headers.get('Content-Security-Policy-Report-Only') or response.headers.get('Content-Security-Policy')
        self.assertIsNotNone(header)
        nonce = re.search(r"'nonce-([^']+)'", header).group(1)
        soup = BeautifulSoup(response.get_data(as_text=True), 'html.parser')
        inline = [tag for tag in soup.find_all('script') if not tag.get('src')]
        self.assertTrue(inline)
        for tag in inline:
            self.assertEqual(tag.get('nonce'), nonce)
        self.assertIsNotNone(soup.find('script', src=re.compile(r'/static/page_actions\.js')))
        again = client.get('/login').headers
        self.assertNotIn(nonce, again.get('Content-Security-Policy-Report-Only') or again.get('Content-Security-Policy'))

    def test_report_endpoint_needs_no_token_and_logs_only_the_summary(self):
        body = {'csp-report': {'document-uri': 'https://myscanners.com/profile?email=person@example.com',
                               'blocked-uri': 'inline', 'effective-directive': 'script-src-elem'}}
        with self.assertLogs('services.csp', logging.WARNING) as logs:
            response = self.app.test_client().post('/csp-report', json=body, content_type='application/csp-report')
        self.assertEqual(response.status_code, 204)
        self.assertIn('directive=script-src-elem blocked=inline page=/profile', logs.output[0])
        self.assertNotIn('person@example.com', ' '.join(logs.output))
        self.assertEqual(self.app.test_client().post('/csp-report', data=b'x' * 20000).status_code, 204)


if __name__ == '__main__':
    unittest.main()
