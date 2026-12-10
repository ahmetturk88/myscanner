"""The shadow-mode totals print no address, hash or account."""
import contextlib
import io
import json
import unittest
from unittest import mock

import test_task_ownership  # noqa: F401  (sets up the test database)
from extensions import db
from scripts import shadow_report


class ShadowReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = test_task_ownership._import_production_app()[1].app
        with cls.app.app_context():
            db.create_all()

    def setUp(self):
        from models import PageMemory, PageMemoryMatch, UrlJudgement, YaraHit
        self.context = self.app.app_context()
        self.context.push()
        for model in (PageMemory, PageMemoryMatch, UrlJudgement, YaraHit):
            model.query.delete()
        db.session.add_all([
            UrlJudgement(scan_id=9001, scanner_verdict='not_found', ai_verdict='malicious', kind='phishing', brand='Secret Bank',
                         reasons='["login.private-shadow.example asks for a password"]', provider='gemini'),
            UrlJudgement(scan_id=9002, scanner_verdict='malicious', ai_verdict='malicious', kind='phishing', provider='gemini'),
            PageMemory(text_print=1, domain='private-shadow.example', source='usom_listed'),
            PageMemoryMatch(scan_id=9003, memory_id=1, scanner_verdict='not_found', how='kit', distance=3),
            YaraHit(sha256='ab' * 32, file_type='pdf', scanner_verdict='not_found', top_score=70,
                    rules=json.dumps([{'rule': 'SUSP_PDF_Launch', 'score': 70}])),
        ])
        db.session.commit()

    def tearDown(self):
        from models import PageMemory, PageMemoryMatch, UrlJudgement, YaraHit
        for model in (PageMemory, PageMemoryMatch, UrlJudgement, YaraHit):
            model.query.delete()
        db.session.commit()
        db.session.remove()
        self.context.pop()

    def test_totals_without_private_details(self):
        output = io.StringIO()
        with mock.patch('sys.argv', ['shadow_report.py', '7']), mock.patch('app.app', self.app), contextlib.redirect_stdout(output):
            self.assertEqual(shadow_report.main(), 0)
        text = output.getvalue()
        self.assertIn('agrees with the scanner: 1 of 2 (50%)', text)
        self.assertIn('AI warns where the scanner did not: 1', text)
        self.assertIn('scans that matched a remembered page: 1', text)
        self.assertIn('SUSP_PDF_Launch', text)
        for private in ('private-shadow', 'Secret Bank', 'ab' * 32, '9001', '9003'):
            self.assertNotIn(private, text)

    def test_reads_the_server_secrets_like_the_web_service(self):
        with mock.patch.dict('os.environ', {'VPS_STACK': '1'}), mock.patch('scripts.vps_runtime.configure') as configure, \
                mock.patch('sys.argv', ['shadow_report.py']), mock.patch('app.app', self.app), contextlib.redirect_stdout(io.StringIO()):
            shadow_report.main()
        configure.assert_called_once_with('web')


if __name__ == '__main__':
    unittest.main()
