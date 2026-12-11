"""One bad link on a shared host must not mark the whole host: the old local domain list did that to github.com."""
import json
import os
import tempfile
import unittest
from unittest import mock

from services import ai_assistant
from services.url_analyzer import URLDeepAnalyzer as Analyzer
from services.url_deep_analyzer import URLDeepAnalyzer as DeepAnalyzer


def listed_response():
    response = mock.Mock(status_code=200)
    response.json.return_value = {'query_status': 'ok', 'id': '1', 'threat': 'malware_download', 'tags': [],
                                  'firstseen': '2026-10-17', 'lastseen': None, 'reporter': 'x'}
    return response


class DomainBlocklistTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.old_list = os.path.join(self.folder, 'phishing_domains.json')

    def test_the_old_domain_list_is_deleted_when_an_analyzer_starts(self):
        for analyzer in (Analyzer, DeepAnalyzer):
            with open(self.old_list, 'w') as handle:
                json.dump(['github.com', 'example.com'], handle)
            analyzer(cache_dir=self.folder)
            self.assertFalse(os.path.exists(self.old_list), analyzer.__module__)

    def test_a_listed_link_does_not_mark_its_host(self):
        analyzer = Analyzer(cache_dir=self.folder)
        with mock.patch.dict('os.environ', {'URLHAUS_AUTH_KEY': 'key', 'URLHAUS_AUTH_KEY_FILE': ''}), \
                mock.patch.object(analyzer.session, 'post', return_value=listed_response()), \
                mock.patch('services.urlhaus_feed.check', return_value={'status': 'not_found'}):
            bad = analyzer.check_osint_sources('https://github.com/someone/bad/raw/payload.exe')
        self.assertTrue(bad['urlhaus'])
        self.assertFalse(os.path.exists(self.old_list))
        clean = mock.Mock(status_code=200)
        clean.json.return_value = {'query_status': 'no_results'}
        with mock.patch.dict('os.environ', {'URLHAUS_AUTH_KEY': 'key', 'URLHAUS_AUTH_KEY_FILE': ''}), \
                mock.patch.object(analyzer.session, 'post', return_value=clean), \
                mock.patch('services.urlhaus_feed.check', return_value={'status': 'not_found'}):
            other = analyzer.check_osint_sources('https://github.com/myscanner/docs')
        self.assertEqual(other['osint_risk_score'], 0)
        self.assertNotIn('Domain found in local phishing database', other['details'])


class OldRiskScaleTests(unittest.TestCase):
    def test_the_deep_risk_scale_reaches_the_ai_as_an_input_only(self):
        evidence = {'plain': {'tone': 'safe', 'label': 'Looks safe', 'headline': 'No serious warning signs'},
                    'deep_analysis': {'deep_verdict': 'high_risk', 'overall_risk_score': 80, 'behavior': {}}}
        data = json.loads(ai_assistant.sanitize_evidence(evidence))
        self.assertNotIn('deep_verdict', data['deep_analysis'])
        self.assertNotIn('overall_risk_score', data['deep_analysis'])
        self.assertEqual(data['deep_analysis']['raw_opinion_not_the_verdict'],
                         {'deep_verdict': 'high_risk', 'overall_risk_score': 80})


if __name__ == '__main__':
    unittest.main()
