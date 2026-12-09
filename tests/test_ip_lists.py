"""ip-evidence-v3: the IP lookup checks local copies of the Tor exit, Spamhaus DROP and Feodo Tracker lists."""
import ipaddress
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from services import ip_lists
from services.ip_analyzer import IPAnalyzer, hosting_network
from services.ip_report_view import plain_ip_report
from services.report_i18n import translate_plain

TOR = '# exit relays\n185.220.101.1\n185.220.101.2\n2001:db8::1\n'
DROP_V4 = ('{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}\n{"cidr":"1.19.0.0/16","sblid":"SBL434604","rir":"apnic"}\n'
           '{"cidr":"10.0.0.0/8","sblid":"SBL1"}\n{"type":"metadata","timestamp":1700000000,"size":2,"records":2}\n')
DROP_V6 = '{"cidr":"2a06:e480::/29","sblid":"SBL303641","rir":"ripencc"}\n'
FEODO = '################\n# Feodo Tracker\n################\n# DstIP\n50.16.16.211\n162.243.103.246\n# END\n'


def answer(text):
    response = Mock()
    response.__enter__ = Mock(return_value=response)
    response.__exit__ = Mock(return_value=False)
    response.iter_content = Mock(return_value=[text.encode()])
    return response


class ListTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        env = patch.dict(os.environ, {'IP_LISTS_DIRECTORY': self.folder.name, 'MYSCANNER_ENABLED_SOURCES': 'spamhaus_drop',
                                      'MYSCANNER_DISABLED_SOURCES': ''})
        env.start()
        self.addCleanup(env.stop)
        ip_lists._loaded.clear()
        patcher = patch.dict(ip_lists.LISTS, {name: (switch, urls, 1) for name, (switch, urls, _) in ip_lists.LISTS.items()})
        patcher.start()
        self.addCleanup(patcher.stop)

    def fill(self):
        pages = {'torbulkexitlist': TOR, 'drop_v4.json': DROP_V4, 'drop_v6.json': DROP_V6, 'ipblocklist.txt': FEODO}
        session = Mock()
        session.get.side_effect = lambda url, **kw: answer(pages[url.rsplit('/', 1)[1]])
        return ip_lists.refresh_all(session)

    def test_parsing_each_format(self):
        drop = ip_lists.parse('drop', [DROP_V4, DROP_V6])
        self.assertEqual(drop[ipaddress.ip_network('1.10.16.0/20')], 'SBL256894')
        self.assertNotIn(ipaddress.ip_network('10.0.0.0/8'), drop)  # never a private range
        self.assertEqual(len(drop), 3)
        self.assertEqual(ip_lists.parse('drop', ['1.10.16.0/20 ; SBL256894\n'])[ipaddress.ip_network('1.10.16.0/20')], 'SBL256894')
        self.assertEqual(len(ip_lists.parse('feodo', [FEODO])), 2)
        self.assertEqual(len(ip_lists.parse('tor', [TOR])), 2)  # 2001:db8:: is documentation space
        self.assertEqual(ip_lists.parse('drop', ['0.0.0.0/1\n8.0.0.0/7\n']), {})  # absurdly wide blocks are refused

    def test_lookup_after_a_download(self):
        self.assertEqual(self.fill(), {'tor': 2, 'drop': 3, 'feodo': 2})
        self.assertEqual(ip_lists.check('185.220.101.2')['tor'], {'status': 'matched'})
        self.assertEqual(ip_lists.check('1.10.20.5')['drop'], {'status': 'matched', 'id': 'SBL256894'})
        self.assertEqual(ip_lists.check('2a06:e481::9')['drop']['status'], 'matched')
        self.assertEqual(ip_lists.check('50.16.16.211')['feodo'], {'status': 'matched'})
        clean = ip_lists.check('8.8.8.8')
        self.assertEqual({name: entry['status'] for name, entry in clean.items()}, dict.fromkeys(ip_lists.LISTS, 'not_found'))
        self.assertEqual(ip_lists.check('nonsense')['tor'], {'status': 'unavailable'})

    def test_missing_stale_and_switched_off_lists_are_not_checked(self):
        self.assertEqual(ip_lists.check('8.8.8.8')['tor'], {'status': 'unavailable'})
        self.fill()
        old = time.time() - 4 * 86400
        os.utime(ip_lists.list_path('feodo'), (old, old))
        self.assertEqual(ip_lists.check('50.16.16.211')['feodo'], {'status': 'unavailable'})
        with patch.dict(os.environ, {'MYSCANNER_ENABLED_SOURCES': ''}):
            self.assertEqual(ip_lists.check('1.10.20.5')['drop'], {'status': 'unavailable', 'reason': 'disabled_by_operator'})

    def test_a_broken_download_keeps_the_good_copy(self):
        self.fill()
        session = Mock()
        session.get.side_effect = lambda url, **kw: answer('<html>maintenance</html>')
        report = ip_lists.refresh_all(session)
        self.assertTrue(all(str(value).startswith('failed') for value in report.values()), report)
        self.assertEqual(ip_lists.check('185.220.101.1')['tor']['status'], 'matched')
        self.assertFalse([p for p in Path(self.folder.name).iterdir() if p.name.startswith('.')])

    def test_nested_networks(self):
        ip_lists.list_path('drop').parent.mkdir(parents=True, exist_ok=True)
        ip_lists.list_path('drop').write_text('5.0.0.0/8\tSBL1\n5.5.5.0/24\tSBL2\n5.9.0.0/16\tSBL3', encoding='utf-8')
        self.assertEqual(ip_lists.check('5.200.1.1')['drop']['id'], 'SBL1')
        self.assertEqual(ip_lists.check('5.5.5.5')['drop']['id'], 'SBL2')
        self.assertEqual(ip_lists.check('5.6.0.1')['drop']['id'], 'SBL1')
        self.assertEqual(ip_lists.check('6.0.0.1')['drop']['status'], 'not_found')


class LookupTests(unittest.TestCase):
    def lookup(self, lists, org='Example Hosting', usage=None):
        analyzer = IPAnalyzer()
        analyzer.session = Mock()
        fields = {'country': 'Germany', 'asn': 64500, 'org': org}
        with patch('services.ip_location.lookup', return_value=fields), \
                patch('services.ip_analyzer.threat_lists', return_value=lists), \
                patch('services.ip_analyzer.reverse_name', return_value='c2.example.net'):
            return analyzer.analyze_ip('93.184.216.34')

    def test_a_botnet_server_is_dangerous_even_without_abuse_reports(self):
        lists = {'tor': {'status': 'not_found'}, 'drop': {'status': 'unavailable', 'reason': 'disabled_by_operator'},
                 'feodo': {'status': 'matched'}, 'usom': {'status': 'not_found'}, 'urlhaus': {'status': 'not_found'}}
        result = self.lookup(lists)
        self.assertEqual((result['ptr'], result['is_hosting'], result['is_tor']), ('c2.example.net', True, False))
        plain = plain_ip_report(result)
        self.assertEqual((plain['tone'], plain['label'], plain['headline']), ('danger', 'DANGEROUS', 'This address controls malware'))
        checks = {c['name']: (c['state'], c['result']) for c in plain['checks']}
        self.assertEqual(checks['Blocklists'], ('bad', 'Listed: Feodo Tracker'))
        self.assertEqual(checks['Reverse name'], ('info', 'c2.example.net'))
        turkish = translate_plain(plain, 'tr')
        self.assertEqual(turkish['headline'], 'Bu adres zararlı yazılımları yönetiyor')
        self.assertIn('Listede: Feodo Tracker', [c['result'] for c in turkish['checks']])

    def test_a_tor_exit_from_our_list_is_a_caution(self):
        lists = {name: {'status': 'not_found'} for name in ('drop', 'feodo', 'usom', 'urlhaus')}
        lists['tor'] = {'status': 'matched'}
        plain = plain_ip_report({**self.lookup(lists), 'reputation': {'status': 'not_found', 'score': 0, 'reports': 0}})
        self.assertEqual(plain['tone'], 'caution')
        self.assertIn('Part of the Tor network', [r['title'] for r in plain['reasons']])

    def test_clean_lists_with_disabled_drop_are_said_out_loud(self):
        lists = {name: {'status': 'not_found'} for name in ('tor', 'feodo', 'usom', 'urlhaus')}
        lists['drop'] = {'status': 'unavailable', 'reason': 'disabled_by_operator'}
        plain = plain_ip_report({**self.lookup(lists), 'reputation': {'status': 'not_found', 'score': 0, 'reports': 0}})
        self.assertEqual(plain['tone'], 'safe')
        self.assertIn('Not on any blocklist', [r['title'] for r in plain['reasons']])
        lists['usom'] = {'status': 'unavailable'}
        partial = plain_ip_report({**self.lookup(lists), 'reputation': {'status': 'not_found', 'score': 0, 'reports': 0}})
        self.assertNotIn('Not on any blocklist', [r['title'] for r in partial['reasons']])
        self.assertIn(('Blocklists', 'Partly checked'), [(c['name'], c['result']) for c in partial['checks']])

    def test_real_lists_are_read_for_the_address(self):
        with patch('services.ip_lists.check', return_value={'tor': {'status': 'unavailable'}}), \
                patch('services.usom.check', return_value={'status': 'matched', 'entry': '198.51.100.7'}) as usom, \
                patch('services.urlhaus_feed.check_host', return_value={'status': 'not_found'}):
            from services.ip_analyzer import threat_lists
            found = threat_lists('198.51.100.7', 4)
            self.assertEqual(found['usom'], {'status': 'matched'})
            threat_lists('2001:db8::7', 6)
        self.assertEqual(usom.call_args_list[1].args[0], 'http://[2001:db8::7]/')

    def test_hosting_networks(self):
        self.assertTrue(hosting_network('DIGITALOCEAN-ASN'))
        self.assertTrue(hosting_network('Hetzner Online GmbH'))
        self.assertFalse(hosting_network('Turk Telekom'))
        self.assertIsNone(hosting_network(None))
        self.assertFalse(hosting_network('Google LLC', 'Fixed Line ISP'))  # AbuseIPDB's own type wins


if __name__ == '__main__':
    unittest.main()
