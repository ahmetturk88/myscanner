import unittest

from services import evidence_labels as ev
from services.pdf_report_generator import generic_rows


class EvidenceLabelTests(unittest.TestCase):
    def test_labels_keep_acronyms(self):
        self.assertEqual(ev.label('tls_version'), 'TLS version')
        self.assertEqual(ev.label('aaaa_records'), 'AAAA records')
        self.assertEqual(ev.label('has_spf'), 'SPF')
        self.assertEqual(ev.label('a_records'), 'A records')
        self.assertEqual(ev.label('days_remaining'), 'Days remaining')

    def test_mx_answers_read_as_words(self):
        rows = dict((k, v) for k, v, _ in generic_rows({
            'mx_records': [{'preference': 35, 'exchange': 'route2.mx.example.net.'}],
            'ns_records': ['ns1.example.net.']}))
        self.assertEqual(rows['MX records'], 'route2.mx.example.net (priority 35)')
        self.assertEqual(rows['NS records'], 'ns1.example.net')

    def test_null_mx(self):
        self.assertEqual(ev.mx({'preference': 0, 'exchange': ''}), ev.NULL_MX)
        self.assertEqual(ev.mx({'preference': 0, 'exchange': '.'}), ev.NULL_MX)


if __name__ == '__main__':
    unittest.main()
