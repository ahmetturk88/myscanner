"""Turkish report summaries: every sentence the English builders can produce has a translation."""
import copy
import itertools
import re
import unittest

import test_email_report_view as email_fixtures
import test_ip_domain_report_view as ip_domain_fixtures
import test_mobile_api
import test_simple_report_view as simple_fixtures
import test_url_report_view as url_fixtures
from services.domain_report_view import plain_domain_report
from services.email_report_view import VERDICTS as EMAIL_VERDICTS, plain_email_report
from services.file_report_view import VERDICTS as FILE_VERDICTS, plain_file_report
from services.i18n_tr import TR
from services.ip_report_view import plain_ip_report
from services.report_i18n import translate, translate_plain, translate_tally, preferred_language
from services.simple_report_view import (PATTERNS, SSL_FAILURES, WEB_FINDINGS, plain_password_report, plain_ssl_report,
                                         plain_qr_report, plain_subdomain_report, plain_web_report, QR_SIGNALS, QR_TYPES)
from services.url_assessment import SHORT_UNRESOLVED
from services.url_report_view import REASONS, VERDICTS as URL_VERDICTS, plain_report

# Values that read the same in both languages: scanned data the fixtures use (brands,
# hosts, registrars, organisations, places, file types) and numbers, scores and versions.
NEUTRAL_VALUES = {'PayPal', 'IBAN', 'WI-FI', 'Token', 'ACME', 'paypal.com', 'Example Registrar', 'Example Hosting', 'Germany', 'PDF', 'ZIP', 'EXE',
                  'AgentTesla', 'SPF + DMARC', 'DNSSEC', 'dns.example.net', ''}
NEUTRAL = re.compile(r'\d[\d,.]*|\d+/100|TLS ?v?1(\.\d)?|TLSv1')


def url_reports():
    """The URL summary for every verdict and reason, with and without the details that reword them."""
    yield from (url_fixtures.report(**kw)[1] for kw in (
        {}, {'https': False, 'age': 12, 'urlhaus': True}, {'age': 3, 'content_risk': 40, 'login': True},
        {'https': False}, {'age': 5}, {'reputation_only': True}, {'vet': {'verdict': 'suspicious'}}))
    for verdict, codes, extras in itertools.product(
            URL_VERDICTS, [[c] for c in REASONS] + [list(REASONS)[:3], ['ip_url', 'no_https', 'homoglyph'], []],
            ({}, {'brand': True, 'login': True, 'age': 40, 'copied': True}, {'payment': True, 'age': 400},
             {'age': 1, 'missing': ['x']}, {'missing': [SHORT_UNRESOLVED]}, {'reputation_only': True}, {'missing': ['a', 'b']},
             {'age': 5000, 'assessed': True}, {'assessed': True})):
        components = {k: {'status': 'assessed'} for k in ('reputation', 'transport', 'identity', 'content', 'behavior')} if extras.get('assessed') else {}
        assessment = {'verdict': verdict, 'reasons': [{'code': c, 'deduction': 10} for c in codes],
                      'components': components, 'missing_checks': extras.get('missing', [])}
        content = {'brand_found': 'PayPal'} if extras.get('brand') else {}
        content.update(has_login_form=bool(extras.get('login')), has_payment_form=bool(extras.get('payment')))
        local = {'urlvet': {'content': content}, 'reputation_only': bool(extras.get('reputation_only'))}
        if extras.get('copied'):
            local['phishing'] = {'issues': ['Possible typosquatting of paypal.com']}
        deep = {'whois': {'age_days': extras['age']}} if 'age' in extras else {}
        yield plain_report(assessment, local, deep, 'https://www.example.org/login')
    yield plain_report(None, None, None, None)


def password_reports():
    for value in ('Summer2024!', 'violet-anchor-quartz-meadow-71', 'qwerty', 'aaaaaa', 'abc123', '1987-04-12', 'password'):
        yield plain_password_report(simple_fixtures.password(value))
    for rank, strength in enumerate(['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong']):
        for pwned in ({'status': 'found', 'count': 52341}, {'status': 'found'}, {'status': 'not_found'}, {'status': 'skipped'}):
            yield plain_password_report({'password_length': 8 + rank * 3, 'pwned': pwned,
                                         'local_strength': {'status': 'completed', 'estimator_rank': rank, 'strength': strength,
                                                            'findings': [{'code': c} for c in PATTERNS]}})
    for log10 in (1, 4, 4.3, 5.8, 6, 8, 9.5, 11, 11.8, 12.5, 15, 25):  # every unit of the time to guess, singular and plural
        yield plain_password_report({'password_length': 12, 'pwned': {'status': 'not_found'},
                                     'local_strength': {'status': 'completed', 'estimator_rank': 2, 'strength': 'Fair', 'guesses_log10': log10, 'findings': []}})
        for code in PATTERNS:  # only four reasons fit, so each pattern also alone
            yield plain_password_report({'pwned': {'status': 'skipped'}, 'local_strength': {
                'status': 'completed', 'estimator_rank': rank, 'strength': strength, 'findings': [{'code': code}]}})
    for pwned in ({'status': 'found', 'count': 3}, {'status': 'not_found'}, {'status': 'skipped'}):
        yield plain_password_report({'local_strength': {'status': 'unavailable', 'strength': 'Unknown'}, 'pwned': pwned})


def ssl_reports():
    for code in list(SSL_FAILURES) + ['certificate_verification_failed']:
        for days in (-800, -400, -40, -1, 5, None):
            yield plain_ssl_report(simple_fixtures.ssl(valid=False, reason_code=code, days_remaining=days,
                                                       findings=[{'severity': 'danger', 'title': 'Certificate verification failed'}],
                                                       checks=[{'name': 'Chain trust', 'status': 'invalid'}]))
    for days, version, issuer in itertools.product((1, 5, 13, 30, 59, 100, 800), ('TLSv1.3', 'TLSv1.2', 'TLSv1', 'TLSv1.1', ''),
                                                   ('DigiCert Inc', 'Not provided', '')):
        yield plain_ssl_report(simple_fixtures.ssl(days_remaining=days, tls_version=version, issuer=issuer))
    for title in ('Certificate is not yet valid', 'Untrusted root in chain', 'Issuer not trusted', 'Incomplete certificate chain',
                  'Certificate revoked', 'Hostname does not match'):  # the analyzer's own titles, for a code we don't list
        yield plain_ssl_report(simple_fixtures.ssl(valid=False, reason_code='other', findings=[{'severity': 'danger', 'title': title}]))
    yield plain_ssl_report(simple_fixtures.ssl(days_remaining=None))
    profiles = [{'validation': v, 'organization': o, 'key_type': 'RSA', 'key_bits': b, 'signature_hash': h, 'weak_key': b < 2048,
                 'weak_signature': h == 'sha1', 'issued_days_ago': d}
                for v, o, b, h, d in (('domain', None, 2048, 'sha256', 40), ('organization', 'Türkiye İş Bankası A.Ş.', 2048, 'sha256', 1),
                                      ('extended', 'Example Ltd', 4096, 'sha384', 200), ('extended', None, 2048, 'sha256', 9),
                                      ('individual', None, 2048, 'sha256', 9), ('unknown', None, 1024, 'sha1', 0))]
    legacies = [{'status': 'completed', 'legacy_accepted': a} for a in ([], ['TLSv1'], ['TLSv1', 'TLSv1.1'])] + [{'status': 'partial'}]
    policies = [{'status': 'completed', 'http_available': h, 'redirects_to_https': r, 'served_over_http': r is False, 'hsts': t}
                for h, r, t in ((True, False, None), (True, True, {'max_age': 31536000}), (True, True, None), (False, None, {'max_age': 0}))] + [{'status': 'unavailable'}]
    for profile, legacy, policy in itertools.product(profiles, legacies, policies):
        yield plain_ssl_report(simple_fixtures.ssl(certificate_profile=profile, protocols=legacy, https_policy=policy))
    yield plain_ssl_report(simple_fixtures.ssl(chain_completed=True))
    yield plain_ssl_report(simple_fixtures.ssl(legacy_only=True, tls_version='TLSv1.2'))
    yield plain_ssl_report(simple_fixtures.ssl(valid=False, days_remaining=None, checks=[{'name': 'Validity period', 'status': 'invalid'}]))
    for code in ('dns_unavailable', 'timeout'):
        yield plain_ssl_report({'domain': 'nope.example', 'valid': None, 'reason_code': code, 'checks': []})
    yield plain_ssl_report(None)


def web_reports():
    for verdict, source, codes, http, provider, tls in itertools.product(
            ('malicious', 'suspicious', 'clean', 'unknown', None), ('link', 'qr', 'site'),
            [[c] for c in WEB_FINDINGS] + [list(WEB_FINDINGS), []],
            ({'chain': [{}, {}, {}], 'final_url': 'https://other.example/'}, {'chain': [{}]}, {}),
            ('completed', 'not_requested', None), ('completed', 'invalid', None)):
        yield plain_web_report({'url': 'https://shop.example/pay', 'verdict': verdict, 'findings': [{'code': c} for c in codes],
                                'http': http, 'provider': {'status': provider}, 'tls': {'status': tls},
                                'assessment_status': 'partial' if verdict == 'unknown' else 'completed'}, source=source)
    yield plain_web_report(None)


def qr_reports():
    """Every QR type and signal, with every fact name and our own fact words; other values are data from the code."""
    from services.simple_report_view import QR_FACTS, QR_VALUES
    facts = [[name, value] for name, value in zip(sorted(QR_FACTS), itertools.cycle(sorted(QR_VALUES)))]
    for kind, signal, lists in itertools.product(QR_TYPES, list(QR_SIGNALS) + [None], (None, 'not_found', 'matched', 'unavailable')):
        yield plain_qr_report({'type': kind, 'signals': [signal] if signal else [], 'name': 'ACME' if kind == 'payment' else '',
                               'facts': facts + [['Bank', 'Bank code 00061']],
                               'lists': {'usom': lists, 'urlhaus': 'not_found'} if lists else None})
    yield plain_qr_report({'type': 'payment', 'signals': ['crc_mismatch', 'iban_invalid']})
    yield plain_qr_report(None)


def subdomain_reports():
    for found, active, redirects, errors, wildcard, partial, ct, groups in itertools.product(
            (0, 1, 5), (0, 1, 3), (0, 2), (0, 4), (False, True), (False, True), ('completed', 'not_requested', 'failed'),
            ({}, {'dns_only': ['a'], 'http_error': ['b']}, {'http_error': ['b', 'c']})):
        yield plain_subdomain_report({'domain': 'example.com', 'total_found': found, 'active_count': active, 'redirect_count': redirects,
                                      'dns_error_count': errors, 'total_checked': 120, 'wildcard': {'detected': wildcard},
                                      'assessment_status': 'partial' if partial else 'completed', 'subdomains': groups,
                                      'sources': [{'name': 'Certificate Transparency', 'status': ct}]})
    hosts = ['shop.example.com', 'old.example.com', 'dev.example.com', 'test.example.com']
    for listed, takeover, problems, lists in itertools.product(
            ([], hosts[:1], hosts), ({}, {'count': 1, 'owner': False}, {'count': 2, 'owner': False},
                                    {'count': 2, 'owner': True, 'details': [{'host': h, 'provider': 'Heroku'} for h in hosts[:2]]},
                                    {'count': 0, 'owner': True, 'details': [{'host': h, 'provider': 'GitHub Pages', 'confidence': 'possible'} for h in hosts[:2]]}),
            ([], [{'host': h, 'problem': 'invalid'} for h in hosts], [{'host': hosts[0], 'problem': 'expires_soon', 'days': 5}]),
            ({'usom': 'not_found', 'urlhaus': 'not_found'}, {'usom': 'unavailable', 'urlhaus': 'not_found'})):
        report = {'domain': 'example.com', 'total_found': 4, 'active_count': 2, 'total_checked': 120, 'assessment_status': 'completed',
                  'listed': listed, 'certificate_problems': problems, 'lists': lists, 'wildcard': {'detected': False}}
        if takeover:
            report['takeover'] = takeover
        yield plain_subdomain_report(report)
    yield plain_subdomain_report(None)


def file_reports():
    flags = [{}, {'eicar': True}, {'matched': 'AgentTesla'}, {'matched': ''}, {'disguised_name': 'invoice.pdf.exe'},
             {'disguised_name': 'right-to-left override'}, {'spoofed': 'EXE'}, {'spoofed': ''},
             {'meta': {'has_macros': True}}, {'meta': {'has_javascript': True}}, {'meta': {'has_actions': True}},
             {'meta': {'has_macros': True, 'has_javascript': True, 'has_actions': True}},
             {'meta': {'has_macros': True, 'has_javascript': True}}, {'meta': {'has_macros': True, 'has_actions': True}},
             {'meta': {'has_javascript': True, 'has_actions': True}},
             {'meta': {'suspicious': ['External Office relationship: http://x']}}, {'meta': {'has_path_traversal': True, 'is_archive': True}},
             {'rules': ['a']}, {'rules': ['a', 'b']}, {'darkweb': True}, {'meta': {'encrypted': True, 'is_archive': True}},
             {'meta': {'is_archive': True, 'payload_inspection': {'status': 'assessed', 'inspected_members': 4}}},
             {'meta': {'is_archive': True}}, {'links': 1}, {'links': 3}, {'meta': {'error': 'x'}}, {'missing': ['a']},
             {'missing': ['a', 'b']}, {'actual': 'PDF'}, {'benign': True, 'meta': {'has_macros': True}}]
    for verdict, flag, name in itertools.product(list(FILE_VERDICTS) + ['bogus'], flags, ('report.pdf', '')):
        meta = dict(flag.get('meta', {}))
        report = {'verdict': verdict, 'filename': name, 'metadata': meta, 'file_size_bytes': 2048, 'scanned_at': '2026-05-01T10:00:00Z',
                  'file_type': {'actual_type': flag.get('actual', flag.get('spoofed', 'pdf')), 'is_spoofed': 'spoofed' in flag},
                  'yara': {'matched_rules': flag.get('rules', []), 'status': 'completed'},
                  'iocs': {'urls': ['u'] * flag.get('links', 0), 'onion_addresses': ['x.onion'] if flag.get('darkweb') else []},
                  'malwarebazaar': ({'status': 'matched', 'is_malicious': True, 'signature': flag['matched']} if 'matched' in flag
                                    else {'status': 'not_found'}),
                  'eicar': bool(flag.get('eicar')), 'disguised_name': flag.get('disguised_name'),
                  'is_likely_benign': bool(flag.get('benign')), 'missing_checks': flag.get('missing', [])}
        yield plain_file_report(report)
    yield plain_file_report({'verdict': 'unknown', 'malwarebazaar': {'status': 'unavailable'}})
    yield plain_file_report(None)


def email_reports():
    base = email_fixtures.report()
    dns_variants = [
        {}, {'mx': {'status': 'not_found'}}, {'mx': {'status': 'found', 'records': [{'exchange': '.'}]}},
        {'mx': {'status': 'found', 'infrastructure': [{'unsafe_addresses': ['10.0.0.1']}]}},
        {'spf': {'status': 'not_found'}}, {'dmarc': {'status': 'not_found'}},
        {'spf': {'status': 'not_found'}, 'dmarc': {'status': 'not_found'}},
        {'spf': {'status': 'found', 'audit': {'configuration_valid': False}}},
        {'spf': {'status': 'found', 'audit': {'configuration_valid': False}}, 'dmarc': {'status': 'found', 'audit': {'configuration_valid': False}}},
        {'dmarc': {'status': 'found', 'policy': 'none'}}, {'mx': {'status': 'error'}, 'spf': {'status': 'error'}},
    ]
    others = [{}, {'blacklist': {'is_blacklisted': True, 'blacklisted_on': ['zen.spamhaus.org']}},
              {'blacklist': {'is_blacklisted': True}}, {'blacklist': {}}, {'is_disposable': True}, {'is_free': True},
              {'domain_info': {'age_days': 1}}, {'domain_info': {'age_days': 10}}, {'domain_info': {'age_days': 300}},
              {'domain_info': {'error': 'x'}}, {'smtp': {'coverage_status': 'checked', 'valid': False}},
              {'smtp': {'coverage_status': 'checked', 'valid': True}}, {'domain': None, 'email': 'x@'},
              # email-evidence-v7: threat lists for the domain, a provider typo, an official domain
              {'blacklist': {'kind': 'threat_lists', 'is_blacklisted': True, 'blacklisted_on': ['USOM']}},
              {'blacklist': {'kind': 'threat_lists', 'is_blacklisted': True}},
              {'blacklist': {'kind': 'threat_lists', 'is_blacklisted': False, 'coverage_status': 'completed', 'clean_on': ['USOM', 'URLhaus']}},
              {'name_signals': [{'code': 'provider_typo', 'strong': True, 'brand': 'gmail', 'brand_name': 'Gmail', 'real': 'gmail.com'}]},
              {'official_brand': 'PayPal'}]
    for verdict, dns_change, other, missing in itertools.product(EMAIL_VERDICTS, dns_variants, others, ([], ['a'], ['a', 'b'])):
        data = copy.deepcopy(base)
        data['dns'].update(copy.deepcopy(dns_change))
        data.update(copy.deepcopy(other))
        data['assessment'] = {'verdict': verdict, 'missing_checks': missing, 'copies_brand': True}
        yield plain_email_report(data)
    for policy in ('reject', 'quarantine', 'none'):
        data = copy.deepcopy(base)
        data['dns']['dmarc'] = {'status': 'found', 'policy': policy}
        data.update(official_brand='PayPal', assessment={'verdict': 'no_indicators', 'missing_checks': []})
        yield plain_email_report(data)
    yield plain_email_report(None)


def ip_reports():
    for status, score, reports, extra in itertools.product(
            ('matched', 'not_found', 'unavailable'), (0, 20, 87), (1, 412),
            ({}, {'is_tor': True}, {'is_tor': False, 'usage_type': 'Data Center/Web Hosting/Transit'},
             {'is_whitelisted': True, 'usage_type': 'Fixed Line ISP'}, {'distinct_reporters': 0})):
        yield plain_ip_report(ip_domain_fixtures.ip(status, score, reports, **extra))
    for usage in ('Commercial', 'Organization', 'Government', 'Military', 'University/College/School', 'Library',
                  'Content Delivery Network', 'Fixed Line ISP', 'Mobile ISP', 'Data Center/Web Hosting/Transit',
                  'Search Engine Spider', 'Reserved'):
        yield plain_ip_report(ip_domain_fixtures.ip(usage_type=usage))
    for owner_fields in ({'asn': None}, {'country': ''}, {'asn': None, 'country': ''}, {'org': '', 'isp': ''}):
        data = ip_domain_fixtures.ip('matched', 60, 3)
        data.update(owner_fields)
        yield plain_ip_report(data)
    for listed in ('feodo', 'drop', 'usom', 'urlhaus', 'tor'):
        for status in ('matched', 'unavailable'):
            data = ip_domain_fixtures.ip(status, 0, 0)
            data['lists'] = {name: {'status': 'matched' if name == listed else 'not_found'}
                             for name in ('tor', 'feodo', 'drop', 'usom', 'urlhaus')}
            data.update(ptr='dns.example.net', is_hosting=True)
            yield plain_ip_report(data)
    data = ip_domain_fixtures.ip()
    data['lists'] = {'feodo': {'status': 'matched'}, 'usom': {'status': 'matched'}, 'drop': {'status': 'unavailable'}}
    yield plain_ip_report(data)
    data['lists'] = {'feodo': {'status': 'not_found'}, 'drop': {'status': 'unavailable'}}
    yield plain_ip_report(data)
    yield plain_ip_report(None)


def domain_reports():
    variants = [{}, {'age_days': 4}, {'age_days': 1}, {'age_days': 100}, {'age_days': 400}, {'status': ['client hold']},
                {'status': ['pending delete']}, {'days_until_expiry': 1}, {'days_until_expiry': 20}, {'days_until_expiry': 0},
                {'days_until_expiry': 900}, {'days_until_expiry': -3}, {'spf_observation': {'status': 'multiple_records'}},
                {'coverage': {'whois': 'unavailable'}, 'age_days': None, 'days_until_expiry': None}, {'registrar': ''},
                {'dns': [{'type': 'A'}]}, {'dns': [{'type': 'MX'}]}, {'dns': []}]
    clean = {'usom': 'not_found', 'web_risk': 'not_found', 'urlhaus': 'not_found'}
    def rep(**kw):
        return {'reputation': {'status': 'assessed', 'verdict': 'unknown', 'codes': [], 'brand': None, 'lists': dict(clean),
                               'malware_host': 'not_found', 'established': False, **kw}}
    variants += [rep(), rep(lists={**clean, 'web_risk': 'unavailable'}), rep(lists={k: 'unavailable' for k in clean}),
                 rep(malware_host='matched'), rep(malware_host='matched', established=True), {'reputation': {'status': 'unavailable'}}]
    variants += [rep(codes=[code], verdict='malicious') for code in ('usom_listed', 'urlhaus_match', 'web_risk_malware',
                                                                     'web_risk_unwanted_software', 'web_risk_social_engineering')]
    from services.domain_report_view import NAME_CODES
    for code in sorted(NAME_CODES):
        for verdict in ('suspicious', 'high_risk'):
            variants += [rep(codes=[code], verdict=verdict), rep(codes=[code, 'risky_tld'], verdict=verdict, brand='Garanti BBVA')]
    variants += [{**rep(), 'official_brand': 'Akbank'}, {**rep(codes=['usom_listed']), 'official_brand': 'Akbank'},
                 {**rep(), 'official_brand': 'Akbank', 'age_days': 4},
                 {**rep(), 'hosting': {'org': 'Example Hosting', 'country': 'Germany'}, 'dnssec': True},
                 {**rep(), 'dnssec': False}]
    variants += [{**rep(), 'email_protection': {'dmarc': value}} for value in ('reject', 'quarantine', 'none', 'missing', 'unavailable')]
    variants += [{**rep(), 'email_protection': {'dmarc': 'none'}, 'dns': []}]
    for change in variants:
        yield plain_domain_report(ip_domain_fixtures.domain(**change))
    yield plain_domain_report({'domain': 'gogle.cm', 'verdict': 'no_domain', 'dns': [], 'coverage': {'whois': 'not_found'}})
    yield plain_domain_report(None)


def all_reports():
    for builder in (url_reports, password_reports, ssl_reports, web_reports, qr_reports, subdomain_reports, file_reports,
                    email_reports, ip_reports, domain_reports):
        yield from builder()


def text_fields(plain):
    """(where, text) for every translatable text field of a plain summary."""
    for key in ('label', 'headline', 'summary', 'why_title', 'checked', 'tally', 'share_text', 'not_visited'):
        if isinstance(plain.get(key), str):
            yield key, plain[key]
    for i, reason in enumerate(plain['reasons']):
        yield f'reasons[{i}].title', reason['title']
        yield f'reasons[{i}].detail', reason['detail']
    for i, action in enumerate(plain['actions']):
        yield f'actions[{i}]', action
    for i, item in enumerate(plain['checks']):
        yield f'checks[{i}].name', item['name']
        yield f'checks[{i}].result', item['result']


def neutral(text):
    return text in NEUTRAL_VALUES or bool(NEUTRAL.fullmatch(text))


class CoverageTests(unittest.TestCase):
    def test_every_sentence_the_builders_produce_is_translated(self):
        for lang in ('tr', 'ar'):
            with self.subTest(lang=lang):
                self.check_coverage(lang)

    def check_coverage(self, lang):
        untranslated, count = set(), 0
        for plain in all_reports():
            count += 1
            turkish = translate_plain(plain, lang)
            self.assertEqual(turkish['url'], plain['url'])
            self.assertEqual(turkish['tone'], plain['tone'])
            self.assertEqual([c['state'] for c in turkish['checks']], [c['state'] for c in plain['checks']])
            self.assertEqual([r['tone'] for r in turkish['reasons']], [r['tone'] for r in plain['reasons']])
            translated = dict(text_fields(turkish))
            for where, text in translated.items():  # an untranslated age inside a translated sentence
                self.assertIsNone(re.search(r'\d+ (day|days|months|years)\b', text), (where, text))
                if lang == 'ar':  # a number with the wrong Arabic noun form ('3 يوم')
                    self.assertIsNone(re.search(r'(?<![\d,.])(?:[3-9]|10) يوم(?![\u064b-\u065f\w])', text), (where, text))
            for where, english in text_fields(plain):
                if translated[where] == english and not neutral(english):
                    untranslated.add((where.split('[')[0] + where.split(']')[-1], english))
                if where == 'tally':
                    for part in english.split(' · ') if english else []:
                        self.assertNotEqual(translate(part, lang), part, part)
            if plain.get('share_text'):
                self.assertTrue(turkish['share_text'].endswith(f'https://myscanners.com/?lang={lang}'), turkish['share_text'])  # opens in the reader's language
        self.assertGreater(count, 2000)
        self.assertEqual(sorted(untranslated), [])

    def test_share_text_keeps_the_defanged_address(self):
        _, plain = url_fixtures.report('http://update-chrome-free.top/setup.exe', https=False, age=12, urlhaus=True)
        turkish = translate_plain(plain, 'tr')['share_text']
        self.assertIn('hxxp://update-chrome-free[.]top/setup[.]exe', turkish)
        self.assertTrue(turkish.startswith('Uyarı: MyScanner bu bağlantıyı tehlikeli olarak'))

    def test_arabic_share_text_isolates_the_address_and_links_in_arabic(self):
        _, plain = url_fixtures.report('http://update-chrome-free.top/setup.exe', https=False, age=12, urlhaus=True)
        arabic = translate_plain(plain, 'ar')['share_text']
        self.assertIn('\u2066hxxp://update-chrome-free[.]top/setup[.]exe\u2069', arabic)
        self.assertTrue(arabic.endswith('https://myscanners.com/?lang=ar'))
        self.assertTrue(plain['share_text'].endswith('https://myscanners.com'))  # English keeps the plain address

    def test_email_ip_and_file_share_texts_are_defanged(self):
        # A chat app turns 'name.com' into a link; the share text must not hand anyone a clickable address.
        seen = 0
        for builder in (email_reports, ip_reports, file_reports):
            for plain in builder():
                text = plain.get('share_text') or ''
                body = text.rsplit(' Check ', 1)[0]
                if re.search(r'\w\.\w', body):
                    self.fail(text)
                seen += bool(text)
        self.assertGreater(seen, 10)

    def test_website_share_text_speaks_of_a_website(self):
        seen = set()
        for plain in (r for r in web_reports() if r.get('share_text') and 'website' in r['share_text']):
            self.assertTrue(plain['share_text'].endswith('Check sites free at https://myscanners.com'), plain['share_text'])
            self.assertIn('هذا الموقع', translate_plain(plain, 'ar')['share_text'])
            self.assertIn('Siteleri', translate_plain(plain, 'tr')['share_text'])
            seen.add(plain['tone'])
        self.assertEqual(seen, {'danger', 'caution', 'safe', 'unknown'})

    def test_site_page_findings_are_translated(self):
        from services.site_i18n import _catalogs, _lookup
        for lang, expected in (('ar', 'الإنجليزية'), ('tr', 'İngilizce')):
            catalog = _catalogs()[lang]
            sentence = 'Our server is outside Turkey, so the site showed its English pages. What you see in Turkey may differ.'
            self.assertIn(expected, _lookup(sentence, catalog, lang))
            self.assertNotIn('years', _lookup('Long-standing domain history (25 years 11 months).', catalog, lang))
        self.assertIn('25 سنة و11 شهرًا', _lookup('Long-standing domain history (25 years 11 months).', _catalogs()['ar'], 'ar'))

    def test_catalog_templates_are_consistent(self):
        placeholder = re.compile(r'\{([a-z_]+)\}')
        for english, turkish in TR.items():
            self.assertTrue(set(placeholder.findall(turkish)) <= set(placeholder.findall(english)), english)
            self.assertNotIn('’', turkish, english)  # Turkish suffixes use a straight apostrophe
            if english.isupper():
                self.assertTrue(turkish.isupper(), english)


class TranslateTests(unittest.TestCase):
    def test_exact_match(self):
        self.assertEqual(translate('DANGEROUS', 'tr'), 'TEHLİKELİ')
        self.assertEqual(translate('Don’t open this link', 'tr'), 'Bu bağlantıyı açma')

    def test_template_translates_the_captured_values(self):
        self.assertEqual(translate('It was registered 3 months ago.', 'tr'), '3 ay önce kaydedilmiş.')
        self.assertEqual(translate('A password-cracking model rates it very weak.', 'tr'), 'Bir şifre kırma modeline göre çok zayıf.')
        self.assertEqual(translate('in 23 months', 'tr'), '23 ay içinde')
        self.assertEqual(translate('1 day', 'tr'), '1 gün')

    def test_most_specific_template_wins_and_data_is_kept(self):
        self.assertEqual(translate('The connection used TLSv1. Modern sites use TLS 1.2 or 1.3.', 'tr'),
                         'Bağlantıda TLSv1 kullanıldı. Modern siteler TLS 1.2 ya da 1.3 kullanır.')
        self.assertEqual(translate('The page shows the Weak brand, but the address doesn’t belong to Weak.', 'tr'),
                         'Sayfa Weak markasını gösteriyor ama adres Weak markasına ait değil.')

    def test_tally_parts_are_translated_separately(self):
        self.assertEqual(translate_tally('2 bad · 1 warning · 3 fine · 1 not checked', 'tr'),
                         '2 tehlikeli · 1 uyarı · 3 sorunsuz · 1 kontrol edilmedi')
        self.assertEqual(translate_tally('', 'tr'), '')

    def test_unknown_text_falls_back_to_english(self):
        self.assertEqual(translate('Something new the catalog has never seen.', 'tr'), 'Something new the catalog has never seen.')
        self.assertIsNone(translate(None, 'tr'))

    def test_input_is_not_mutated_and_english_is_unchanged(self):
        _, plain = url_fixtures.report('https://www.wikipedia.org/')
        before = copy.deepcopy(plain)
        turkish = translate_plain(plain, 'tr')
        self.assertEqual(plain, before)
        self.assertEqual(turkish['label'], 'GÜVENLİ GÖRÜNÜYOR')
        self.assertIs(translate_plain(plain, 'en'), plain)
        self.assertEqual(translate('DANGEROUS', 'en'), 'DANGEROUS')

    def test_preferred_language(self):
        self.assertEqual(preferred_language('tr-TR,tr;q=0.9,en;q=0.8'), 'tr')
        self.assertEqual(preferred_language('en-US'), 'en')
        self.assertEqual(preferred_language(None), '')


class MobileApiLanguageTests(unittest.TestCase):
    # The mobile API tests' app, users and token helpers.
    setUpClass = classmethod(test_mobile_api.MobileApiTests.setUpClass.__func__)
    tearDownClass = classmethod(test_mobile_api.MobileApiTests.tearDownClass.__func__)
    setUp = test_mobile_api.MobileApiTests.setUp
    login = test_mobile_api.MobileApiTests.login
    token = test_mobile_api.MobileApiTests.token
    auth = test_mobile_api.MobileApiTests.auth

    def check(self, token, **headers):
        # What app 0.11.0 sends for "Summer2024!": the results measured on the phone, never the password.
        return self.client.post('/api/mobile/v1/tools/password-summary', headers={**self.auth(token), **headers},
                                json={'length': 11, 'rank': 1, 'guesses_log10': 5.3, 'patterns': [], 'pwned': {'status': 'skipped'}})

    def test_turkish_summary_on_request(self):
        token = self.token()
        english = self.check(token)
        self.assertEqual(english.status_code, 200)
        self.assertEqual(english.json['plain']['headline'], 'This password is easy to guess')
        turkish = self.check(token, **{'Accept-Language': 'tr-TR,tr;q=0.9,en;q=0.5'})
        self.assertEqual(turkish.status_code, 200)
        self.assertEqual(turkish.json['plain']['headline'], 'Bu şifre kolay tahmin edilir')
        self.assertEqual(turkish.json['plain']['label'], 'ZAYIF')
        self.assertEqual(turkish.json['plain']['tone'], 'caution')
        self.assertEqual(turkish.json['local_strength'], english.json['local_strength'])  # only the summary changes
        self.assertEqual(int(turkish.headers['Content-Length']), len(turkish.get_data()))
        self.assertIn('Accept-Language', turkish.headers.get('Vary', ''))
        self.assertEqual(self.check(token, **{'Accept-Language': 'en-GB'}).json['plain']['headline'], 'This password is easy to guess')

    def test_arabic_app_gets_arabic_summaries(self):
        # App 0.9.0 has Arabic screens and sends Accept-Language: ar when Arabic is chosen.
        arabic = self.check(self.token(), **{'Accept-Language': 'ar'})
        self.assertEqual(arabic.status_code, 200)
        self.assertEqual(arabic.json['plain']['headline'], 'كلمة المرور هذه سهلة التخمين')

    def test_errors_in_the_readers_language(self):
        token = self.token()
        response = self.client.post('/api/mobile/v1/tools/password-summary', headers={**self.auth(token), 'Accept-Language': 'tr'},
                                    json={'length': 0})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json['error'], 'Uzunluk 1 ile 128 karakter arasında olmalı.')
        self.assertEqual(int(response.headers['Content-Length']), len(response.get_data()))
        arabic = self.client.post('/api/mobile/v1/tools/url', headers={**self.auth(token), 'Accept-Language': 'ar'},
                                  json={'url': 'not-a-link'})
        self.assertEqual(arabic.status_code, 400)
        self.assertTrue(arabic.json['error'].startswith('اكتب رابطًا عامًا يبدأ بـ http أو https'))
        # #92: words in the link box belong to the message check, said in the reader's language.
        words = self.client.post('/api/mobile/v1/tools/url', headers={**self.auth(token), 'Accept-Language': 'ar'},
                                 json={'url': 'hello there'})
        self.assertEqual(words.status_code, 400)
        self.assertEqual(words.json['error'], 'يبدو هذا رسالة وليس رابطًا. الأداة المخصّصة لها هي فحص الرسائل.')
        self.assertEqual(words.json['wrong_tool']['tool'], 'message')
        english = self.client.post('/api/mobile/v1/tools/password-summary', headers=self.auth(token), json={'length': 0})
        self.assertEqual(english.json['error'], 'The length must be 1 to 128 characters.')


if __name__ == '__main__':
    unittest.main()


def test_country_names_are_translated():
    """#105: "Hosted in: Canada" stayed English in the Arabic report."""
    from services.report_i18n import translate
    assert translate('Canada', 'ar') == 'كندا' and translate('Canada', 'tr') == 'Kanada'
    assert translate('Canada (DB-IP)', 'ar') == 'كندا (DB-IP)'
    assert translate('Hong Kong', 'ar') == 'هونغ كونغ'
    assert 'ألمانيا' in translate('Network owner in Germany. The location is approximate and never points to a person.', 'ar')
    assert translate('Atlantis', 'ar') == 'Atlantis'
