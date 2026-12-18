"""A fake prize page drawn by JavaScript (site-trust-v3, page-brand-v1).

The website check read only the page's HTML, so a page built by scripts looked empty and clean while
the link check (which opens a browser) called it dangerous. The site check now judges the text the
preview browser drew too, calls a page that names a well-known company on someone else's address a fake
when it also promises prizes or shows fake comments, and counts a site under 90 days as new.
All names and addresses here are made up.
"""
import unittest
from unittest.mock import patch

from flask import Flask

from services import site_trust, url_tricks
from services.report_i18n import translate_plain
from services.simple_report_view import plain_web_report

FAKE = {'examplemart': {'examplemart.example'}}
WALL = ' '.join(['Great, thank you @ExampleMart! Like · Reply 5 minutes ago'] * 3)
PRIZE_PAGE = ('ExampleMart - Holiday Gift\nCongratulations you won a gift card from ExampleMart. '
              'Answer 4 questions. ' + WALL)


def site_report(url='https://random-name.example/abc', age=82, static_signals=()):
    return {'url': url, 'verdict': 'clean', 'assessment_status': 'completed',
            'http': {'status': 'completed', 'final_url': url, 'chain': [{'url': url}]},
            'tls': {'status': 'completed'}, 'content': {'status': 'completed'}, 'provider': {'status': 'not_requested'},
            'trust': {'brand': None, 'official_brand': None, 'web_risk': {'status': 'not_found'},
                      'lists': {'usom': 'not_found', 'urlhaus': 'not_found'},
                      'domain_age': {'status': 'completed', 'age_days': age}, 'scam_signals': list(static_signals)},
            'findings': [], 'stats': {}}


class BrandClaimTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.dict(url_tricks.BRANDS, FAKE)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_named_in_the_title_or_three_times_in_the_text(self):
        self.assertEqual(url_tricks.brand_claimed('ExampleMart Gift', '', 'https://random-name.example/'), 'examplemart')
        self.assertEqual(url_tricks.brand_claimed('', PRIZE_PAGE, 'https://random-name.example/'), 'examplemart')
        self.assertIsNone(url_tricks.brand_claimed('News', 'ExampleMart opened a store.', 'https://news.example/'))

    def test_the_company_own_site_claims_nothing(self):
        self.assertIsNone(url_tricks.brand_claimed('ExampleMart', PRIZE_PAGE, 'https://www.examplemart.example/'))

    def test_brands_every_page_names_count_only_in_the_title(self):
        text = 'Share on Facebook. Follow us on facebook. facebook facebook'
        self.assertIsNone(url_tricks.brand_claimed('My shop', text, 'https://shop.example/'))


class SiteCheckTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.dict(url_tricks.BRANDS, FAKE)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_browser_text_turns_an_empty_page_into_a_fake_company_page(self):
        report = site_report()
        self.assertTrue(site_trust.add_rendered(report, PRIZE_PAGE))
        codes = {f['code']: f['severity'] for f in report['findings']}
        self.assertEqual(codes['page_claims_brand'], 'warning')
        self.assertIn('prize_offer', codes)
        self.assertIn('fake_comments', codes)
        self.assertEqual(codes['new_domain'], 'warning')  # 82 days, and pretending: no longer just "new"
        self.assertEqual(report['verdict'], 'malicious')
        self.assertEqual(report['trust']['page_brand'], 'Examplemart')
        plain = plain_web_report(report, source='site')
        self.assertEqual(plain['tone'], 'danger')
        self.assertIn('It pretends to be Examplemart to collect your details.', plain['summary'])
        rows = {c['name']: (c['state'], c['result']) for c in plain['checks']}
        self.assertEqual(rows['Copies a brand’s name'], ('bad', 'Examplemart'))
        self.assertEqual(rows['Threat lists'][0], 'ok')  # not listed anywhere: we say so, and why it is dangerous
        self.assertEqual(rows['Page content'], ('warn', 'Scam signs'))
        arabic = str(translate_plain(plain, 'ar'))
        self.assertIn('يتظاهر بأنه Examplemart', arabic)
        self.assertIn('Kendini Examplemart gibi gösteriyor', str(translate_plain(plain, 'tr')))

    def test_a_shop_that_sells_the_company_goods_is_not_a_fake(self):
        report = site_report(url='https://shop.example/')
        site_trust.add_rendered(report, 'Shop\nExampleMart cards. ExampleMart gift boxes. ExampleMart bags. Add to basket.')
        self.assertNotIn('page_claims_brand', {f['code'] for f in report['findings']})
        self.assertNotEqual(report['verdict'], 'malicious')

    def test_nothing_new_in_the_browser_text_changes_nothing(self):
        report = site_report(age=4000)
        self.assertFalse(site_trust.add_rendered(report, 'Welcome\nOur bakery opens at nine.'))
        self.assertEqual(report['verdict'], 'clean')
        self.assertFalse(site_trust.add_rendered(report, None))

    def test_a_site_under_ninety_days_is_new(self):
        signals = []
        young = {'status': 'completed', 'age_days': 82}
        found = site_trust.content_findings(signals, young, 82 < site_trust.NEW_DOMAIN_DAYS, None, False)
        self.assertEqual([(f['code'], f['severity']) for f in found], [('new_domain', 'info')])
        report = site_report()
        report['findings'] = found
        rows = {c['name']: (c['state'], c['result']) for c in plain_web_report(report, source='site')['checks']}
        self.assertEqual(rows['Domain age'], ('info', '82 days'))
        self.assertIn('بضعة أشهر', str(translate_plain(plain_web_report(report, source='site'), 'ar')))

    def test_the_static_page_alone_can_show_the_fake(self):
        _, findings = site_trust.assess('https://random-name.example/', 'https://random-name.example/', PRIZE_PAGE, [], False,
                                        lookup=lambda urls: {'status': 'not_found'}, title='ExampleMart - Holiday Gift',
                                        age_future=_Done({'status': 'completed', 'age_days': 400}))
        self.assertIn('page_claims_brand', {f['code'] for f in findings})

    def test_the_site_job_judges_the_screenshot_text(self):
        from services import evidence_jobs
        report = site_report()

        def shot(url, user_id, seen=None):
            seen['text'] = PRIZE_PAGE
            return 'a' * 32
        with patch('services.site_analyzer.SiteAnalyzer.comprehensive_analysis', return_value=report), \
                patch('services.url_screenshot.capture_site_screenshot', side_effect=shot), \
                patch.object(evidence_jobs, '_add_ai_receipt'), patch('services.report_receipts.issue_receipt', return_value=None):
            app = Flask('page-brand-test')
            app.config['SECRET_KEY'] = 'test-only'
            with app.app_context():
                result = evidence_jobs._site({'domain': report['url'], 'include_provider': False, 'include_discovery': False}, 7)
        self.assertEqual(result['verdict'], 'malicious')
        self.assertEqual(result['plain']['tone'], 'danger')


class _Done:
    def __init__(self, value):
        self.value = value

    def result(self, timeout=None):
        return self.value


class LinkCheckTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.dict(url_tricks.BRANDS, FAKE)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_link_report_names_the_company_the_page_pretends_to_be(self):
        from test_url_address_tricks import scan
        page = {'title': 'Gift', 'content_risk_score': 0, 'status_code': 200, 'visible_text_length': 900,
                'scam_signals': ['prize_offer', 'fake_comments'], 'brand_claimed': 'examplemart'}
        result, plain = scan('https://random-name.example/abc', age=60, page=page)
        self.assertIn('page_claims_brand', [r['code'] for r in result['reasons']])
        self.assertIn('It pretends to be Examplemart', str(plain))
        rows = {c['name']: (c['state'], c['result']) for c in plain['checks']}
        self.assertEqual(rows['Look-alike or fake brand'], ('bad', 'Examplemart'))
        self.assertIn('Kendini Examplemart gibi gösteriyor', str(translate_plain(plain, 'tr')))

    def test_without_prizes_or_fake_comments_the_name_alone_says_nothing(self):
        from test_url_address_tricks import scan
        page = {'title': 'Shop', 'content_risk_score': 0, 'status_code': 200, 'visible_text_length': 900,
                'scam_signals': [], 'brand_claimed': 'examplemart'}
        result, _ = scan('https://shop.example/', age=4000, page=page)
        self.assertNotIn('page_claims_brand', [r['code'] for r in result['reasons']])

    def test_a_gift_card_worth_a_sum_is_a_prize_offer(self):
        from services.scam_content import scam_signals
        self.assertIn('prize_offer', scam_signals('You will have a chance to get a Gift card worth ₺5.000.', []))
        self.assertNotIn('prize_offer', scam_signals('Gift cards can be bought at the till.', []))

    def test_the_page_scan_records_the_claimed_brand(self):
        from services.url_analyzer import apply_rendered_text
        page = apply_rendered_text({'scam_signals': []}, 'https://random-name.example/abc', PRIZE_PAGE)
        self.assertEqual(page['brand_claimed'], 'examplemart')
        self.assertIn('prize_offer', page['scam_signals'])


if __name__ == '__main__':
    unittest.main()
