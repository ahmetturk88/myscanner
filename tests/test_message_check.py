"""Message check: masking, links, scam signs, link lookups, AI opinion and the web/app API. No network, no real AI."""
from session_login import login_id
import json
import unittest
from unittest.mock import patch

import test_task_ownership  # noqa: F401  (sets up the test database)
from extensions import db
from models import User
from services import message_check as mc
from services.report_i18n import translate, translate_plain

PARCEL = 'PTT: Kargonuz adres eksikligi nedeniyle bekliyor. 24 saat icinde ek ücret ödeyin: ptt-kargo.info/takip?no=1 Bilgi: 0532 123 45 67'


class FakeAnalyzer:
    """Stands in for URLAnalyzer: never touches the network. `listed` hosts are on a threat list."""
    def __init__(self, listed=(), tricks=(), missing=()):
        self.listed, self.tricks, self.missing, self.asked = set(listed), set(tricks), set(missing), []

    def host_dns_status(self, host):
        return 'not_found' if host in self.missing else 'found'

    def check_phishing_indicators(self, url):
        return {'issues': ['Possible typosquatting of paypal.com'] if any(t in url for t in self.tricks) else []}

    def check_osint_sources(self, url):
        self.asked.append(url)
        bad = any(h in url for h in self.listed)
        return {'urlhaus': bad, 'urlhaus_status': 'matched' if bad else 'not_found',
                'web_risk': {'status': 'matched' if bad else 'not_found'}, 'osint_risk_score': 60 if bad else 0}


class EngineTests(unittest.TestCase):
    def test_personal_data_is_masked_before_anything_else(self):
        masked, counts = mc.redact('IBAN TR12 0006 2000 1234 0006 2954 32, ara 0532 123 45 67 / +90 532 1234567, '
                                   'mail ali@ornek.com, TC 12345678901, kart 4111 1111 1111 1111')
        for secret in ('2954', '45 67', '1234567', 'ali@', '12345678901', '4111'):
            self.assertNotIn(secret, masked)
        self.assertEqual(counts, {'iban': 1, 'card': 1, 'email': 1, 'phone': 2, 'national_id': 1})

    def test_links_include_the_bare_forms_scam_texts_use_but_not_emails(self):
        self.assertEqual(mc.find_links('ptt-kargo.info/takip?no=1, https://bit.ly/x). www.firma.com.tr info@firma.com https://bit.ly/x'),
                         ['ptt-kargo.info/takip?no=1', 'https://bit.ly/x', 'www.firma.com.tr'])
        self.assertEqual(mc.defang('https://ptt-kargo.info/takip'), 'hxxps://ptt-kargo[.]info/takip')

    def test_signals_find_scam_tricks_and_leave_ordinary_words_alone(self):
        self.assertEqual(mc.find_signals(PARCEL), ['payment', 'parcel', 'urgent'])
        self.assertEqual(mc.find_signals('Akşam arasında buluşalım mı? Annem selam söyledi.'), [])

    def test_a_listed_link_is_a_scam_whatever_the_ai_says(self):
        analyzer = FakeAnalyzer(listed={'ptt-kargo.info'})
        result = mc.assess(PARCEL, analyzer=analyzer, ai=lambda system, turns: '{"verdict": "safe", "reasons": [], "actions": []}')
        self.assertEqual(result['plain']['tone'], 'danger')
        self.assertEqual(result['links'][0]['state'], 'bad')
        self.assertEqual(analyzer.asked, ['https://ptt-kargo.info/takip?no=1'])  # looked up, never fetched

    def test_the_ai_reads_only_masked_text_and_can_only_make_it_stricter(self):
        seen = []

        def ai(system, turns):
            seen.append(turns[0]['text'])
            return 'Sure: {"verdict": "scam", "reasons": ["Gerçek PTT mesajı ücret istemez."], "actions": ["Linke tıkla."]}'
        result = mc.assess('Merhaba, yarın 0532 123 45 67 numaradan arar mısın?', language='tr', analyzer=FakeAnalyzer(), ai=ai)
        self.assertNotIn('123 45 67', seen[0])
        self.assertIn('[phone]', seen[0])
        self.assertEqual(result['plain']['tone'], 'danger')  # the reviewer decides; rules are only hints
        self.assertEqual(result['plain']['ai_reasons'], ['Gerçek PTT mesajı ücret istemez.'])
        self.assertNotIn('Linke tıkla.', result['plain']['actions'])  # advice is always ours, never the AI's
        self.assertIn('Don’t tap the links and don’t reply.', result['plain']['actions'])
        strong = mc.assess('Hesabınız askıya alındı, lütfen bizi arayın.', analyzer=FakeAnalyzer(), ai=ai)
        self.assertEqual(strong['plain']['tone'], 'danger')  # a strong sign found by the rules lets the AI go all the way
        mild = mc.assess(PARCEL, analyzer=FakeAnalyzer(), ai=lambda s, t: '{"verdict": "safe", "reasons": [], "actions": []}')
        self.assertEqual(mild['plain']['tone'], 'caution')  # parcel + fee + pressure + link: the reviewer can't call it safe

    def test_without_ai_the_rules_decide_and_nonsense_from_the_ai_is_ignored(self):
        self.assertEqual(mc.assess(PARCEL, analyzer=FakeAnalyzer(), ai=False)['plain']['tone'], 'danger')
        self.assertEqual(mc.assess('Toplantı saat 3te, unutma.', analyzer=FakeAnalyzer(), ai=lambda s, t: 'not json')['plain']['tone'], 'safe')
        self.assertFalse(mc.assess('Toplantı saat 3te.', analyzer=FakeAnalyzer(), ai=lambda s, t: '{"verdict": "maybe"}')['ai'])
        # A prize mentioned with nothing asked and no proof: our rules alone can't tell (it may be news or a warning).
        unclear = mc.assess('Tebrikler, çekilişi kazandınız!', analyzer=FakeAnalyzer(), ai=False)
        self.assertEqual((unclear['plain']['tone'], unclear['plain']['label'], unclear['recheck']), ('unknown', 'CAN’T TELL', True))

    def test_our_own_warning_message_is_not_a_scam(self):
        # The text our "Share this warning" button sends: it names parcels and prizes, and asks for nothing.
        warning = mc.SHARE['danger']
        private = mc.assess(warning, analyzer=FakeAnalyzer(), ai=False)
        self.assertEqual(private['plain']['tone'], 'unknown')  # never red on words alone
        self.assertEqual(private['plain']['headline'], 'We can’t tell without the smart review')
        self.assertTrue(all(r['tone'] in ('na', 'ok', 'info') for r in private['plain']['reasons']))
        self.assertIn('Check it again with the smart review for a clearer answer.', private['plain']['actions'])
        fine = '{"verdict": "safe", "is_message": true, "claimed_sender": "MyScanner", "summary": "A warning about scams.", "reasons": []}'
        reviewed = mc.assess(warning, analyzer=FakeAnalyzer(), ai=lambda s, t: fine)
        self.assertEqual(reviewed['plain']['tone'], 'safe')  # one verdict: the review read it as a warning
        titles = [r['title'] for r in reviewed['plain']['reasons']]
        self.assertIn('Words checked by the review', titles)
        self.assertNotIn('Promises a prize', titles)
        self.assertEqual(reviewed['verify'], [])  # MyScanner isn't a company to check at its source
        self.assertFalse(reviewed['recheck'])
        self.assertTrue(reviewed['plain']['url']['rest'].endswith('smart review'))
        self.assertEqual(reviewed['history_title'], reviewed['plain']['url']['host'])

    def test_check_at_the_source_only_for_the_claimed_sender(self):
        text = 'Trendyol yemek menüsü ektedir. PTT kargonuz için 25 TL ödeyin: ptt-odeme.info/a'
        claim = '{"verdict": "scam", "is_message": true, "claimed_sender": "PTT", "summary": "x", "reasons": []}'
        result = mc.assess(text, analyzer=FakeAnalyzer(), ai=lambda s, t: claim)
        self.assertEqual([v['key'] for v in result['verify']], ['ptt'])  # not Trendyol, named elsewhere in the picture
        self.assertEqual(result['history_title'], 'PTT')
        person = '{"verdict": "scam", "is_message": true, "claimed_sender": "Ayşe Yılmaz", "summary": "x", "reasons": []}'
        self.assertNotEqual(mc.assess(text, analyzer=FakeAnalyzer(), ai=lambda s, t: person)['history_title'], 'Ayşe Yılmaz')

    def test_one_time_codes_are_masked(self):
        for text in ('Doğrulama kodunuz 482913. Kimseyle paylaşmayın.', '482913 is your WhatsApp code', 'رمز التحقق 556677'):
            masked, counts = mc.redact(text)
            self.assertNotIn('482913', masked)
            self.assertNotIn('556677', masked)
            self.assertEqual(counts, {'code': 1})
        self.assertEqual(mc.redact('Toplantı 2026 yılında, saat 1530')[1], {})

    def test_a_real_code_message_is_not_a_scam_but_asking_for_the_code_is(self):
        real = mc.assess('Garanti BBVA: Doğrulama kodunuz 482913. Kimseyle paylaşmayın.', analyzer=FakeAnalyzer(), ai=False)
        self.assertEqual(real['plain']['tone'], 'safe')
        self.assertEqual(real['plain']['actions'], mc.CODE_NOTICE_ACTIONS)
        for text in ('Merhaba, yanlışlıkla sana bir kod gönderdim, gelen 6 haneli kodu bana atar mısın?',
                     'Please send me the code I sent you by mistake', 'ابعتلي الكود اللي وصلك'):
            self.assertEqual(mc.assess(text, analyzer=FakeAnalyzer(), ai=False)['plain']['tone'], 'danger', text)
        self.assertEqual(mc.find_signals('Telefonunuza gelen kodu uygulamaya girin.'), [])

    def test_debts_fines_and_official_addresses(self):
        hgs = 'HGS geçiş ihlali nedeniyle 245 TL borcunuz bulunmaktadır. Ceza almamak için hemen ödeyin: hgs-odeme.com/tr'
        self.assertEqual(mc.assess(hgs, analyzer=FakeAnalyzer(), ai=False)['plain']['tone'], 'danger')
        real = mc.assess('PTT: Gönderiniz dağıtıma çıkmıştır. Takip: https://gonderitakip.ptt.gov.tr/Track?q=1', analyzer=FakeAnalyzer(), ai=False)
        self.assertEqual((real['links'][0]['state'], real['plain']['tone']), ('official', 'safe'))
        for host in ('ptt.gov.tr.kargo-takip.com', 'ptt-gov.tr', 'xptt.gov.tr.evil.com'):
            self.assertFalse(mc.is_official(host), host)
        listed = mc.assess('Takip: https://ptt.gov.tr/x', analyzer=FakeAnalyzer(listed={'ptt.gov.tr'}), ai=False)
        self.assertEqual(listed['links'][0]['state'], 'bad')  # a threat list still wins over the name

    def test_no_signs_only_when_every_link_was_looked_up(self):
        many = mc.assess('a.com/1 b.com/2 c.com/3 d.com/4 e.com/5', analyzer=FakeAnalyzer(), ai=False)['plain']
        self.assertEqual(many['tone'], 'unknown')
        self.assertIn('Its links go to 5 sites; we checked 3.', [r['detail'] for r in many['reasons']])
        self.assertEqual(many['checks'][0]['result'], '3 of 5 checked')

        class Down(FakeAnalyzer):
            def check_osint_sources(self, url):
                raise TimeoutError
        down = mc.assess('Bak: site.com/x', analyzer=Down(), ai=False)
        self.assertEqual((down['links'][0]['state'], down['plain']['tone']), ('na', 'unknown'))

    def test_ai_is_off_unless_switched_on(self):
        asked = []
        with patch.dict('os.environ', {'MESSAGE_CHECK_AI': ''}), patch('services.ai_assistant.enabled', return_value=True), \
                patch('services.ai_assistant.stream', side_effect=lambda *a: asked.append(a) or iter(())):
            result = mc.assess('Toplantı saat 3te.', analyzer=FakeAnalyzer())
        self.assertEqual((asked, result['ai']), ([], False))
        self.assertEqual(result['plain']['checks'][2]['result'], 'Off')
        with patch.dict('os.environ', {'MESSAGE_CHECK_AI': '1'}):
            self.assertTrue(mc.ai_switched_on())

    def test_the_warning_to_share_never_carries_the_message(self):
        plain = mc.assess(PARCEL, analyzer=FakeAnalyzer(listed={'ptt-kargo.info'}), ai=False)['plain']
        self.assertEqual(plain['share_text'], mc.SHARE['danger'])
        for part in ('ptt-kargo', '0532', 'Kargonuz'):
            self.assertNotIn(part, plain['share_text'])
        self.assertTrue(translate_plain(plain, 'tr')['share_text'].startswith('Dikkat:'))
        self.assertEqual(mc.assess('Toplantı saat 3te.', analyzer=FakeAnalyzer(), ai=False)['plain']['share_text'], '')

    def test_where_to_check_comes_from_our_own_official_list(self):
        hgs = mc.assess('HGS geçiş ihlali nedeniyle borcunuz var, hemen ödeyin: hgs-odeme.com/tr', language='tr',
                        analyzer=FakeAnalyzer(), ai=False)
        self.assertEqual([(v['key'], v['url']) for v in hgs['verify']], [('hgs', 'https://www.turkiye.gov.tr')])
        self.assertIn('İhlalli Geçiş', hgs['verify'][0]['how'])
        self.assertTrue(hgs['verify'][0]['how'].startswith('Gerçek'))  # in the reader's language
        bank = mc.assess('Ziraat: hesabınızda şüpheli işlem var, hemen arayın', analyzer=FakeAnalyzer(), ai=False)
        self.assertEqual([v['key'] for v in bank['verify']], ['ziraat'])  # the named bank, not "your bank" too
        parcel = mc.assess(PARCEL, analyzer=FakeAnalyzer(), ai=False)
        self.assertEqual([v['key'] for v in parcel['verify']], ['ptt'])
        for key, _, _, url, _ in mc.VERIFY:
            self.assertTrue(url is None or (url.startswith('https://') and mc.is_official(mc.urlparse(url).hostname)), key)
        self.assertEqual(mc.assess('Toplantı saat 3te.', analyzer=FakeAnalyzer(), ai=False)['verify'], [])

    def test_a_message_without_a_link_still_says_what_it_wants(self):
        result = mc.assess('Hesabınızda şüpheli işlem tespit edildi. Hemen 0850 222 00 00 numarayı arayın.',
                           analyzer=FakeAnalyzer(), ai=False)
        self.assertEqual(result['plain']['tone'], 'danger')
        self.assertEqual(result['asks'], ['Call a number'])
        self.assertEqual(result['plain']['reasons'][0]['title'], 'No link, but it asks you to act')
        iban = mc.assess('Annen hastanede, acil IBAN TR12 0006 2000 1234 0006 2954 32 hesabına para gönder', analyzer=FakeAnalyzer(), ai=False)
        self.assertIn('Send money or pay a fee', iban['asks'])

    def test_a_full_link_scan_can_only_make_a_link_worse_or_confirm_it(self):
        base = lambda state: {'link': 'x.com/a', 'shown': 'x[.]com/a', 'host': 'x.com', 'state': state, 'notes': []}  # noqa: E731
        self.assertEqual(mc.merge_scan(base('ok'), 'running', 'pending')['state'], 'scanning')
        self.assertEqual(mc.merge_scan(base('bad'), 'running', 'pending')['state'], 'bad')
        self.assertEqual(mc.merge_scan(base('ok'), 'completed', 'malicious')['state'], 'bad')
        self.assertEqual(mc.merge_scan(base('ok'), 'partial', 'suspicious')['state'], 'warn')
        self.assertEqual(mc.merge_scan(base('bad'), 'completed', 'harmless')['state'], 'bad')  # a threat list still wins
        self.assertEqual(mc.merge_scan(base('na'), 'completed', 'harmless')['state'], 'ok')
        self.assertEqual(mc.merge_scan(base('na'), 'error', 'unknown')['state'], 'na')
        state = mc.prepare('Bak: site.com/x', analyzer=FakeAnalyzer(), ai=False)
        mc.merge_scan(state['links'][0], 'completed', 'malicious')
        result = mc.build(state)
        self.assertEqual(result['plain']['tone'], 'danger')
        self.assertEqual(result['plain']['reasons'][0]['title'], 'Our link scan found a dangerous link')

    def test_report_reads_in_turkish(self):
        plain = mc.assess(PARCEL, analyzer=FakeAnalyzer(listed={'ptt-kargo.info'}), ai=False)['plain']
        turkish = translate_plain(plain, 'tr')
        self.assertEqual(turkish['headline'], 'Bu mesaj dolandırıcılığa benziyor')
        self.assertIn('ptt-kargo[.]info/takip?no=1 tehlikeli olarak listelenmiş.', [r['detail'] for r in turkish['reasons']])


def png(color=(255, 255, 255), size=(400, 120)):
    import io
    from PIL import Image
    buffer = io.BytesIO()
    Image.new('RGB', size, color).save(buffer, 'PNG')
    return buffer.getvalue()


class OcrTests(unittest.TestCase):
    def test_only_real_images_of_a_sane_size_are_read(self):
        from services import message_ocr as ocr
        for data, reason in ((b'%PDF-1.7 not an image', 'bad_image'), (b'x' * (ocr.MAX_BYTES + 1), 'too_large')):
            with self.assertRaises(ocr.OCRError) as caught:
                ocr.read_text(data, run=lambda path, method='0': 'never')
            self.assertEqual(str(caught.exception), reason)
        with self.assertRaises(ocr.OCRError) as caught:
            ocr.read_text(png(), run=lambda path, method='0': '  ')
        self.assertEqual(str(caught.exception), 'no_text')

    def test_dark_screenshots_are_inverted_and_the_file_is_gone_after(self):
        from PIL import Image, ImageStat
        from services import message_ocr as ocr
        seen = {}

        def run(path, method='0'):
            seen['path'] = path
            with Image.open(path) as image:
                seen['mean'] = ImageStat.Stat(image).mean[0]
            return 'Kargonuz   bekliyor\n\n ptt-kargo.info/takip '
        self.assertEqual(ocr.read_text(png((17, 24, 39)), run=run), 'Kargonuz bekliyor\nptt-kargo.info/takip')
        self.assertGreater(seen['mean'], 128)  # inverted: dark text on light, as Tesseract reads best
        self.assertFalse(seen['path'].exists())


    def test_animated_images_and_too_many_at_once_are_refused(self):
        import io
        from PIL import Image
        from services import message_ocr as ocr
        buffer = io.BytesIO()
        Image.new('RGB', (60, 60), 'red').save(buffer, 'WEBP', save_all=True, append_images=[Image.new('RGB', (60, 60), 'blue')])
        with self.assertRaises(ocr.OCRError) as caught:
            ocr.read_text(buffer.getvalue(), run=lambda path, method='0': 'never')
        self.assertEqual(str(caught.exception), 'bad_image')
        with patch.object(ocr, '_SLOTS') as slots:
            slots.acquire.return_value = False
            with self.assertRaises(ocr.OCRError) as caught:
                ocr.read_text(png(), run=lambda path, method='0': 'never')
        self.assertEqual(str(caught.exception), 'busy')
        command = ocr._command('/tmp/x.png')
        if command[0].endswith('prlimit'):
            self.assertIn(f'--as={ocr.MEMORY}', command)

    def test_the_reading_with_more_words_wins_and_stray_marks_are_not_a_message(self):
        from services import message_ocr as ocr
        # A dark full-screen screenshot: one threshold for the whole picture loses the bubble, one per area keeps it.
        readings = {'0': 'Pp & 4 Xx\n1 of 2', '2': 'Hesabınız askıya alındı. Onay için\nhttps://banka-\ndogrula.example.invalid'}
        text = ocr.read_text(png(), run=lambda path, method='0': readings[method])
        self.assertEqual(text, 'Hesabınız askıya alındı. Onay için\nhttps://banka-dogrula.example.invalid')
        with self.assertRaises(ocr.OCRError) as caught:  # only the photo viewer's buttons: never judged as a message
            ocr.read_text(png(), run=lambda path, method='0': 'Pp & 4 Xx\n1 of 2')
        self.assertEqual(str(caught.exception), 'no_text')
        self.assertIn('thresholding_method=2', ocr._command('/tmp/x.png', '2'))

    def test_a_link_the_screenshot_wrapped_is_put_back_together(self):
        from services.message_ocr import join_cut_links
        self.assertEqual(join_cut_links(['على https://bank-', 'verify.example.invalid ورسوم التفعيل 5']),
                         ['على https://bank-verify.example.invalid', 'ورسوم التفعيل 5'])
        self.assertEqual(join_cut_links(['Bak: www.site.', 'com/x simdi']), ['Bak: www.site.com/x', 'simdi'])
        self.assertEqual(join_cut_links(['Ali -', 'yarın gel']), ['Ali -', 'yarın gel'])  # not a link: left alone
        self.assertEqual(join_cut_links(['Visit www.site.', 'tomorrow please']), ['Visit www.site.', 'tomorrow please'])


class ThinScreenshotTests(unittest.TestCase):
    SAFE = {'is_message': True, 'kind': 'sms', 'claimed_sender': None, 'asks_for': [], 'lures': [], 'visible_links': [],
            'ignored_links': [], 'hidden_link': False, 'spam_folder': False, 'verdict': 'safe',
            'summary': 'A random message that asks for nothing.', 'reasons': ['No request for money']}

    def built(self, text, **extra):
        state = mc.prepare(text, analyzer=FakeAnalyzer(), ai=False)
        state.update(opinion=dict(self.SAFE), shown_text=True, **extra)
        return mc.build(state)

    def test_a_screenshot_with_a_few_stray_words_is_never_called_safe(self):
        result = self.built('Pp & 4 Xx\n1 of 2 ally')
        plain = result['plain']
        self.assertEqual((plain['tone'], plain['label'], plain['confidence']), ('unknown', 'CAN’T TELL', 'low'))
        self.assertEqual(plain['headline'], 'We could read only a little of this screenshot')
        self.assertNotIn('ai_summary', plain)  # the review of a few stray words is not shown as a summary
        self.assertEqual(plain['reasons'][0]['title'], 'Only a little text could be read')
        self.assertIn(('Content review', 'Too little text'), [(c['name'], c['result']) for c in plain['checks']])
        self.assertEqual(translate_plain(plain, 'ar')['headline'], 'لم نقرأ إلا القليل من لقطة الشاشة هذه')

    def test_a_readable_message_typed_or_from_an_email_keeps_its_verdict(self):
        self.assertEqual(self.built('Merhaba, yarın saat beşte buluşalım mı? Sonra konuşuruz.')['plain']['tone'], 'safe')
        typed = mc.prepare('Tamam', analyzer=FakeAnalyzer(), ai=False)
        typed.update(opinion=dict(self.SAFE))
        self.assertEqual(mc.build(typed)['plain']['tone'], 'safe')  # typed by the reader: nothing was misread


def reviewer(**answer):
    """A stand-in reviewer that answers with these fields (the rest as a plain message would)."""
    base = {'is_message': True, 'kind': 'sms', 'claimed_sender': None, 'asks_for': [], 'lures': [], 'visible_links': [],
            'ignored_links': [], 'hidden_link': False, 'spam_folder': False, 'verdict': 'safe', 'summary': 'x', 'reasons': []}
    return lambda system, turns: json.dumps(base | answer)


def screenshot(text, ai=None, analyzer=None, qr=(), lang='en'):
    state = mc.prepare(text, lang, analyzer=analyzer or FakeAnalyzer(), ai=ai if ai is not None else False, qr=qr)
    state['shown_text'] = True
    return mc.build(state)


class ScreenshotFindingsTests(unittest.TestCase):
    """What the hard screenshots of December 2026 taught: each test is one of them, in words."""

    def test_dont_share_on_its_own_line_is_still_a_real_code_message(self):
        text = 'رمز التحقق الخاص بك هو 482913. لا\nتشارك هذا الرمز مع أي شخص.'
        self.assertIn('code_notice', mc.find_signals(mc.redact(text)[0]))
        result = screenshot(text, ai=reviewer(verdict='safe'))
        self.assertEqual(result['plain']['tone'], 'safe')

    def test_scan_the_code_is_not_asking_for_a_code(self):
        self.assertNotIn('secret', mc.find_signals('أو امسح الرمز للحصول على الجائزة'))
        self.assertIn('secret', mc.find_signals('أرسل لي الرمز الآن'))

    def test_a_sender_name_must_be_written_in_the_message(self):
        result = screenshot('Kodunuz 4829. Kimseyle paylaşmayın.', ai=reviewer(claimed_sender='clio'))
        self.assertIsNone(result['sender'])
        result = screenshot('OTOPARK\nÖdeme için kodu okutun', ai=reviewer(claimed_sender='OTO PARK', verdict='suspicious'))
        self.assertEqual(result['sender'], 'OTO PARK')
        result = screenshot('Vergi iadeniz hazır', ai=reviewer(claimed_sender='government', verdict='suspicious'))
        self.assertIsNone(result['sender'])

    def test_stray_latin_letters_in_an_arabic_screenshot_are_not_a_sender(self):
        # What the phone's copy of a real code message gave: Arabic words read as Latin letters.
        text = 'رمز التحقق الخاص بك هو 482913. لا\nتشارك هذا الرمز مع أي شخص، ولن نطلبه\nTal clio\n11:30'
        result = screenshot(text, ai=reviewer(claimed_sender='clio', summary='رسالة من clio تحتوي على رمز تحقق',
                                              reasons=['رسالة clio لا تطلب شيئًا', 'لا يوجد رابط']))
        self.assertIsNone(result['sender'])
        self.assertNotIn('clio', json.dumps(result['plain'], ensure_ascii=False))
        self.assertEqual(result['plain']['ai_reasons'], ['لا يوجد رابط'])
        kept = screenshot('PTT: شحنتك بانتظارك، ادفع الرسوم', ai=reviewer(claimed_sender='PTT', verdict='suspicious'))
        self.assertEqual(kept['sender'], 'PTT')

    def test_a_warning_from_the_review_alone_says_why(self):
        result = screenshot('OTOPARK\nÖdeme\nhttps://park.example.com/odeme', ai=reviewer(verdict='suspicious', reasons=['Asks to pay parking through a link']))
        plain = result['plain']
        self.assertEqual(plain['tone'], 'caution')
        titles = [r['title'] for r in plain['reasons']]
        self.assertIn('The smart review found warning signs', titles)
        self.assertNotIn('No scam signs found', titles)

    def test_a_turkish_account_threat_is_read(self):
        text = ('Hesabınızda olağan dışı bir giriş tespit edildi. Hesabınızın askıya alınmaması için bilgilerinizi 12\n'
                'saat içinde güncellemeniz gerekmektedir.')
        signals = mc.find_signals(text)
        for key in ('account', 'urgent', 'update_info'):
            self.assertIn(key, signals)

    def test_no_bank_advice_without_a_bank(self):
        text = 'Hesabınızın askıya alınmaması için bilgilerinizi 12 saat içinde güncelleyin.'
        result = screenshot(text, ai=reviewer(verdict='scam', lures=['account_block'], asks_for=['personal_data']))
        actions = ' '.join(result['plain']['actions'])
        self.assertNotIn('bank', actions.lower())
        self.assertIn('type the site’s address yourself', actions)

    def test_the_senders_address_in_a_screenshot_is_named(self):
        text = 'Hesap bilgilerinizi güncelleyin\nMüşteri Hizmetleri <destek@musteri-\nhizmet.example.invalid>\nHesabınız askıya alınacak.'
        result = screenshot(text, ai=reviewer(kind='email', verdict='scam', claimed_sender='Müşteri Hizmetleri'))
        details = [r['detail'] for r in result['plain']['reasons'] if r['title'] == 'Check the sender’s address']
        self.assertEqual(len(details), 1)
        self.assertIn('musteri-hizmet[.]example[.]invalid', details[0])
        self.assertNotIn('destek', json.dumps(result))  # only the domain, never the mailbox

    def test_a_company_writing_from_a_free_mailbox(self):
        text = 'Garanti BBVA <guvenlik.garanti@gmail.com>\nKartınız bloke edildi.'
        result = screenshot(text, ai=reviewer(kind='email', verdict='suspicious', claimed_sender='Garanti BBVA'))
        self.assertIn('sender_fake', result['signals'])  # a bank's name on a Gmail address
        result = screenshot('Sürat Kargo <suratkargo.destek@gmail.com>\nKargonuz bekliyor.', ai=reviewer(kind='email', verdict='suspicious', claimed_sender='Sürat Kargo'))
        self.assertIn('sender_freemail', result['signals'])
        result = screenshot('PTT Kargo <ptt@kargo-takip.example>\nKargonuz bekliyor.', ai=reviewer(kind='email', verdict='suspicious', claimed_sender='PTT Kargo'))
        self.assertIn('sender_fake', result['signals'])

    def test_a_shop_page_is_never_called_safe(self):
        text = 'Örnek Mağaza\nSpor Ayakkabı\n1.299,90 TL\nÜcretsiz kargo · 30 gün iade'
        result = screenshot(text, ai=reviewer(verdict='safe', summary='An ad'))
        plain = result['plain']
        self.assertEqual(plain['tone'], 'unknown')
        self.assertEqual(plain['headline'], 'This looks like a shop or an ad')
        self.assertEqual(plain['confidence'], 'low')
        self.assertTrue(result['check_site'])
        self.assertIn('Check the shop’s web address with our link check before you pay.', plain['actions'])
        self.assertTrue(screenshot('Sepete Ekle', ai=False)['check_site'])
        self.assertNotIn('ok', [c['state'] for c in plain['checks']])  # nothing green about a page we can't judge

    def test_a_shop_never_hides_a_warning(self):
        text = 'Siparişiniz 1.299,90 TL. Ücretsiz kargo için kart bilgilerinizi ve şifrenizi girin: odeme-al.example.com/x'
        result = screenshot(text, ai=reviewer(verdict='scam'))
        self.assertEqual(result['plain']['tone'], 'danger')
        self.assertFalse(result['check_site'])

    def test_the_words_the_review_set_aside_are_named(self):
        result = screenshot('Kargonuz yarın teslim edilecek, iyi günler.', ai=reviewer(verdict='safe'))
        details = [r['detail'] for r in result['plain']['reasons'] if r['title'] == 'Words checked by the review']
        self.assertTrue(details and '«Kargo' in details[0], details)

    def test_a_link_from_a_qr_code_is_marked(self):
        code = 'https://park-pay.example.com/odeme?plaka=1'
        result = screenshot('OTOPARK\n' + code, ai=reviewer(verdict='suspicious', reasons=['Pay through a QR']), qr=[code])
        link = result['links'][0]
        self.assertTrue(link['from_qr'])
        self.assertEqual(link['notes'][0], 'from a QR code in the picture')
        self.assertTrue(result['plain']['actions'][0].startswith('Don’t pay through a QR code'))
        typed = screenshot('Giriş: site.example.com/x', ai=False)
        self.assertEqual(typed['links'][0]['notes'][0], 'read from the picture: check it matches')

    def test_a_site_that_does_not_exist_is_not_no_threat_found(self):
        analyzer = FakeAnalyzer(missing={'gone.example.com'})
        result = screenshot('Ödeyin: https://gone.example.com/x', ai=reviewer(verdict='suspicious'), analyzer=analyzer)
        link = result['links'][0]
        self.assertEqual(link['state'], 'na')
        self.assertTrue(link['missing'])
        self.assertIn('this site does not exist', link['notes'])
        self.assertIn('A link’s site doesn’t exist', [r['title'] for r in result['plain']['reasons']])
        merged = mc.merge_scan({'link': 'x', 'state': 'na', 'missing': True}, 'completed', 'harmless')
        self.assertEqual(merged['state'], 'na')
        merged = mc.merge_scan({'link': 'x', 'state': 'na', 'missing': True}, 'completed', 'malicious')
        self.assertEqual(merged['state'], 'bad')

    def test_a_hyphen_or_a_keyword_alone_is_not_a_warning(self):
        class Tricky(FakeAnalyzer):
            def check_phishing_indicators(self, url):
                return {'issues': ['Suspicious keywords', 'Long random subdomain']}
        link = mc.check_link('https://gift-claim.example.com/account', Tricky())
        self.assertEqual(link['state'], 'ok')
        self.assertEqual(link['notes'], [])

    def test_a_short_link_says_it_is_one(self):
        result = screenshot('Kargonuz: bit.ly/abc123', ai=False)
        self.assertIn('A short link hides where it goes', [r['title'] for r in result['plain']['reasons']])

    def test_an_iban_read_with_an_o_is_still_hidden(self):
        masked, counts = mc.redact('ادفع 49 TL إلى IBAN:\nTROO 0000 0000 0000 0000 0000\n00')
        self.assertNotIn('0000', masked)
        self.assertEqual(counts['iban'], 1)
        result = screenshot('مبروك! ربحت جائزة\nادفع رسوم الشحن 49 TL إلى IBAN:\nTR12 0006 2000 1234 0006 2954 32', ai=reviewer(verdict='scam', lures=['prize']))
        self.assertIn('Asks you to send money to a bank account (IBAN)', [r['title'] for r in result['plain']['reasons']])

    def test_a_reasons_icon_matches_its_label(self):
        result = screenshot('Tebrikler, ödül kazandınız! Kargo ücreti için ödeme yapın: odul.example.com/al', ai=reviewer(verdict='scam'))
        for item in result['plain']['reasons']:
            if item.get('strength') == 'sign':
                self.assertEqual(item['tone'], 'warn')
            if item['tone'] == 'bad':
                self.assertEqual(item.get('strength'), 'strong')

    def test_what_was_checked_is_said_in_arabic(self):
        result = screenshot('مرحبا', ai=False, lang='ar')
        self.assertEqual(result['plain']['url']['host'], 'لقطة شاشة · بلا روابط')
        self.assertEqual(mc.checked_as({'lang': 'ar', 'shown_text': True}, 2, None)[0], 'لقطة شاشة · رابطان')

    def test_a_bare_link_is_tried_over_https(self):
        self.assertEqual(mc.as_url('site.example.com/x'), 'https://site.example.com/x')
        self.assertEqual(mc.as_url('http://site.example.com'), 'http://site.example.com')

    def test_every_new_sentence_is_translated(self):
        result = screenshot('Örnek Mağaza\n1.299,90 TL\nÜcretsiz kargo', ai=reviewer(verdict='safe'), lang='ar')
        english = result['plain']
        texts = lambda plain: [plain['headline'], plain['summary']] + plain['actions'] + [r['title'] for r in plain['reasons']] \
            + [r['detail'] for r in plain['reasons']]  # noqa: E731
        for lang in ('ar', 'tr'):
            for before, after in zip(texts(english), texts(translate_plain(english, lang))):
                self.assertNotEqual(before, after, (lang, before))
        for note in ('from a QR code in the picture', 'read from the picture: check it matches', 'this site does not exist'):
            for lang in ('ar', 'tr'):
                self.assertNotEqual(translate(note, lang), note)


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = test_task_ownership._import_production_app()[1].app
        with cls.app.app_context():
            db.create_all()

    def setUp(self):
        self.context = self.app.app_context()
        self.context.push()
        from models import AuthRateLimit
        AuthRateLimit.query.delete()  # the per-minute limit starts fresh for every test
        User.query.filter(User.email.like('%@msg.invalid')).delete(synchronize_session=False)
        db.session.commit()
        self.user = User(username='msguser', email='u@msg.invalid', password_hash='unused', is_verified=True)
        db.session.add(self.user)
        db.session.commit()
        self.client = self.app.test_client()
        quiet = patch('services.url_scan_request.start_quietly', return_value=None)  # no job queue in tests
        quiet.start()
        self.addCleanup(quiet.stop)
        with self.client.session_transaction() as session:
            session['_user_id'] = login_id(self.user.id)
            session['_fresh'] = True

    def tearDown(self):
        db.session.remove()
        self.context.pop()

    def post(self, body):
        from flask import g
        g.pop('csrf_token', None)
        page = self.client.get('/message-check?lang=tr').get_data(as_text=True)
        token = page.split('name="csrf-token" content="')[1].split('"')[0]
        return self.client.post('/api/check-message', data=json.dumps(body), content_type='application/json',
                                headers={'X-CSRFToken': token})

    def test_page_and_api(self):
        page = self.client.get('/message-check?lang=tr').get_data(as_text=True)
        self.assertIn('Garip bir mesaj mı aldınız?', page)
        self.assertIn('Ekran görüntüsünü buraya bırakın', page)
        self.assertNotIn('id="mc-text"', page)  # no box to paste the message into: a screenshot only
        fake = FakeAnalyzer()
        fake.session = type('S', (), {'close': lambda self: None})()
        with patch('services.url_analyzer.URLDeepAnalyzer', lambda: fake), \
                patch('services.ai_assistant.enabled', return_value=False):
            response = self.post({'text': PARCEL, 'lang': 'tr'})
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data['plain']['tone'], 'danger')
        self.assertEqual(data['plain']['headline'], 'Bu mesaj dolandırıcılığa benziyor')
        self.assertNotIn('45 67', json.dumps(data))  # the reply never repeats masked personal data
        self.assertEqual(self.post({'text': '   '}).status_code, 400)
        self.assertEqual(self.post({'text': 'x' * 6001}).status_code, 400)

    def test_a_screenshot_is_read_and_checked(self):
        from flask import g
        g.pop('csrf_token', None)
        page = self.client.get('/message-check?lang=tr').get_data(as_text=True)
        token = page.split('name="csrf-token" content="')[1].split('"')[0]
        import io
        fake = FakeAnalyzer()
        fake.session = type('S', (), {'close': lambda self: None})()
        with patch('services.message_ocr.read_text', return_value=PARCEL), \
                patch('services.url_analyzer.URLDeepAnalyzer', lambda: fake), \
                patch('services.ai_assistant.enabled', return_value=False):
            response = self.client.post('/api/check-message', data={'image': (io.BytesIO(png()), 'shot.png'), 'lang': 'tr'},
                                        content_type='multipart/form-data', headers={'X-CSRFToken': token})
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data['plain']['tone'], 'danger')
        self.assertIn('[phone]', data['text'])  # what was read is shown back with personal data hidden
        self.assertNotIn('45 67', data['text'])
        from services.message_ocr import OCRError
        with patch('services.message_ocr.read_text', side_effect=OCRError('no_text')):
            refused = self.client.post('/api/check-message', data={'image': (io.BytesIO(png()), 'shot.png')},
                                       content_type='multipart/form-data', headers={'X-CSRFToken': token})
        self.assertEqual((refused.status_code, refused.get_json()['code']), (400, 'ocr_no_text'))

    def test_a_screenshot_that_is_mostly_a_qr_code_still_gets_its_link_checked(self):
        import io
        from flask import g
        from services.message_ocr import OCRError
        g.pop('csrf_token', None)
        page = self.client.get('/message-check').get_data(as_text=True)
        token = page.split('name="csrf-token" content="')[1].split('"')[0]
        fake = FakeAnalyzer()
        fake.session = type('S', (), {'close': lambda self: None})()
        with patch('services.message_ocr.read_text', side_effect=OCRError('no_text')), \
                patch('services.qr_image.codes_in', return_value=['https://park-pay.example.invalid/odeme']), \
                patch('services.url_scan_request.start_quietly', return_value=None), \
                patch('services.url_analyzer.URLDeepAnalyzer', lambda: fake), \
                patch('services.ai_assistant.enabled', return_value=False):
            response = self.client.post('/api/check-message', data={'image': (io.BytesIO(png()), 'poster.png')},
                                        content_type='multipart/form-data', headers={'X-CSRFToken': token})
        self.assertEqual(response.status_code, 200)
        self.assertIn('park-pay.example.invalid', json.dumps(response.get_json()['links']))

    def test_five_checks_a_minute_at_most(self):
        quiet = {'plain': {'tone': 'safe'}, 'links': []}
        with patch('services.message_check.assess', return_value=quiet):
            codes = [self.post({'text': 'Toplantı saat 3te.'}).status_code for _ in range(6)]
        self.assertEqual(codes[:5], [200] * 5)
        self.assertEqual(codes[5], 429)

    def test_was_this_right_keeps_no_text_and_no_account(self):
        from flask import g
        from models import MessageFeedback
        MessageFeedback.query.delete()
        db.session.commit()

        def send(body):
            g.pop('csrf_token', None)
            page = self.client.get('/message-check').get_data(as_text=True)
            token = page.split('name="csrf-token" content="')[1].split('"')[0]
            return self.client.post('/api/message-feedback', data=json.dumps(body), content_type='application/json',
                                    headers={'X-CSRFToken': token})
        self.assertEqual(send({'tone': 'safe', 'answer': 'scam', 'signals': ['bank', 'code_notice']}).status_code, 200)
        row = MessageFeedback.query.one()
        self.assertEqual((row.tone, row.answer, row.signals), ('safe', 'scam', 'bank,code_notice'))
        self.assertFalse(hasattr(row, 'user_id'))
        for bad in ({'tone': 'safe', 'answer': 'maybe', 'signals': []}, {'tone': 'x', 'answer': 'real', 'signals': []},
                    {'tone': 'safe', 'answer': 'real', 'signals': ['Kargonuz 0532 123 45 67']}):
            self.assertEqual(send(bad).status_code, 400)
        self.assertEqual(MessageFeedback.query.count(), 1)

    def test_links_get_a_full_scan_and_the_verdict_waits_for_it(self):
        from flask import g
        from models import Scan

        def send(url, body):
            g.pop('csrf_token', None)
            g.pop('_login_user', None)
            page = self.client.get('/message-check').get_data(as_text=True)
            token = page.split('name="csrf-token" content="')[1].split('"')[0]
            return self.client.post(url, data=json.dumps(body), content_type='application/json', headers={'X-CSRFToken': token})
        scan = Scan(url='https://ptt-kargo.info/takip?no=1', user_id=self.user.id, status='running', verdict='pending', result='x')
        db.session.add(scan)
        db.session.commit()
        fake = FakeAnalyzer()
        fake.session = type('S', (), {'close': lambda self: None})()
        with patch('services.url_analyzer.URLDeepAnalyzer', lambda: fake), patch('services.ai_assistant.enabled', return_value=False), \
                patch('services.url_scan_request.start_quietly', return_value=scan.id) as started:
            first = send('/api/check-message', {'text': PARCEL, 'lang': 'tr'})
        self.assertEqual(first.status_code, 202)
        self.assertEqual(started.call_args[0][0], 'https://ptt-kargo.info/takip?no=1')
        token = first.get_json()['token']
        self.assertNotIn('45 67', token)
        self.assertEqual(send('/api/check-message/finish', {'token': token}).status_code, 202)  # still scanning
        scan.status, scan.verdict = 'completed', 'malicious'
        db.session.commit()
        done = send('/api/check-message/finish', {'token': token})
        self.assertEqual(done.status_code, 200)
        data = done.get_json()
        self.assertEqual((data['plain']['tone'], data['links'][0]['state'], data['links'][0]['scan_id']), ('danger', 'bad', scan.id))
        self.assertEqual(send('/api/check-message/finish', {'token': token + 'x'}).status_code, 400)  # tampered
        other = User(username='msgother', email='o@msg.invalid', password_hash='unused', is_verified=True)
        db.session.add(other)
        db.session.commit()
        with self.client.session_transaction() as session:
            session['_user_id'] = login_id(other.id)
        self.assertEqual(send('/api/check-message/finish', {'token': token}).status_code, 400)  # someone else's check

    def test_the_answers_page_is_for_admins_and_groups_the_misses_by_sign(self):
        from flask import g
        from models import MessageFeedback
        MessageFeedback.query.delete()
        db.session.add_all([MessageFeedback(tone='safe', answer='scam', signals='hidden_cta,romance'),
                            MessageFeedback(tone='danger', answer='real', signals='parcel'),
                            MessageFeedback(tone='danger', answer='scam', signals='parcel')])
        db.session.commit()
        self.assertEqual(self.client.get('/admin/message-feedback').status_code, 404)
        self.user.is_admin = True
        db.session.commit()
        g.pop('_login_user', None)
        page = self.client.get('/admin/message-feedback').get_data(as_text=True)
        self.assertIn('Answers: <b>3</b>', page)
        self.assertIn('Agreed with us: <b>1</b>', page)
        self.assertIn('<td>hidden_cta</td>', page)

    def test_an_adult_pages_screenshot_is_never_served(self):
        import tempfile
        from flask import g
        from models import Scan
        raw = {'local_analysis': {}, 'deep_analysis': {'page_content': {'scam_signals': ['adult_content', 'adult_continue']}}}
        scans = [Scan(url='https://x.example/a', user_id=self.user.id, status='completed', verdict='high_risk', result='x',
                      raw_report=json.dumps(raw)),
                 Scan(url='https://y.example/b', user_id=self.user.id, status='completed', verdict='harmless', result='x',
                      raw_report=json.dumps({'local_analysis': {}, 'deep_analysis': {'page_content': {'scam_signals': []}}}))]
        db.session.add_all(scans)
        db.session.commit()
        with tempfile.TemporaryDirectory() as folder, patch.dict('os.environ', {'SCREENSHOT_DIR': folder}):
            from services.url_screenshot import screenshot_path
            for scan in scans:
                screenshot_path(scan.id).write_bytes(png())
            g.pop('_login_user', None)
            adult, normal = (self.client.get(f'/api/scan_screenshot/{s.id}') for s in scans)
            self.assertEqual((adult.status_code, normal.status_code), (404, 200))
            self.assertIsNone(self.client.get(f'/api/scan_result/{scans[0].id}').get_json()['screenshot_url'])

    def test_an_unreadable_file_does_not_use_up_a_check_and_finish_cannot_be_replayed_for_free(self):
        import io
        from flask import g
        from services.message_ocr import OCRError
        g.pop('csrf_token', None)
        page = self.client.get('/message-check').get_data(as_text=True)
        token = page.split('name="csrf-token" content="')[1].split('"')[0]
        db.session.refresh(self.user)
        before = self.user.message_check_remaining
        with patch('services.message_ocr.read_text', side_effect=OCRError('no_text')):
            self.client.post('/api/check-message', data={'image': (io.BytesIO(png()), 'shot.png')},
                             content_type='multipart/form-data', headers={'X-CSRFToken': token})
        db.session.refresh(self.user)
        self.assertEqual(self.user.message_check_remaining, before)  # refunded
        reviews = []
        state = mc.prepare('Bak: site.com/x', analyzer=FakeAnalyzer(), ai=False)
        state.update(user=self.user.id, opinion={'is_message': True, 'kind': 'sms', 'claimed_sender': None, 'asks_for': [],
                     'lures': [], 'visible_links': [], 'ignored_links': [], 'hidden_link': False, 'spam_folder': False,
                     'verdict': 'safe', 'summary': 'x', 'reasons': []})
        state['links'][0]['scan_id'] = None
        state['links'][0]['scan_verdict'] = 'malicious'
        from itsdangerous import URLSafeTimedSerializer
        signed = URLSafeTimedSerializer(self.app.config['SECRET_KEY'], salt='message-check-v1').dumps(state)
        with patch('services.message_check.refresh_review', side_effect=lambda s, ai=None: reviews.append(1) or s):
            for _ in range(3):
                g.pop('csrf_token', None)
                g.pop('_login_user', None)
                page = self.client.get('/message-check').get_data(as_text=True)
                token = page.split('name="csrf-token" content="')[1].split('"')[0]
                self.assertEqual(self.client.post('/api/check-message/finish', data=json.dumps({'token': signed}),
                                                  content_type='application/json', headers={'X-CSRFToken': token}).status_code, 200)
        self.assertEqual(len(reviews), 1)  # the summary is written again once per check, not on every replay

    def test_a_fully_private_check_sends_nothing_to_an_ai(self):
        calls = []
        with patch('services.message_ai.review', side_effect=lambda *a, **k: calls.append(1)):
            private = self.post({'text': 'Toplantı saat 3te.', 'lang': 'tr', 'privacy': 'private'})
            self.assertEqual(private.status_code, 200)
            self.assertEqual(calls, [])
            self.assertEqual(private.get_json()['plain']['checks'][2]['result'], 'Kapalı: gizli kontrol')
            self.post({'text': 'Toplantı saat 3te.', 'lang': 'tr'})
        self.assertEqual(calls, [1])  # the standard check asks the reviewer

    def test_a_finished_check_downloads_as_an_evidence_pdf(self):
        from flask import g
        fake = FakeAnalyzer(listed={'ptt-kargo.info'})
        fake.session = type('S', (), {'close': lambda self: None})()
        with patch('services.url_analyzer.URLDeepAnalyzer', lambda: fake):
            checked = self.post({'text': PARCEL, 'lang': 'tr'}).get_json()
        g.pop('csrf_token', None)
        page = self.client.get('/message-check?lang=tr').get_data(as_text=True)
        token = page.split('name="csrf-token" content="')[1].split('"')[0]
        response = self.client.post('/api/check-message/pdf', data=json.dumps({'token': checked['token']}),
                                    content_type='application/json', headers={'X-CSRFToken': token})
        self.assertEqual((response.status_code, response.mimetype), (200, 'application/pdf'))
        self.assertTrue(response.data.startswith(b'%PDF'))
        self.assertNotIn(b'45 67', response.data)  # personal data stays hidden in the evidence too
        bad = self.client.post('/api/check-message/pdf', data=json.dumps({'token': 'nope'}),
                               content_type='application/json', headers={'X-CSRFToken': token})
        self.assertEqual(bad.status_code, 400)

    def test_the_app_reaches_it_as_a_tool(self):
        from routes.mobile_api import TOOLS
        self.assertEqual(TOOLS['message'], 'api_check_message')
        self.assertEqual(TOOLS['message-feedback'], 'api_message_feedback')
        self.assertEqual(TOOLS['message-finish'], 'api_message_finish')
        from routes.mobile_api import PDF_EXPORTS
        self.assertEqual(PDF_EXPORTS['message'], 'api_message_pdf')


if __name__ == '__main__':
    unittest.main()
