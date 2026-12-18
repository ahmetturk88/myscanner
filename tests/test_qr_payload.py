"""QR codes that aren't web links: read without opening anything (services/qr_payload.py)."""
from session_login import login_id
import io
import unittest
from unittest import mock

import test_task_ownership  # noqa: F401  (sets up the test database)
from extensions import db
from models import User
from services import qr_payload as q
from services.simple_report_view import plain_qr_report

IBAN = 'TR330006100519786457841326'  # a valid TR IBAN (bank code 00061)


def emv(fields):
    body = ''.join(f'{tag}{len(value):02d}{value}' for tag, value in fields) + '6304'
    return body + f'{q.crc16(body.encode()):04X}'


def karekod(**extra):
    fields = [('00', '01'), ('01', '12'), ('26', f'0019tr.gov.tcmb.karekod0126{extra.get("iban", IBAN)}'),
              ('52', '5411'), ('53', extra.get('currency', '949'))]
    if extra.get('amount', '150.00'):
        fields.append(('54', extra.get('amount', '150.00')))
    fields += [('58', 'TR'), ('59', 'ACME MARKET'), ('60', 'ISTANBUL')]
    return emv(fields)


def facts(result):
    return dict(result['facts'])


class Clean(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch('services.site_trust.threat_lists', return_value={'usom': 'not_found', 'urlhaus': 'not_found'})
        self.lists = patcher.start()
        self.addCleanup(patcher.stop)


class PaymentTests(Clean):
    def test_crc_and_iban_checks(self):
        self.assertEqual(q.crc16(b'123456789'), 0x29B1)  # CRC-16/CCITT-FALSE check value
        self.assertTrue(q.iban_valid(IBAN))
        self.assertFalse(q.iban_valid(IBAN[:-1] + '7'))

    def test_turkish_payment_code(self):
        result = q.inspect(karekod())
        self.assertEqual(result['type'], 'payment')
        self.assertEqual(facts(result)['Pays to'], 'ACME MARKET')
        self.assertEqual(facts(result)['Amount'], '150.00 TRY')
        self.assertEqual(facts(result)['IBAN'], 'TR33 0006 1005 1978 6457 8413 26')
        self.assertEqual(facts(result)['Code type'], 'One payment')
        plain = plain_qr_report(result)
        self.assertEqual((plain['tone'], plain['label'], plain['headline']), ('info', 'PAYMENT CODE', 'A payment request to ACME MARKET'))
        self.assertIn({'name': 'Check digits', 'state': 'ok', 'result': 'Match'}, plain['checks'])
        self.assertEqual(plain['share_text'], '')  # payment details are never offered for sharing

    def test_known_bank_is_named(self):
        iban = 'TR' + '00' + '00010' + '0' + '1234567890123456'
        check = 98 - int(''.join(str(int(c, 36)) for c in iban[4:] + 'TR00')) % 97
        iban = f'TR{check:02d}' + iban[4:]
        result = q.inspect(karekod(iban=iban))
        self.assertEqual(facts(result)['Bank'], 'Ziraat Bankası')
        self.assertNotIn('iban_unknown_bank', result['signals'])

    def test_edited_or_damaged_codes_say_dont_pay(self):
        edited = karekod()[:-4] + '0000'
        plain = plain_qr_report(q.inspect(edited))
        self.assertEqual((plain['tone'], plain['headline']), ('caution', 'Don’t pay with this code'))
        self.assertIn('crc_mismatch', q.inspect(edited)['signals'])
        bad_iban = q.inspect(karekod(iban=IBAN[:-1] + '7'))
        self.assertIn('iban_invalid', bad_iban['signals'])
        self.assertEqual(q.inspect('000201010212xx')['signals'], ['payment_damaged'])

    def test_open_amount_and_foreign_currency(self):
        result = q.inspect(karekod(amount='', currency='978'))
        self.assertIn('amount_open', result['signals'])
        self.assertIn('foreign_currency', result['signals'])

    def test_iban_as_text(self):
        result = q.inspect('Kira: TR33 0006 1005 1978 6457 8413 26')
        self.assertEqual(result['type'], 'iban')
        self.assertEqual(plain_qr_report(result)['label'], 'BANK ACCOUNT')


class CryptoTests(Clean):
    def test_payment_uris_and_bare_addresses(self):
        btc = q.inspect('bitcoin:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq?amount=0.1&label=Donation')
        self.assertEqual(facts(btc), {'Coin': 'Bitcoin', 'Pays to': 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
                                      'Amount': '0.1', 'Note': 'Donation'})
        usdt = q.inspect('ethereum:0xdAC17F958D2ee523a2206206994597C13D831ec7@1/transfer?address=0x1111111111111111111111111111111111111111&uint256=1e6')
        self.assertEqual(facts(usdt)['Token'], 'USDT')
        self.assertEqual(facts(usdt)['Pays to'], '0x1111111111111111111111111111111111111111')
        self.assertEqual(q.inspect('0x1111111111111111111111111111111111111111')['type'], 'crypto')
        self.assertEqual(q.inspect('TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t')['type'], 'crypto')
        plain = plain_qr_report(btc)
        self.assertEqual((plain['tone'], plain['label']), ('caution', 'CRYPTO PAYMENT'))


class WifiTests(Clean):
    def test_open_wep_free_and_hidden_networks(self):
        open_net = q.inspect('WIFI:T:nopass;S:Free Airport WiFi;;')
        self.assertEqual(open_net['signals'], ['wifi_open', 'wifi_free_name'])
        self.assertEqual(plain_qr_report(open_net)['tone'], 'caution')
        self.assertIn('wifi_wep', q.inspect('WIFI:T:WEP;S:Cafe;P:*;;')['signals'])
        self.assertIn('wifi_hidden', q.inspect('WIFI:T:WPA;S:x;P:*;H:true;;')['signals'])
        home = q.inspect('WIFI:T:WPA;S:Home;P:*;;')
        self.assertEqual(home['signals'], [])
        self.assertEqual(plain_qr_report(home)['tone'], 'info')

    def test_the_password_is_never_returned(self):
        result = q.inspect('WIFI:T:WPA;S:Home;P:hunter2-secret;;')
        self.assertNotIn('hunter2', repr(result) + repr(plain_qr_report(result)))
        self.assertEqual(facts(result)['Password'], 'Included (hidden)')


class NumberTests(Clean):
    def test_premium_short_and_foreign_numbers(self):
        self.assertEqual(q.inspect('tel:09001234567')['signals'], ['premium_number'])
        self.assertEqual(q.inspect('tel:+90 898 123 45 67')['signals'], ['premium_number'])
        self.assertEqual(q.inspect('tel:+442012345678')['signals'], ['foreign_number'])
        self.assertEqual(q.inspect('tel:05321234567')['signals'], [])
        sms = q.inspect('sms:7979?body=EVET')
        self.assertEqual((sms['type'], sms['signals'], facts(sms)['Message']), ('sms', ['short_code'], 'EVET'))
        self.assertEqual(facts(q.inspect('SMSTO:4440000:Merhaba'))['Message'], 'Merhaba')

    def test_links_in_a_message_are_checked_against_the_lists(self):
        self.lists.return_value = {'usom': 'matched', 'urlhaus': 'not_found'}
        result = q.inspect('smsto:05321234567:Paketiniz bekliyor http://kargo-takip.example/x')
        self.assertEqual(self.lists.call_args[0][0], ['http://kargo-takip.example/x'])
        self.assertEqual(result['signals'][0], 'listed_link')
        plain = plain_qr_report(result)
        self.assertEqual((plain['tone'], plain['label']), ('danger', 'DANGEROUS'))
        self.assertTrue(plain['share_text'].endswith('https://myscanners.com'))


class AppTests(Clean):
    def test_scripts_and_outside_installs_are_dangerous(self):
        for text in ('javascript:alert(1)', 'data:text/html,<script>x</script>', 'itms-services://?action=download-manifest&url=https://x.example/a.plist'):
            self.assertEqual(plain_qr_report(q.inspect(text))['tone'], 'danger', text)
        self.assertEqual(q.inspect('data:image/png;base64,AAAA')['type'], 'text')

    def test_sign_in_codes_hide_the_secret(self):
        result = q.inspect('otpauth://totp/Google:me@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Google')
        self.assertEqual(facts(result), {'For': 'Google', 'Secret': 'Included (hidden)'})
        self.assertNotIn('JBSWY3DPEHPK3PXP', repr(result))
        self.assertEqual(plain_qr_report(result)['tone'], 'caution')

    def test_intents_stores_and_messengers(self):
        intent = q.inspect('intent://scan/#Intent;scheme=zxing;package=com.x;S.browser_fallback_url=https%3A%2F%2Fevil.example%2F;end')
        self.assertEqual(facts(intent), {'Opens': 'com.x', 'Link': 'https://evil.example/'})
        self.assertEqual(self.lists.call_args[0][0], ['https://evil.example/'])
        self.assertEqual(q.inspect('market://details?id=com.whatsapp')['signals'], ['app_store'])
        wa = q.inspect('whatsapp://send?phone=905321234567&text=Merhaba')
        self.assertEqual(facts(wa)['Opens'], 'WhatsApp')
        self.assertEqual(q.inspect('file:///sdcard/a.apk')['signals'], ['file_link'])

    def test_contacts_are_not_read(self):
        result = q.inspect('BEGIN:VCARD\nFN:Ali Veli\nTEL:05321234567\nEND:VCARD')
        self.assertEqual((result['type'], result['facts']), ('contact', []))


class TextTests(Clean):
    def test_links_without_https_and_plain_text(self):
        link = q.inspect('www.example.com/menu')
        self.assertEqual((link['type'], link['name']), ('link', 'www.example.com'))
        text = q.inspect('Masa 12 · menü için garsona sorun')
        self.assertEqual((text['type'], text['signals'], 'lists' in text), ('text', [], False))
        self.assertEqual(facts(q.inspect('geo:41.0082,28.9784'))['Coordinates'], '41.0082,28.9784')

    def test_size_limits(self):
        for bad in ('', '   ', 'x' * 4097, None):
            with self.assertRaises(ValueError):
                q.inspect(bad)

    def test_every_type_and_signal_builds_a_summary(self):
        from services.simple_report_view import QR_SIGNALS, QR_TYPES
        for kind in QR_TYPES:
            for signal in list(QR_SIGNALS) + [None]:
                plain = plain_qr_report({'type': kind, 'signals': [signal] if signal else []})
                self.assertIn(plain['tone'], ('danger', 'caution', 'info'))
                self.assertTrue(plain['actions'])
        self.assertEqual(plain_qr_report(None)['label'], 'TEXT')


class EndpointTests(unittest.TestCase):
    def test_endpoint(self):
        app = test_task_ownership._import_production_app()[1].app
        with app.app_context():
            db.create_all()
            User.query.filter_by(email='qp@qr.invalid').delete()
            from models import AuthRateLimit
            AuthRateLimit.query.delete()
            db.session.commit()
            user = User(username='qpuser', email='qp@qr.invalid', password_hash='unused', is_verified=True)
            db.session.add(user)
            db.session.commit()
            client = app.test_client()
            with client.session_transaction() as session:
                session['_user_id'] = login_id(user.id)
                session['_fresh'] = True
            from flask import g
            g.pop('csrf_token', None)
            page = client.get('/message-check').get_data(as_text=True)
            token = page.split('name="csrf-token" content="')[1].split('"')[0]
            reply = client.post('/api/qr-payload', json={'text': 'WIFI:T:nopass;S:Free;;'}, headers={'X-CSRFToken': token})
            self.assertEqual(reply.status_code, 200)
            data = reply.get_json()
            self.assertEqual((data['type'], data['plain']['label']), ('wifi', 'WI-FI'))
            self.assertEqual(reply.headers['Cache-Control'], 'no-store')
            self.assertEqual(client.post('/api/qr-payload', json={'text': 5}, headers={'X-CSRFToken': token}).status_code, 400)
            self.assertEqual(client.post('/api/qr-payload', json={'text': 'x' * 5000}, headers={'X-CSRFToken': token}).status_code, 400)
            for _ in range(30):
                client.post('/api/qr-payload', json={'text': 'hi'}, headers={'X-CSRFToken': token})
            self.assertEqual(client.post('/api/qr-payload', json={'text': 'hi'}, headers={'X-CSRFToken': token}).status_code, 429)
            db.session.remove()


if __name__ == '__main__':
    unittest.main()
