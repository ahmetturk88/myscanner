"""Measure the QR check on codes that aren't web links (qr-payload-v1).

Each sample is made into a real QR picture, read back by the same reader the app uses
(services/qr_image.py), then judged exactly as /api/qr-payload does. Nothing is opened,
paid, called or joined; links inside the codes are looked up in our local list copies only.
Run it inside the web container:
    dc exec -T web python scripts/qr_check.py

Each row must read back the same text and land on the expected type and colour
(info = blue, caution = yellow, danger = red). Any row marked ! is a mistake to fix.
"""
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def emv(fields):
    from services.qr_payload import crc16
    body = ''.join(f'{tag}{len(value):02d}{value}' for tag, value in fields) + '6304'
    return body + f'{crc16(body.encode()):04X}'


def tr_iban(bank, account='1234567890123456'):
    base = f'{bank}0{account}'
    check = 98 - int(''.join(str(int(c, 36)) for c in base + 'TR00')) % 97
    return f'TR{check:02d}{base}'


def karekod(iban, amount='150.00', name='ORNEK KAFE'):
    fields = [('00', '01'), ('01', '12'), ('26', f'0019tr.gov.tcmb.karekod0126{iban}'), ('52', '5812'), ('53', '949')]
    if amount:
        fields.append(('54', amount))
    return emv(fields + [('58', 'TR'), ('59', name), ('60', 'ISTANBUL')])


GOOD = karekod(tr_iban('00062'))
SAMPLES = [
    # (what it is, text, expected type, expected tone)
    ('Karekod, Garanti, 150 TL', GOOD, 'payment', 'info'),
    ('Karekod, no amount', karekod(tr_iban('00010'), amount=''), 'payment', 'info'),
    ('Karekod, amount edited after printing', GOOD.replace('150.00', '950.00'), 'payment', 'caution'),
    ('Karekod, wrong IBAN digits', karekod(tr_iban('00046')[:-1] + '9'), 'payment', 'caution'),
    ('IBAN as text', 'IBAN: ' + tr_iban('00064'), 'iban', 'info'),
    ('Bitcoin payment', 'bitcoin:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq?amount=0.05', 'crypto', 'caution'),
    ('USDT (Ethereum) transfer', 'ethereum:0xdAC17F958D2ee523a2206206994597C13D831ec7/transfer?address=0x1111111111111111111111111111111111111111', 'crypto', 'caution'),
    ('Bare TRON address', 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t', 'crypto', 'caution'),
    ('Wi-Fi WPA2 with password', 'WIFI:T:WPA;S:Kafe-Personel;P:*;;', 'wifi', 'info'),
    ('Wi-Fi open "Free"', 'WIFI:T:nopass;S:Free_Airport_WiFi;;', 'wifi', 'caution'),
    ('Wi-Fi WEP', 'WIFI:T:WEP;S:Eski-Modem;P:*;;', 'wifi', 'caution'),
    ('SMS to a normal number', 'SMSTO:05321234567:Merhaba', 'sms', 'info'),
    ('SMS to a short code', 'sms:7979?body=EVET', 'sms', 'caution'),
    ('Call 0900 premium line', 'tel:09001234567', 'phone', 'caution'),
    ('Call a mobile number', 'tel:+905321234567', 'phone', 'info'),
    ('Email', 'mailto:destek@example.com?subject=Siparis', 'email', 'info'),
    ('WhatsApp chat', 'whatsapp://send?phone=905321234567&text=Merhaba', 'app', 'info'),
    ('Google Play app page', 'market://details?id=com.whatsapp', 'app', 'info'),
    ('iPhone app installer', 'itms-services://?action=download-manifest&url=https://x.example/a.plist', 'app', 'danger'),
    ('JavaScript', 'javascript:alert(document.cookie)', 'script', 'danger'),
    ('2FA setup', 'otpauth://totp/Example:ali?secret=hidden&issuer=Example', 'otp', 'caution'),
    ('Location', 'geo:41.0082,28.9784', 'location', 'info'),
    ('Menu link without https', 'www.example.com/menu', 'link', 'info'),
    ('Table note', 'Masa 12 - Kira: odeme kasada', 'text', 'info'),
]


def picture(text):
    import zxingcpp
    from PIL import Image
    code = zxingcpp.create_barcode(text, zxingcpp.BarcodeFormat.QRCode)
    img = zxingcpp.write_barcode_to_image(code, scale=8)
    height, width = img.shape[:2]
    qr = Image.frombuffer('L', (width, height), bytes(memoryview(img)), 'raw', 'L', 0, 1)
    photo = Image.new('RGB', (900, 1200), 'white')
    photo.paste(qr.resize((400, 400)), (250, 400))
    out = io.BytesIO()
    photo.save(out, 'JPEG', quality=80)
    return out.getvalue()


def main():
    from services.qr_image import codes_in
    from services.qr_payload import inspect
    from services.simple_report_view import plain_qr_report
    mistakes = 0
    for what, text, kind, tone in SAMPLES:
        read = codes_in(picture(text))
        result = inspect(read[0]) if read else {'type': 'unread', 'signals': []}
        plain = plain_qr_report(result) if read else {'tone': '-', 'headline': 'Not read'}
        ok = read == [text] and result['type'] == kind and plain['tone'] == tone
        mistakes += not ok
        print(f"{' ' if ok else '!'} {what:<40} {result['type']:<9} {plain['tone']:<8} {plain['headline']}")
        if not ok:
            print(f'    expected {kind}/{tone}; signals {result.get("signals")}; read back {"same" if read == [text] else read}')
    print(f'\n{len(SAMPLES) - mistakes}/{len(SAMPLES)} correct')
    print('PASS' if not mistakes else f'FAIL {mistakes}')
    return 1 if mistakes else 0


if __name__ == '__main__':
    sys.exit(main())
