"""What a QR code asks the phone to do, read without opening anything (policy qr-payload-v1).

The text is only parsed: nothing is paid, called, sent, joined or installed, and no
address is visited. Links inside the code are looked up in our local threat-list
copies (USOM, URLhaus) only. Secrets are never returned: a Wi-Fi password, a
sign-in (otpauth) secret and contact cards are reported as present at most, and the
pages that send codes here remove them before sending.
"""
import re
from urllib.parse import parse_qs, unquote, urlsplit

POLICY = 'qr-payload-v1'
MAX_TEXT = 4096

# Turkish bank codes: digits 5-9 of a TR IBAN (the bank's EFT code).
TR_BANKS = {
    '00010': 'Ziraat Bankası', '00012': 'Halkbank', '00015': 'VakıfBank', '00032': 'TEB',
    '00046': 'Akbank', '00059': 'Şekerbank', '00062': 'Garanti BBVA', '00064': 'İş Bankası',
    '00067': 'Yapı Kredi', '00099': 'ING', '00103': 'Fibabanka', '00109': 'ICBC Turkey',
    '00111': 'QNB', '00123': 'HSBC', '00124': 'Alternatif Bank', '00134': 'DenizBank',
    '00135': 'Anadolubank', '00143': 'Aktif Bank', '00146': 'Odeabank', '00203': 'Albaraka Türk',
    '00205': 'Kuveyt Türk', '00206': 'Türkiye Finans', '00209': 'Ziraat Katılım',
    '00210': 'Vakıf Katılım', '00211': 'Emlak Katılım',
}
CURRENCIES = {'949': 'TRY', '840': 'USD', '978': 'EUR', '826': 'GBP'}
COINS = {'bitcoin': 'Bitcoin', 'bitcoincash': 'Bitcoin Cash', 'litecoin': 'Litecoin', 'ethereum': 'Ethereum',
         'dogecoin': 'Dogecoin', 'tron': 'TRON', 'solana': 'Solana', 'monero': 'Monero', 'ripple': 'XRP',
         'xrp': 'XRP', 'ton': 'TON', 'bnb': 'BNB'}
# Tether (USDT) token contracts, so a token transfer can be named.
TOKENS = {'0xdac17f958d2ee523a2206206994597c13d831ec7': 'USDT', 'tr7nhqjekqxgtci8q8zy4pl8otszgjlj6t': 'USDT'}
APPS = {'whatsapp': 'WhatsApp', 'tg': 'Telegram', 'market': 'Google Play', 'itms-apps': 'App Store',
        'instagram': 'Instagram', 'fb': 'Facebook', 'twitter': 'X', 'viber': 'Viber', 'skype': 'Skype',
        'zoomus': 'Zoom', 'spotify': 'Spotify', 'youtube': 'YouTube', 'maps': 'Maps', 'comgooglemaps': 'Google Maps'}
SCRIPT_SCHEMES = ('javascript', 'vbscript')
FREE_WIFI = re.compile(r'free|[üu]cretsiz|bedava|guest|misafir|public|open', re.I)
LINK = re.compile(r'(?:https?://|www\.)[^\s<>"\']+', re.I)
TR_IBAN = re.compile(r'TR\d{2}(?: ?\d{4}){5} ?\d{2}')
ETH_ADDRESS = re.compile(r'0x[0-9a-fA-F]{40}')
BTC_ADDRESS = re.compile(r'(?:bc1[0-9a-z]{25,62}|[13][1-9A-HJ-NP-Za-km-z]{25,34})')
TRON_ADDRESS = re.compile(r'T[1-9A-HJ-NP-Za-km-z]{33}')


def crc16(data):
    """CRC-16/CCITT-FALSE, the checksum EMV payment codes end with (tag 63)."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def tlv(text):
    """[(tag, value)] of an EMV text, or None when it doesn't parse."""
    out, i = [], 0
    while i < len(text):
        tag, size = text[i:i + 2], text[i + 2:i + 4]
        if len(size) < 2 or not (tag.isdigit() and size.isdigit()):
            return None
        value = text[i + 4:i + 4 + int(size)]
        if len(value) != int(size):
            return None
        out.append((tag, value))
        i += 4 + int(size)
    return out


def iban_valid(iban):
    """The ISO 7064 mod-97 check of an IBAN without spaces."""
    if not re.fullmatch(r'[A-Z]{2}\d{2}[A-Z0-9]{10,30}', iban):
        return False
    moved = iban[4:] + iban[:4]
    return int(''.join(str(int(c, 36)) for c in moved)) % 97 == 1


def iban_facts(iban):
    """(facts, signals) for one TR IBAN: the bank it belongs to and whether its check digits add up."""
    iban = iban.replace(' ', '').upper()
    grouped = ' '.join(iban[i:i + 4] for i in range(0, len(iban), 4))
    facts, signals = [('IBAN', grouped)], []
    if len(iban) != 26 or not iban_valid(iban):
        signals.append('iban_invalid')
        return facts, signals
    bank = TR_BANKS.get(iban[4:9])
    facts.append(('Bank', bank) if bank else ('Bank', f'Bank code {iban[4:9]}'))
    if not bank:
        signals.append('iban_unknown_bank')
    return facts, signals


def _fields(value):
    """WIFI:/MECARD:-style 'K:v;K:v;' fields with backslash escapes."""
    out, part, escape, parts = {}, '', False, []
    for ch in value:
        if escape:
            part, escape = part + ch, False
        elif ch == '\\':
            escape = True
        elif ch == ';':
            parts.append(part)
            part = ''
        else:
            part += ch
    if part:
        parts.append(part)
    for p in parts:
        key, sep, rest = p.partition(':')
        if sep and key:
            out[key.upper()] = rest
    return out


def number_signals(number, sms=False):
    """Turkish premium lines (0900, 0898), SMS short codes and foreign numbers."""
    number = number.strip()
    digits = re.sub(r'\D', '', number)
    international = number.startswith(('+', '00'))
    if international:
        digits = digits[2:] if number.startswith('00') else digits
        if not digits.startswith('90'):
            return ['foreign_number'] if digits else []
        national = digits[2:]
    else:
        national = digits[1:] if digits.startswith('0') else digits
    if len(national) == 10 and national.startswith(('900', '898')):
        return ['premium_number']
    if sms and not international and 3 <= len(digits) <= 5:
        return ['short_code']
    return []


def _clip(text, size=160):
    text = ' '.join(str(text).split())
    return text if len(text) <= size else text[:size - 1] + '…'


def _params(text):
    return {k.lower(): v[0] for k, v in parse_qs(urlsplit(text).query).items()}


def _links(text):
    return [m.group(0).rstrip('.,;:!?)]}') for m in LINK.finditer(text or '')]


def _emv(text):
    fields = tlv(text)
    facts, signals = [], []
    if not fields or fields[-1][0] != '63' or len(fields[-1][1]) != 4:
        return {'type': 'payment', 'facts': facts, 'signals': ['payment_damaged']}
    found = dict(fields)
    expected = crc16(text[:-4].encode('utf-8'))
    if fields[-1][1].upper() != f'{expected:04X}':
        signals.append('crc_mismatch')
    if found.get('59'):
        facts.append(('Pays to', _clip(found['59'], 60)))
    if found.get('60'):
        facts.append(('City', _clip(found['60'], 40)))
    currency = CURRENCIES.get(found.get('53', ''), found.get('53', ''))
    if found.get('54'):
        facts.append(('Amount', f'{found["54"]} {currency}'.strip()))
    else:
        signals.append('amount_open')
    if currency and currency != 'TRY':
        signals.append('foreign_currency')
    if found.get('58') and found['58'] != 'TR':
        facts.append(('Country', found['58'][:2]))
    # The IBAN sits inside a merchant-account template (tags 26-51) or the additional data (62).
    nested = ' '.join(value for tag, value in fields if 26 <= int(tag) <= 51 or tag == '62')
    match = TR_IBAN.search(nested.upper())
    if match:
        more, extra = iban_facts(match.group(0))
        facts += more
        signals += extra
    facts.append(('Code type', 'One payment' if found.get('01') == '12' else 'Reusable' if found.get('01') == '11' else 'Not stated'))
    return {'type': 'payment', 'facts': facts, 'signals': signals, 'name': _clip(found.get('59', ''), 60)}


def _crypto(scheme, rest):
    coin = COINS[scheme]
    target, _, query = rest.partition('?')
    target = target.lstrip('/')
    if scheme == 'ton' and target.startswith('transfer/'):
        target = target[len('transfer/'):]
    params = {k.lower(): v[0] for k, v in parse_qs(query).items()}
    facts, token = [('Coin', coin)], ''
    address, _, method = target.partition('/')
    address = address.split('@')[0]
    if method.startswith('transfer') and params.get('address'):
        token = TOKENS.get(address.lower(), 'A token')
        address = params['address']
    if token:
        facts.append(('Token', token))
    facts.append(('Pays to', address[:100] or 'Not stated'))
    amount = params.get('amount') or params.get('amt')
    if amount:
        facts.append(('Amount', _clip(amount, 30)))
    if params.get('label') or params.get('message'):
        facts.append(('Note', _clip(unquote(params.get('label') or params.get('message')), 80)))
    return {'type': 'crypto', 'facts': facts, 'signals': ['crypto'], 'name': address[:100]}


def _wifi(text):
    f = _fields(text[5:])
    security = (f.get('T') or '').upper()
    has_password = bool(f.get('P'))
    name = f.get('S', '')
    open_network = security in ('NOPASS', '') and not has_password
    facts = [('Network name', _clip(name, 40) or 'Not stated'),
             ('Security', 'None' if open_network else security[:10] or 'Not stated'),
             ('Password', 'Included (hidden)' if has_password else 'None')]
    signals = []
    if security == 'WEP':
        signals.append('wifi_wep')
    elif open_network:
        signals.append('wifi_open')
    if FREE_WIFI.search(name):
        signals.append('wifi_free_name')
    if f.get('H', '').lower() == 'true':
        signals.append('wifi_hidden')
    return {'type': 'wifi', 'facts': facts, 'signals': signals, 'name': _clip(name, 40)}


def _message(number, body, kind):
    number = unquote(number).strip()
    facts = [('Number', _clip(number, 30) or 'Not stated')]
    signals = number_signals(number, sms=kind == 'sms')
    body = unquote(body or '')
    if body:
        facts.append(('Message', _clip(body)))
    return {'type': kind, 'facts': facts, 'signals': signals, 'name': _clip(number, 30), 'links': _links(body)}


def _email(text):
    if text.upper().startswith('MATMSG:'):
        f = _fields(text[7:])
        to, subject, body = f.get('TO', ''), f.get('SUB', ''), f.get('BODY', '')
    else:
        params = _params(text)
        to, subject, body = unquote(urlsplit(text).path), params.get('subject', ''), params.get('body', '')
    facts = [('Sends to', _clip(to, 80) or 'Not stated')]
    if subject:
        facts.append(('Subject', _clip(subject, 80)))
    if body:
        facts.append(('Message', _clip(body)))
    return {'type': 'email', 'facts': facts, 'signals': [], 'name': _clip(to, 80), 'links': _links(body)}


def _intent(text):
    """Android intent://host/path#Intent;scheme=https;package=…;S.browser_fallback_url=…;end"""
    head, _, tail = text.partition('#Intent;')
    params = {}
    for part in tail.split(';'):
        key, sep, value = part.partition('=')
        if sep:
            params[key] = unquote(value)
    scheme = params.get('scheme', '')
    links = []
    if scheme.lower() in ('http', 'https'):
        links.append(f'{scheme}://{head[len("intent://"):]}')
    if params.get('S.browser_fallback_url', '').lower().startswith(('http://', 'https://')):
        links.append(params['S.browser_fallback_url'])
    facts = [('Opens', params.get('package', '')[:80] or 'An app on the phone')]
    if links:
        facts.append(('Link', _clip(links[-1], 100)))
    return {'type': 'app', 'facts': facts, 'signals': ['app_link'], 'name': params.get('package', '')[:80], 'links': links}


def _app(scheme, text):
    params = _params(text)
    name = APPS.get(scheme, scheme[:30])
    facts, signals = [('Opens', name)], ['app_link']
    if scheme in ('market', 'itms-apps'):
        signals = ['app_store']
        if params.get('id'):
            facts.append(('App', params['id'][:80]))
    elif scheme == 'whatsapp':
        if params.get('phone'):
            facts.append(('Number', params['phone'][:30]))
            signals += number_signals('+' + params['phone'].lstrip('+'))
        if params.get('text'):
            facts.append(('Message', _clip(params['text'])))
    elif scheme == 'tg' and params.get('domain'):
        facts.append(('Account', params['domain'][:60]))
    return {'type': 'app', 'facts': facts, 'signals': signals, 'name': name,
            'links': _links(params.get('text', '') or text.split(':', 1)[1])}


def _otp(text):
    params = _params(text)
    label = unquote(urlsplit(text).path.lstrip('/'))
    issuer = params.get('issuer') or (label.split(':', 1)[0] if ':' in label else '')
    facts = [('For', _clip(issuer, 60) or 'Not stated'), ('Secret', 'Included (hidden)' if params.get('secret') else 'None')]
    return {'type': 'otp', 'facts': facts, 'signals': ['otp'], 'name': _clip(issuer, 60)}


def _plain_text(text):
    links = _links(text)
    stripped = text.strip()
    if links and links[0] == stripped:
        host = urlsplit(stripped if '://' in stripped else 'http://' + stripped).hostname or ''
        return {'type': 'link', 'facts': [('Link', _clip(stripped, 100))], 'signals': [], 'links': links, 'name': host[:80]}
    compact = re.sub(r'\s', '', stripped)
    for pattern, coin in ((ETH_ADDRESS, 'Ethereum'), (TRON_ADDRESS, 'TRON'), (BTC_ADDRESS, 'Bitcoin')):
        if pattern.fullmatch(compact):
            return {'type': 'crypto', 'facts': [('Coin', coin), ('Pays to', compact)], 'signals': ['crypto'], 'name': compact}
    match = TR_IBAN.search(stripped.upper())
    if match:
        facts, signals = iban_facts(match.group(0))
        return {'type': 'iban', 'facts': facts, 'signals': signals, 'links': links, 'name': facts[0][1]}
    facts = [('Length', f'{len(text)} characters')]
    if links:
        facts.append(('Links', str(len(links))))
    return {'type': 'text', 'facts': facts, 'signals': [], 'links': links, 'name': ''}


def classify(text):
    value = text.strip()
    low = value.lower()
    # 'Kira: TR…' or 'Not: …' is text, not an app address: a scheme is followed directly by its target.
    scheme = low.split(':', 1)[0] if re.match(r'^[a-z][a-z0-9+.-]*:\S', low) else ''
    if value.startswith('000201'):
        return _emv(value)
    if scheme in ('http', 'https'):
        return _plain_text(value)
    if scheme == 'wifi':
        return _wifi(value)
    if scheme in ('sms', 'smsto', 'mms', 'mmsto'):
        rest = value.split(':', 1)[1]
        if scheme in ('smsto', 'mmsto'):
            number, _, body = rest.partition(':')
        else:
            number, _, query = rest.partition('?')
            body = parse_qs(query).get('body', [''])[0]
        return _message(number, body, 'sms')
    if scheme == 'tel':
        return _message(value.split(':', 1)[1].split('?')[0], '', 'phone')
    if scheme in ('mailto', 'matmsg'):
        return _email(value)
    if low.startswith('begin:vcard') or scheme == 'mecard':
        return {'type': 'contact', 'facts': [], 'signals': []}
    if scheme == 'geo':
        coords = _clip(value[4:].split('?')[0], 60)
        return {'type': 'location', 'facts': [('Coordinates', coords)], 'signals': [], 'name': coords}
    if scheme in COINS:
        return _crypto(scheme, value.split(':', 1)[1])
    if scheme == 'upi':
        params = _params(value)
        facts = [('Pays to', _clip(params.get('pn') or params.get('pa') or 'Not stated', 60))]
        if params.get('am'):
            facts.append(('Amount', f'{_clip(params["am"], 20)} {params.get("cu", "INR")[:3]}'))
        return {'type': 'payment', 'facts': facts, 'signals': ['foreign_currency'], 'name': facts[0][1]}
    if scheme == 'otpauth':
        return _otp(value)
    if scheme in SCRIPT_SCHEMES or (scheme == 'data' and not low.startswith('data:image/')):
        return {'type': 'script', 'facts': [('Kind', scheme)], 'signals': ['script'], 'name': scheme}
    if scheme == 'itms-services':
        return {'type': 'app', 'facts': [('Opens', 'App installer')], 'signals': ['install_outside_store'], 'name': 'itms-services'}
    if scheme == 'file':
        return {'type': 'app', 'facts': [('Opens', 'A file on the phone')], 'signals': ['file_link'], 'name': 'file'}
    if scheme == 'intent':
        return _intent(value)
    if scheme and scheme != 'data':
        return _app(scheme, value)
    return _plain_text(value)


def inspect(text):
    """{'policy', 'type', 'facts': [[name, value]], 'signals': [code], 'name', 'links': count, 'lists'}"""
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT:
        raise ValueError('The code must contain 1 to 4,096 characters.')
    found = classify(text)
    links = [link if '://' in link else 'http://' + link for link in found.get('links') or []][:10]
    out = {'policy': POLICY, 'type': found['type'], 'facts': [list(f) for f in found['facts']],
           'signals': list(dict.fromkeys(found['signals'])), 'name': found.get('name', ''), 'links': len(links)}
    if links:
        from services.site_trust import threat_lists
        lists = threat_lists(links)
        out['lists'] = lists
        if 'matched' in lists.values():
            out['signals'].insert(0, 'listed_link')
    return out
