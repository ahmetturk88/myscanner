"""Message check: is this SMS / WhatsApp / email text a scam?

A pasted message goes through four steps, and every step works without the next:
1. Personal data is masked first (phone numbers, IBANs, card numbers, emails, Turkish ID
   numbers, one-time codes). Only the masked text is ever stored or sent to an AI provider.
2. Local reading: the links in it (also "site.com/path" without http, the form scam texts
   use) and the tricks scam messages are known for in Turkey (parcel fees, a blocked bank
   account, e-Devlet refunds, prizes, a code or password request, pressure to act now…).
3. Up to 3 links are checked against threat lists (Google Web Risk, URLhaus, the local
   phishing list) and URL tricks (shorteners, look-alike brand names). Nothing is opened
   or visited: the message's links are never fetched.
4. An AI provider, only when MESSAGE_CHECK_AI=1 (off by default), reads the masked text with
   those findings. It can make the verdict stricter, never milder, and by one step only
   unless the rules found real evidence; the advice shown is always our own fixed text.

The result is a "plain" summary in the same shape as every other tool's report.
"""
import json
import re
from urllib.parse import urlparse

from services.simple_report_view import check, ordered, reason, tally

MAX_TEXT = 4000
MAX_LINKS = 3

# ------------------------------------------------------------------ 1. personal data

_MASKS = (
    # A Turkish IBAN as a screenshot reads it: an O for a 0 ("TROO 0000…"), wrapped onto the next line.
    ('iban', re.compile(r'\bTR[\dOo]{2}(?:\s?[\dOo]{4}){5}(?:\s?[\dOo]{1,2})?(?![\w])'), '[IBAN]'),
    ('iban', re.compile(r'\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,4})?\b'), '[IBAN]'),
    ('card', re.compile(r'\b(?:\d[ -]?){13,19}\b'), '[card number]'),
    ('email', re.compile(r'\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b'), '[email]'),
    ('phone', re.compile(r'(?<![\w/.])(?:\+|00)?(?:90[ ]?)?\(?0?5\d{2}\)?[ .-]?\d{3}[ .-]?\d{2}[ .-]?\d{2}\b'
                         r'|(?<![\w/.])(?:\+|00)\d{1,3}[ .-]?\d{2,4}[ .-]?\d{3,4}[ .-]?\d{2,4}\b'
                         r'|(?<![\w/.])0?8[58]0[ ]?\d{3}[ ]?\d{2}[ ]?\d{2}\b'), '[phone]'),
    ('national_id', re.compile(r'\b[1-9]\d{10}\b'), '[ID number]'),
    # One-time codes: 4-8 digits next to "kod / şifre / code / رمز", on either side.
    ('code', re.compile(r'((?:kod|şifre|sifre|parola|code|otp|pin|رمز|الرمز|كود|الكود)\w*[^\d\n]{0,30}?)\b\d{4,8}\b'
                        r'|\b\d{4,8}\b(?=[^\d\n]{0,25}?(?:kod|code|otp|şifre|sifre|parola|رمز|كود))', re.I), None),
)


# ------------------------------------------------------------------ phone numbers in the message

_PHONE_LIKE = re.compile(r'(?<![\w/.])(?:\+|00)?\(?\d[\d ().-]{7,16}\d(?![\w/])')


def phone_numbers(text, limit=3):
    """What kind of numbers the message asks you to call, read from their shape only: never looked up, never sent
    anywhere, shown back with the middle digits hidden."""
    found = []
    for match in _PHONE_LIKE.finditer(text or ''):
        raw = match.group(0).strip()
        digits = re.sub(r'\D', '', raw)
        if not 7 <= len(digits) <= 15 or re.fullmatch(r'(?:19|20)\d\d', digits[:4]) and len(digits) == 8:
            continue  # too short or long for a phone, or a date
        international = raw.startswith('+') or raw.startswith('00')
        number = digits[2:] if raw.startswith('00') else digits
        if international and not number.startswith('90'):
            kind, local = 'abroad', ''
        else:
            local = number[2:] if international else number.lstrip('0')
            kind = ('premium' if local.startswith('900') else 'free' if local.startswith('800') else
                    'company' if local.startswith(('850', '444')) else 'mobile' if local.startswith('5') and len(local) == 10 else
                    'landline' if len(local) == 10 else None)
            if kind is None:
                continue  # not shaped like a Turkish number: a tracking or order number
        prefix = '+' + number[:2] + ' ' if international else '' if local.startswith('444') else '0'
        shown = prefix + (local or number[2:])[:3] + ' ••• •• ' + digits[-2:]
        if shown not in [f['shown'] for f in found]:
            found.append({'shown': shown, 'kind': kind})
        if len(found) >= limit:
            break
    return found


PHONE_KINDS = {
    'premium': ('A premium-rate number (0900)', 'Calls to 0900 numbers cost a lot per minute. Real banks and couriers don’t ask you to call one.'),
    'abroad': ('A number abroad', 'A foreign number in a message that claims to be from a Turkish company is a warning sign.'),
    'mobile': ('A mobile number', 'Companies rarely ask you to call a personal mobile number. Call the number on their official site instead.'),
    'company': ('A company line (0850 or 444)', 'Anyone can rent one of these. Check that it is the company’s number on its official site.'),
    'free': ('A free line (0800)', 'Check that it is the company’s number on its official site before you call.'),
    'landline': ('A landline number', 'Check that it is the company’s number on its official site before you call.'),
}


def redact(text):
    """(masked text, {kind: count}). Order matters: an IBAN is masked before its digits look like a card."""
    counts = {}
    for kind, pattern, label in _MASKS:
        if label is None:  # keep the words between the code word and the digits
            text, n = pattern.subn(lambda m: (m.group(1) or '') + '[code]', text)
        else:
            text, n = pattern.subn(label, text)
        if n:
            counts[kind] = counts.get(kind, 0) + n
    return text, counts


# ------------------------------------------------------------------ 2. links and signals

_LINK = re.compile(r'\b(?:https?://[^\s<>"\']+|www\.[^\s<>"\']+|(?<![@\w.-])(?:[a-z0-9-]+\.)+[a-z]{2,}/[^\s<>"\']*)', re.I)
SHORTENERS = {'bit.ly', 'bitly.com', 'tinyurl.com', 'goo.gl', 'ow.ly', 'is.gd', 't.co', 'cutt.ly', 'shorturl.at', 'rb.gy',
              'tiny.cc', 'rebrand.ly', 'shorte.st', 'bc.vc', 'v.gd', 's.id', 't.ly', 'u.to', 'kısa.link', 'kisa.link'}


# Real addresses of the names scam texts borrow most. A link exactly on one of these (or a sub-address of it)
# is the real company, so the message's mention of a parcel or a bank is not held against it.
OFFICIAL = {'turkiye.gov.tr', 'ptt.gov.tr', 'gib.gov.tr', 'sgk.gov.tr', 'egm.gov.tr', 'kgm.gov.tr', 'ptt.com.tr',
            'yurticikargo.com', 'araskargo.com.tr', 'mngkargo.com.tr', 'suratkargo.com.tr', 'trendyol.com', 'hepsiburada.com',
            'n11.com', 'amazon.com.tr', 'ziraatbank.com.tr', 'garantibbva.com.tr', 'akbank.com', 'yapikredi.com.tr',
            'isbank.com.tr', 'halkbank.com.tr', 'vakifbank.com.tr', 'qnb.com.tr', 'enpara.com', 'papara.com', 'denizbank.com',
            'teb.com.tr', 'kuveytturk.com.tr', 'turkcell.com.tr', 'vodafone.com.tr', 'turktelekom.com.tr'}


def is_official(host):
    host = (host or '').lower().rstrip('.')
    return host.endswith('.gov.tr') or any(host == d or host.endswith('.' + d) for d in OFFICIAL)


def find_links(text, limit=10):
    """Links in the order they appear, without repeats; email addresses are not links."""
    found = []
    for match in _LINK.finditer(text):
        link = re.sub(r'[).,;:!?\'"]+$', '', match.group(0))
        if len(link) > 3 and link.lower() not in (f.lower() for f in found):
            found.append(link)
        if len(found) >= limit:
            break
    return found


def as_url(link):
    # A bare "site.com/path" is tried over HTTPS first, as browsers do now: most sites have it, and an http:// guess
    # makes a real site look like it has no secure connection.
    return link if re.match(r'^https?://', link, re.I) else 'https://' + link


def defang(link):
    """hxxps://site[.]com/…: shown as text, never as something to click."""
    host = urlparse(as_url(link)).hostname or link
    return link.replace(host, host.replace('.', '[.]'), 1).replace('http', 'hxxp', 1) if host else link


# (key, weight, patterns in Turkish / English / Arabic). Weight 2 = a strong scam sign on its own.
SIGNALS = (
    # Someone asking for the code that just came to your phone: how WhatsApp and bank accounts are stolen.
    ('code_ask', 4, r'(?:yanlışlıkla|yanlislikla).{0,40}(?:kod|şifre)|gelen.{0,40}(?:kod|şifre)\w*\s+(?:bana|bize)|'
                    r'(?:kod|kodu|şifreyi|sifreyi)\w*\s+(?:bana|bize|buraya)\s*(?:gönder|ilet|at|yaz|söyle|paylaş)|'
                    r'(?:kod|kodu)\w*\s+(?:gönderir|iletir|atar|yazar|söyler)\s*mi|'
                    r'send (?:me|us) (?:the|that|your) (?:\d-digit )?code|code (?:i|we) sent (?:you )?by mistake|'
                    r'(?:share|forward|tell me) (?:the|that|your) code|'
                    r'(?:أرسل|ارسل|ابعت|ابعتلي|أعطني)\w*\s+(?:لي\s+)?(?:الرمز|الكود|رمز|كود)|(?:الرمز|الكود) (?:اللي|الذي) وصل'),
    ('secret', 2, r'şifre|parola|doğrulama kodu|onay kodu|tek kullanımlık|sms kodu|kart bilgi|cvv|\bpin\b|password|'
                  r'verification code|one[- ]time code|card details|كلمة (?:السر|المرور)|رمز التحقق|(?<!امسح )(?<!مسح )الرمز(?!\s*(?:الشريطي|QR|المربع))'),
    ('payment', 2, r'\biban\b|\[IBAN\]|ödeme yap|ödeme hazırla|ödeyin|ödeyiniz|\d[\d.,]*\s?(?:tl|₺|lira)\b[^.\n]{0,20}(?:gönder|yolla|öde)|'
                   r'para (?:gönder|yolla|at)|send (?:me )?(?:\$|€|£)?\d|ücret(?:i)? öde|gümrük (?:vergisi|ücreti)|ek ücret|hizmet bedeli|'
                   r'pay (?:a|the) fee|customs fee|transfer (?:the )?money|ادفع|رسوم|تحويل'),
    ('account', 2, r'hesab\w*\s+(?:askıya|bloke|kapatıl|dondurul|kısıtlan)|kartınız\s+(?:bloke|iptal)|olağan ?dışı (?:bir )?(?:giriş|işlem|erişim)|'
                   r'account (?:has been |will be )?(?:suspended|locked|blocked|closed)|unusual (?:activity|sign-?in|login)|şüpheli işlem|'
                   r'suspicious transaction|(?:تم|سيتم) (?:إيقاف|تعليق|إغلاق|قفل) حسابك|نشاط غير (?:عادي|معتاد)|تسجيل دخول غير (?:عادي|معتاد)'),
    ('prize', 2, r'kazandınız|ödül|hediye çeki|çekiliş|ücretsiz (?:iphone|telefon)|you(?:\'ve| have)? won|prize|'
                 r'gift card|ربحت|جائزة|فزت'),
    ('parcel', 1, r'kargo(?:nuz)?|paket(?:iniz)?|teslimat|adres(?:iniz)? (?:eksik|hatalı)|gönderiniz|gönderiye|\bgönderi\b|\bptt\b|\baras kargo|yurtiçi|'
                  r'\bmng\b|parcel|delivery|package|shipment|شحنة|طرد'),
    ('debt', 1, r'\bhgs\b|\bogs\b|geçiş ihlali|gecis ihlali|köprü (?:ve )?otoyol|borcunuz|ödenmemiş (?:borç|fatura|ceza)|'
                r'trafik cezası|trafik cezasi|\bicra\b|haciz|unpaid (?:toll|fine|bill)|traffic fine|toll (?:fee|violation)|'
                r'مخالفة مرور|غرامة|دين مستحق'),
    ('refund', 1, r'iade|e-?devlet|vergi iadesi|sgk|tazminat|refund|tax return|استرداد'),
    ('urgent', 1, r'son gün|hemen|acil|\b\d{1,2} saat içinde|24 saat|bugün içinde|aksi halde|kapatılacak|iptal edilecek|askıya alınacak|'
                  r'urgent|immediately|within \d{1,2} hours|last chance|عاجل|فوراً|فورا|خلال \d{1,2} ساعة|خلال 24'),
    # "Update / confirm your details": the usual way into a fake login or card page.
    ('update_info', 1, r'bilgileri\w*\s+(?:\S+\s+){0,4}?(?:güncelle|doğrula|onayla)|(?:update|verify|confirm) your (?:account|details|information|info|data)|'
                       r'(?:حدّث|حدث|تحديث|أكّد|أكد|تأكيد) (?:بيانات|معلومات)'),
    ('call', 1, r'\b(?:arayın|arayınız|arayiniz|arayin)\b|call (?:us|this number|the number|now|back)|اتصل (?:بنا|على|بالرقم)'),
    ('click', 1, r'tıkla(?:yın|yınız)?|linke gir|bağlantıya|click (?:here|the link)|اضغط|انقر'),
    # Strangers' romance and "someone near you" lures, fake voice notes and location shares (sextortion, dating scams).
    ('romance', 1, r'thinking about you|near each other|near you|see who i am|photos? on my profile|lonely|'
                   r'seni düşünüyorum|yakınında(?:yım)?|profilimde(?:ki)? fotoğraf|kim olduğumu|أفكر فيك|قريب(?:ة)? منك|صوري'),
    ('voice', 1, r'voice (?:message|note|mail)|voicemail|sesli mesaj|ses kaydı|رسالة صوتية|بريد صوتي'),
    ('location', 1, r'shared (?:their|his|her) (?:live )?location|live location|konum(?:unu)? paylaştı|canlı konum|شارك موقع'),
    # A button whose address the screenshot can't show.
    ('hidden_cta', 1, r'listen to the (?:full )?message|open in maps|tap to see|view (?:the )?message|see (?:the )?photos|'
                      r'get the offer|claim (?:now|your)|mesajı dinle|haritada aç|teklifi al|احصل على العرض|استمع إلى الرسالة'),
    # Mail apps show these only on messages they already filed as spam.
    ('spam_mark', 1, r'spam ?de[ğg]il|not ?spam|report not spam|\bin:? ?spam\b|this message (?:was|has been) (?:marked as|identified as) spam|'
                     r'istenmeyen e-posta|ليست رسالة غير مرغوب'),
    # Easy-money jobs and investments, a request for an ID photo, and "this is my new number" (friend or family scam).
    ('job_offer', 1, r'evden (?:çalış|para|günlük|kazan)|günlük \d[\d.,]*\s?(?:tl|₺)|haftalık kazanç|ek gelir|iş ilanı|'
                     r'yatırım (?:fırsatı|yap)|garantili kazanç|\bkripto|work from home|earn (?:\$|€)?\d+ (?:a|per) day|'
                     r'investment opportunity|عمل من المنزل|ربح يومي|فرصة استثمار'),
    # Only a request to SEND it: "bring your ID card to the appointment" is not one.
    ('id_request', 2, r'(?:kimli[kğ]\w*|ehliyet\w*)\s+(?:kart\w*\s+)?(?:fotoğraf|resm|ön|arka)\w*[^.\n]{0,40}'
                      r'(?:gönder|yolla|at\b|yükle|paylaş|ilet)|\bselfie\b[^.\n]{0,30}(?:gönder|yolla|send)|'
                      r'send (?:me |us )?(?:a )?(?:photo|picture|copy) of your (?:id|passport)|(?:id|passport) (?:photo|copy)\b[^.\n]{0,30}send|'
                      r'(?:أرسل|ابعت)\w*\s+(?:لي\s+)?صورة (?:الهوية|الهويه|البطاقة|جواز)'),
    ('new_number', 2, r'yeni numaram|numaramı değiştirdim|numaram değişti|eski (?:telefonum|hattım) (?:bozuldu|kayboldu|kapandı)|'
                      r'(?:this is )?my new number|i (?:have )?changed my number|رقمي الجديد|غيرت رقمي'),
    ('bank', 1, r'\bbanka\b|ziraat|garanti|akbank|yapı kredi|iş ?bankası|halkbank|vakıfbank|qnb|enpara|papara|bank'),
)
_SIGNAL_RE = [(key, weight, re.compile(pattern, re.I)) for key, weight, pattern in SIGNALS]

SIGNAL_TEXT = {
    'code_ask': ('Asks for the code sent to your phone', 'Anyone asking for a code that came to you is trying to take over your WhatsApp, bank or e-Devlet account.'),
    'debt': ('Talks about a debt or a fine', 'Fake HGS, traffic fine and “you have a debt” messages push you to pay through a link. Check on e-Devlet instead.'),
    'secret': ('Asks for a password or code', 'Real banks and companies never ask for a password, card number or SMS code in a message.'),
    'payment': ('Asks you to pay', 'A small “fee” or a money transfer is how most of these messages turn into theft.'),
    'account': ('Says your account is blocked', 'Fake “your account is suspended” warnings push you to act before you think.'),
    'prize': ('Promises a prize', 'You can’t win a draw you never entered.'),
    'parcel': ('Talks about a parcel', 'Fake delivery notices are the most common scam text in Türkiye.'),
    'refund': ('Promises a refund', 'Fake e-Devlet, tax and insurance refunds are a common lure.'),
    'urgent': ('Puts you under time pressure', '“Today only” and “or your account will be closed” are pressure tactics.'),
    'update_info': ('Asks you to update or confirm your details',
                    'Real companies don’t ask you to update your details through a message. Open their app or site yourself.'),
    'call': ('Asks you to call a number', 'Scammers often skip links and ask you to call, then talk you into a code or a transfer.'),
    'click': ('Pushes you to tap a link', 'The message is built around getting you to open the link.'),
    'romance': ('A stranger’s friendly or romantic lure', 'Messages from strangers who want to meet or show you photos are a common way into blackmail and dating scams.'),
    'voice': ('Pretends to bring a voice message', 'Real chat apps don’t send voice messages by email or SMS; the button leads somewhere else.'),
    'location': ('Pretends someone shared a location', 'Fake “someone near you” alerts are used to get you to tap a link.'),
    'hidden_cta': ('A button hides where it goes', 'The button’s address isn’t visible in a screenshot, so it couldn’t be checked.'),
    'spam_mark': ('Your mail app filed it as spam', 'Your email provider already put this message in the spam folder.'),
    'job_offer': ('Promises easy money', 'Easy jobs from home and “guaranteed” investments are how many scams start; they end with a fee, your ID or your account.'),
    'id_request': ('Asks for a photo of your ID', 'Your ID photo lets scammers open accounts and take loans in your name. Never send it in a chat.'),
    'new_number': ('Says it is someone’s new number', 'Scammers pretend to be a friend, relative or colleague with a new number, then ask for money. Call the old number to check.'),
    'bank': ('Mentions a bank', 'Scam texts often borrow a bank’s name; your bank’s app shows its real messages.'),
}


WEIGHT = {key: weight for key, weight, _ in SIGNALS} | {'auth_fail': 2, 'sender_fake': 4, 'sender_lookalike': 2, 'random_subdomains': 2,
                                                         'premium_number': 2, 'odd_number': 1, 'sender_freemail': 2}
SIGNAL_TEXT['sender_freemail'] = ('A company writing from a free email address',
                                  'It claims to be a known company but comes from a free mailbox (Gmail, Hotmail and the like). Real companies send from their own domain.')
SIGNAL_TEXT['premium_number'] = ('Asks you to call a premium-rate number', 'Calls to 0900 numbers cost a lot per minute: the call itself is the scam.')
SIGNAL_TEXT['odd_number'] = ('A company that wants you to call an odd number',
                             'It claims to be a bank or a company but gives a mobile or foreign number. Use the number on the official site.')
SIGNAL_TEXT['sender_fake'] = ('The sender pretends to be a known company',
                              'The name shows a known company, but the email comes from an unrelated address. Real companies send from their own domain.')
SIGNAL_TEXT['sender_lookalike'] = ('The sender’s address only looks like the company’s',
                                   'The address contains the company’s name but is not one of its real domains.')
SIGNAL_TEXT['random_subdomains'] = ('Its links use random addresses on one site',
                                    'Each link goes to a different random address on the same site, a trick to slip past blocklists.')
SIGNAL_TEXT['auth_fail'] = ('The sender’s address failed its checks',
                            'As recorded in the email file, the receiving mail server could not confirm that it really came from the address it shows.')

# The app around a message in a screenshot: mail and chat buttons, menus and banners. Dropped from what is shown
# and sent for review (the signs are read before, so a spam folder still counts).
_CHROME = re.compile(r'kal[ıi]c[ıi] ?olarak ?sil|spam ?de[ğg]il|yan[ıi]tla|y[öo]nlendir|ileti ?dizisinden|iletinin .* anlaşılıyor|diline ?çevir|'
                     r'not ?spam|report spam|translate to|show original|\bin:? ?spam\b|\breply\b|\bforward\b|\barchive\b|'
                     r'arşivle|غير مرغوب|ترجم', re.I)


def tidy(text):
    """The message without the app around it: short lines of app buttons and lines of stray symbols are dropped."""
    kept = []
    for line in text.splitlines():
        letters = sum(c.isalpha() for c in line)
        if letters < 3 or letters < 0.55 * sum(not c.isspace() for c in line):
            continue  # stray icons read as symbols and single letters
        if len(line) <= 90 and _CHROME.search(line):
            continue
        kept.append(line)
    return '\n'.join(kept) or text

# "Kodunuz 482913, kimseyle paylaşmayın": the real code messages say never to share it.
_DONT_SHARE = re.compile(r'kimseyle paylaşma|paylaşmayın|paylasmayin|paylaşmayınız|kimseye (?:vermeyin|söylemeyin)|'
                         r'(?:do not|don\'t|never) share|لا تشارك|لا تعطي', re.I)


def find_signals(text):
    # Read as one line: a screenshot's text is cut wherever the bubble wraps, so "لا" and "تشارك" can land on two lines.
    text = re.sub(r'\s+', ' ', text or '')
    found = [key for key, _, pattern in _SIGNAL_RE if pattern.search(text)]
    if 'secret' in found and 'code_ask' not in found and _DONT_SHARE.search(text):
        found = [k for k in found if k != 'secret'] + ['code_notice']  # a real code message, not a request
    return found


def is_code_notice(signals):
    return 'code_notice' in signals


# ------------------------------------------------------------------ 3. links against threat lists

# URL tricks too common in real addresses to count against a link on their own: "login", "account" or "update" in a
# path, and any hyphenated word ("gift-claim.") read as a random name.
WEAK_TRICKS = {'Suspicious keywords', 'Long random subdomain'}
MISSING = 'this site does not exist'


def check_link(link, analyzer, dns=None):
    """{'link', 'shown', 'state': bad|warn|ok|na, 'notes': [...]}: lists and URL tricks only; the link is never visited.
    `dns(host)` ('found' / 'not_found' / 'unknown') says whether the site's name exists at all."""
    url = as_url(link)
    host = (urlparse(url).hostname or '').lower()
    notes, state = [], 'ok'
    if host in SHORTENERS:
        notes.append('short link: the real address is hidden')
        state = 'warn'
    try:
        tricks = [str(i) for i in analyzer.check_phishing_indicators(url).get('issues') or [] if str(i) not in WEAK_TRICKS]
        if tricks:
            notes += [t for t in tricks if 'shortener' not in t.lower() or not notes][:2]
            state = 'warn'
    except Exception:
        pass
    answered = False
    try:
        osint = analyzer.check_osint_sources(url)
        web_risk = osint.get('web_risk') or {}
        usom = osint.get('usom') or {}
        if osint.get('urlhaus') or web_risk.get('status') == 'matched' or usom.get('status') == 'matched' or osint.get('osint_risk_score', 0) >= 30:
            notes.insert(0, 'listed as dangerous by a threat list')
            state = 'bad'
        answered = (web_risk.get('status') in ('matched', 'not_found') or osint.get('urlhaus_status') in ('matched', 'not_found')
                    or usom.get('status') in ('matched', 'not_found'))
    except Exception:
        pass
    if state == 'ok' and is_official(host):
        state = 'official'  # the real company's own address (a listed one is still 'bad' above)
    elif state == 'ok' and not answered:
        state = 'na'
    result = {'link': link, 'shown': defang(link), 'host': host, 'state': state, 'notes': notes[:3]}
    if state != 'bad' and dns is not None and host not in SHORTENERS:
        try:
            missing = dns(host) == 'not_found'  # DNS itself says the name doesn't exist; a slow lookup is not that
        except Exception:
            missing = False
        if missing:
            # Nothing can open there now: not "no threat found", which reads as safe.
            result.update(state='na', missing=True, notes=[MISSING] + notes[:2])
    return result


# ------------------------------------------------------------------ 4. the reviewer (services.message_ai)

FROM_AI = {'scam': 'danger', 'suspicious': 'caution', 'safe': 'safe', 'unsure': 'unknown'}


def ai_switched_on():
    from services.message_ai import ai_on
    return ai_on()


# ------------------------------------------------------------------ the verdict

# ------------------------------------------------------------------ what to check, and where

# Where to check the claim yourself: our own list, never an address from the message.
# (key, what the message is about, official address or None, how to check it there)
_EDEVLET = 'https://www.turkiye.gov.tr'
_PARCEL_HOW = 'Track it with the number from your order, on the company’s own site or app.'
_BANK_HOW = 'Open your bank’s own app, or call the number on the back of your card.'
VERIFY = (
    ('hgs', r'\bhgs\b|\bogs\b|geçiş ihlali|gecis ihlali|köprü (?:ve )?otoyol|ihlalli geçiş', 'HGS / OGS toll', _EDEVLET,
     'Log in to e-Devlet yourself and search for “İhlalli Geçiş” to see any real toll debt.'),
    ('fine', r'trafik cezas|traffic fine|مخالفة مرور', 'Traffic fine', _EDEVLET,
     'Log in to e-Devlet yourself and search for “Trafik Cezası” to see any real fine.'),
    ('court', r'\bicra\b|haciz|\buyap\b|mahkeme|savcılık|dava dosya', 'Court or enforcement case', _EDEVLET,
     'Log in to e-Devlet yourself and search for “UYAP” to see any real case. Courts don’t collect money by SMS.'),
    ('state', r'e-?devlet|vergi iade|\bsgk\b|\bgib\b|tazminat|tax refund', 'e-Devlet, tax or SGK', _EDEVLET,
     'Real notices and refunds appear inside e-Devlet. Type turkiye.gov.tr yourself and log in there.'),
    ('ptt', r'\bptt\b', 'PTT', 'https://gonderitakip.ptt.gov.tr', _PARCEL_HOW),
    ('yurtici', r'yurt ?içi kargo|yurtici kargo', 'Yurtiçi Kargo', 'https://www.yurticikargo.com', _PARCEL_HOW),
    ('aras', r'aras kargo', 'Aras Kargo', 'https://www.araskargo.com.tr', _PARCEL_HOW),
    ('mng', r'\bmng\b', 'MNG Kargo', 'https://www.mngkargo.com.tr', _PARCEL_HOW),
    ('surat', r'sürat kargo|surat kargo', 'Sürat Kargo', 'https://www.suratkargo.com.tr', _PARCEL_HOW),
    ('trendyol', r'trendyol', 'Trendyol', 'https://www.trendyol.com', 'Check the order in the Trendyol app or site, opened yourself.'),
    ('hepsiburada', r'hepsiburada', 'Hepsiburada', 'https://www.hepsiburada.com', 'Check the order in the Hepsiburada app or site, opened yourself.'),
    ('ziraat', r'ziraat', 'Ziraat Bankası', 'https://www.ziraatbank.com.tr', _BANK_HOW),
    ('garanti', r'garanti', 'Garanti BBVA', 'https://www.garantibbva.com.tr', _BANK_HOW),
    ('akbank', r'akbank', 'Akbank', 'https://www.akbank.com', _BANK_HOW),
    ('yapikredi', r'yapı ?kredi|yapi ?kredi', 'Yapı Kredi', 'https://www.yapikredi.com.tr', _BANK_HOW),
    ('isbank', r'iş ?bankası|is ?bankasi|isbank', 'İş Bankası', 'https://www.isbank.com.tr', _BANK_HOW),
    ('halkbank', r'halkbank|halk bankası', 'Halkbank', 'https://www.halkbank.com.tr', _BANK_HOW),
    ('vakifbank', r'vakıfbank|vakifbank', 'VakıfBank', 'https://www.vakifbank.com.tr', _BANK_HOW),
    ('qnb', r'\bqnb\b', 'QNB', 'https://www.qnb.com.tr', _BANK_HOW),
    ('enpara', r'enpara', 'Enpara', 'https://www.enpara.com', _BANK_HOW),
    ('papara', r'papara', 'Papara', 'https://www.papara.com', _BANK_HOW),
    ('parcel', r'kargo|paket|teslimat|gönderi|parcel|delivery|package|شحنة|طرد', 'A parcel', None,
     'Look up the order in the app or site where you bought it: the real tracking number is there.'),
    ('bank', r'\bbanka\b|\bbank\b|بنك|مصرف', 'Your bank', None, _BANK_HOW),
)
_VERIFY_RE = [(key, re.compile(pattern, re.I), name, url, how) for key, pattern, name, url, how in VERIFY]
COURIER_OR_SHOP = {'ptt', 'yurtici', 'aras', 'mng', 'surat', 'trendyol', 'hepsiburada'}
BANKS = {key for key, _, _, _, how in VERIFY if how == _BANK_HOW and key != 'bank'}


def where_to_check(text, limit=2):
    """[{key, name, url, how}]: the official place to check what the message claims, from our own list."""
    found = []
    for key, pattern, name, url, how in _VERIFY_RE:
        if not pattern.search(text):
            continue
        if key == 'parcel' and any(f['key'] in COURIER_OR_SHOP for f in found):
            continue  # a named company already covers "a parcel"
        if key == 'bank' and any(f['key'] in BANKS for f in found):
            continue
        if url and not is_official(urlparse(url).hostname):
            continue  # never show an address that is not on our official list
        found.append({'key': key, 'name': name, 'url': url, 'how': how})
        if len(found) >= limit:
            break
    return found


# What the message wants the reader to do; a scam without a link is still a request.
ASKS = (
    ('code_ask', 'Send a code that came to your phone'),
    ('id_request', 'Send a photo of your ID'),
    ('secret', 'Give a password, code or card details'),
    ('payment', 'Send money or pay a fee'),
    ('update_info', 'Give personal details'),
    ('call', 'Call a number'),
    ('click', 'Tap a link'),
)


def what_it_asks(signals, links):
    asks = [text for key, text in ASKS if key in signals]
    if links and 'Tap a link' not in asks:
        asks.append('Tap a link')
    return asks


RANK = {'unknown': 0, 'safe': 1, 'caution': 2, 'danger': 3}
BY_RANK = {rank: tone for tone, rank in RANK.items()}
FROM_AI = {'scam': 'danger', 'suspicious': 'caution', 'safe': 'safe', 'unsure': 'unknown'}
VERDICTS = {
    'danger': ('SCAM', 'This message looks like a scam',
               'It shows clear signs of fraud. Don’t tap its links, don’t reply and don’t send money or codes.'),
    'caution': ('SUSPICIOUS', 'Be careful with this message', 'It has signs scam messages use. Check it another way before you act.'),
    'safe': ('NO SIGNS FOUND', 'No scam signs found', 'We found no risky link and no request for money or codes. Stay alert anyway.'),
    'unknown': ('NOT SURE', 'We couldn’t decide', 'There isn’t enough in the message to tell. When in doubt, don’t tap links.'),
}
# Always our own fixed advice: an AI never writes what the reader is told to do.
ACTIONS = {
    'danger': ['Don’t tap the links and don’t reply.', 'Never share a password, card number or SMS code.',
               'Block the sender, delete the message and report it to your operator or siberguvenlik.gov.tr.'],
    'caution': ['Don’t tap the links yet.', 'Check with the company through its official app or phone number, not through the message.',
                'Never share a password, card number or SMS code.'],
    'safe': ['If something feels wrong, check with the sender another way.'],
    'unknown': ['Don’t tap links you weren’t expecting.', 'Check with the company through its official app or phone number.'],
}
CODE_NOTICE_ACTIONS = ['Use the code only on the app or site where you asked for it.',
                       'Never give this code to anyone, even someone who says they are from the bank, the police or WhatsApp.']
# Shared to warn family and friends: general advice, never the message, its links or the sender.
SHARE = {
    'danger': 'Warning: scam messages are going around (fake parcel fees, blocked accounts, debts, prizes). Don’t tap links in '
              'unexpected messages and never share a code or card number. Check messages free at https://myscanners.com',
    'caution': 'Be careful with unexpected messages about parcels, payments or your accounts. Check with the company through its '
               'official app, never through the link. Check messages free at https://myscanners.com',
}
LURES = ('parcel', 'debt', 'refund', 'prize', 'account', 'romance', 'voice', 'location', 'job_offer', 'new_number')
PUSHES = ('payment', 'urgent', 'click', 'secret', 'hidden_cta', 'update_info')


def rule_tone(signals, links, found=None):
    """The rules' verdict. `found` is how many links the message had (only MAX_LINKS are looked up)."""
    found = len(links) if found is None else found
    if any(l['state'] == 'bad' for l in links):
        return 'danger'
    risky = [l for l in links if l['state'] != 'official']
    score = sum(WEIGHT.get(key, 0) for key in signals)
    if risky:
        score += 1 + sum(1 for l in risky if l['state'] == 'warn')
        # The classic: a parcel / debt / refund / prize story + a link + a push to pay, hurry or tap.
        if any(k in signals for k in LURES) and any(k in signals for k in PUSHES):
            return 'danger'
    if score >= 4:
        return 'danger'
    if score >= 2:
        return 'caution'
    complete = found <= MAX_LINKS and all(l['state'] in ('ok', 'official') for l in links)
    if not complete:
        return 'unknown'  # "no signs" only when every link was really looked up
    calm = is_code_notice(signals) or (links and all(l['state'] == 'official' for l in links))
    if score == 0 or (score == 1 and calm):
        return 'safe'
    return 'unknown'


# Proof that doesn't rest on reading words: a link that hides or imitates, a sender that lies about who it is, the
# receiving server's failed checks, a premium-rate number, or someone asking for the code sent to your phone.
HARD = {'sender_fake', 'sender_lookalike', 'sender_freemail', 'auth_fail', 'premium_number', 'random_subdomains', 'code_ask'}


def hard_evidence(signals, links):
    return any(l['state'] in ('bad', 'warn') for l in links) or bool(HARD & set(signals))


# The message asks the reader to do something: pay, hand over a password, a code or an ID, call, tap, hurry. A message that
# only talks about parcels and prizes (a warning about scams, news) asks for nothing.
ASKS_SIGNALS = {'payment', 'secret', 'code_ask', 'id_request', 'call', 'click', 'urgent', 'hidden_cta', 'update_info'}
# Asks that the review can't wave away: money, a password or card, a code, an ID.
GIVES = {'payment', 'secret', 'code_ask', 'id_request'}


def words_only(signals, links, found, opinion):
    """No review, no proof and no request: only words a scam might use (a parcel, a prize), as a warning about scams
    uses them too. Our rules can't tell those apart, so they say so."""
    return (not opinion and not hard_evidence(signals, links) and not ASKS_SIGNALS & set(signals)
            and rule_tone(signals, links, found) in ('danger', 'caution'))


def decide(signals, links, found, opinion):
    """The verdict. The reviewer decides when it answered; hard evidence keeps it honest, so it can overrule our
    word-matching rules (a page that explains scams, a real code message) but never a dangerous link."""
    if any(l['state'] == 'bad' for l in links):
        return 'danger'  # a threat list or our link scan: whatever the message or the reviewer says
    if not opinion:
        # Without the review, words alone never make a message a scam: "can't tell" until something proves it.
        return 'unknown' if words_only(signals, links, found, opinion) else rule_tone(signals, links, found)
    tone = FROM_AI[opinion['verdict']]
    if not opinion['is_message']:
        return 'unknown'
    floor = 'unknown'
    if hard_evidence(signals, links) or GIVES & set(signals):
        # a short or look-alike link, a lying sender, a request for money, a password, a code or an ID: when the reviewer
        # disagrees with those, the reader is still told to be careful. Words it read in context ("parcel", "prize" in a
        # warning about scams) are its call.
        floor = 'caution'
    if RANK[floor] > RANK[tone]:
        tone = floor
    incomplete = found > MAX_LINKS or any(l['state'] in ('na', 'scanning') for l in links)
    if tone == 'safe' and (opinion['hidden_link'] or 'hidden_cta' in signals or incomplete):
        tone = 'unknown'  # "no signs" only when every link could be looked at
    if tone == 'safe' and opinion['spam_folder']:
        tone = 'caution'
    return tone


# A full scan's verdict (services.url_assessment) as a link state.
FULL_SCAN = {'malicious': 'bad', 'high_risk': 'bad', 'suspicious': 'warn', 'harmless': 'ok'}
PENDING = ('queued', 'running')


def merge_scan(link, status, verdict):
    """Fold the full scan of a link (isolated browser, saved report) into its quick lookup. The worse one wins."""
    if link.get('missing') and link['state'] != 'bad':
        if FULL_SCAN.get(verdict) == 'bad' and status not in PENDING and status != 'error':
            link['scan_verdict'], link['state'] = verdict, 'bad'
        return link  # a site that doesn't exist stays "doesn't exist", never "no threat found"
    if status in PENDING:
        if link['state'] != 'bad':
            link['state'] = 'scanning'
        return link
    full = FULL_SCAN.get(verdict) if status != 'error' else None
    if full:
        link['scan_verdict'] = verdict
    if link['state'] == 'bad' or full == 'bad':
        link['state'] = 'bad'
    elif full == 'warn':
        link['state'] = 'warn'
    elif full == 'ok':
        link['state'] = 'official' if link['state'] == 'official' else 'ok'
    elif link['state'] == 'scanning':
        link['state'] = 'na'
    return link


def assess(text, language='en', analyzer=None, ai=None, image=None, email=None, previous=None):
    """The whole check. `analyzer` and `ai` are replaced in tests; neither ever visits a link."""
    return build(prepare(text, language, analyzer, ai, image, email, previous))


def summary_of(result):
    """What a finished check passes on to the next one about the same message (its original email): no text."""
    plain = result.get('plain') or {}
    return {'tone': plain.get('tone'), 'summary': plain.get('ai_summary') or plain.get('headline'),
            'reasons': [r for r in plain.get('reasons') or [] if isinstance(r, dict)][:6]}


# Companies whose names scam emails borrow, and the domains they really send from.
SENDER_BRANDS = {
    'whatsapp': ('whatsapp.com', 'whatsapp.net', 'facebookmail.com'), 'instagram': ('instagram.com', 'facebookmail.com'),
    'facebook': ('facebook.com', 'facebookmail.com'), 'google': ('google.com', 'youtube.com'), 'apple': ('apple.com', 'icloud.com'),
    'microsoft': ('microsoft.com', 'outlook.com', 'live.com', 'office.com'), 'paypal': ('paypal.com', 'paypal.com.tr'),
    'netflix': ('netflix.com',), 'amazon': ('amazon.com', 'amazon.com.tr', 'amazon.de'), 'ptt': ('ptt.gov.tr', 'ptt.com.tr'),
    'edevlet': ('turkiye.gov.tr',), 'trendyol': ('trendyol.com', 'trendyolmail.com'), 'hepsiburada': ('hepsiburada.com',),
    'yurticikargo': ('yurticikargo.com',), 'araskargo': ('araskargo.com.tr',), 'mngkargo': ('mngkargo.com.tr',),
    'ziraat': ('ziraatbank.com.tr',), 'garantibbva': ('garantibbva.com.tr',), 'akbank': ('akbank.com',),
    'yapikredi': ('yapikredi.com.tr',), 'isbankasi': ('isbank.com.tr',), 'halkbank': ('halkbank.com.tr',),
    'vakifbank': ('vakifbank.com.tr',), 'enpara': ('enpara.com',), 'papara': ('papara.com',), 'turkcell': ('turkcell.com.tr',),
    'vodafone': ('vodafone.com.tr', 'vodafone.com'), 'turktelekom': ('turktelekom.com.tr',),
}
_SQUASH = str.maketrans('ıİçÇşŞğĞöÖüÜ', 'iicCsSgGoOuU')


def sender_check(name, domain):
    """'sender_fake' when an email's display name borrows a company's name ("🟢 Whats App") but comes from an unrelated
    domain, 'sender_lookalike' when the domain merely contains the name, None otherwise."""
    squashed = re.sub(r'[^a-z]', '', (name or '').translate(_SQUASH).lower())
    domain = (domain or '').lower().rstrip('.')
    if not squashed or not domain:
        return None
    for brand, real in SENDER_BRANDS.items():
        if brand == 'ptt':
            named = re.search(r'(?<![a-z])ptt(?![a-z])', (name or '').lower()) is not None
        else:
            named = brand in squashed
        if not named:
            continue
        if any(domain == d or domain.endswith('.' + d) for d in real):
            return None
        return 'sender_lookalike' if brand in re.sub(r'[^a-z]', '', domain) else 'sender_fake'
    return None


_SECOND_LEVEL = {'com.tr', 'gov.tr', 'org.tr', 'net.tr', 'edu.tr', 'gen.tr', 'bel.tr', 'co.uk', 'org.uk', 'com.au', 'co.jp', 'com.br'}


def site_of(link):
    """The registrable site of a link (a.b.piluflua.biz -> piluflua.biz), to check one link per site."""
    host = (urlparse(as_url(link)).hostname or '').lower().rstrip('.')
    parts = host.split('.')
    if len(parts) >= 3 and '.'.join(parts[-2:]) in _SECOND_LEVEL:
        return '.'.join(parts[-3:])
    return '.'.join(parts[-2:]) if len(parts) >= 2 else host


def by_site(found):
    """[(the first link of each site, how many links that site has, how many different addresses)], in order."""
    groups = {}
    for link in found:
        groups.setdefault(site_of(link) or link, []).append(link)
    return [(links[0], len(links), len({(urlparse(as_url(l)).hostname or '').lower() for l in links})) for links in groups.values()]


def short(shown, limit=60):
    return shown if len(shown) <= limit else shown[:limit - 1] + '…'


_LINKISH = re.compile(r'^(?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:[/?#]\S*)?$', re.I)


def _host(link):
    return (urlparse(as_url(link)).hostname or '').lower().removeprefix('www.')


def _lookups(found, analyzer):
    own = None
    dns = getattr(analyzer, 'host_dns_status', None)  # tests pass their own; never a real lookup there
    if found and analyzer is None:
        import time
        from services.url_analyzer import URLDeepAnalyzer, host_dns_status
        analyzer = own = URLDeepAnalyzer()
        dns = getattr(analyzer, 'host_dns_status', None) or host_dns_status
        if hasattr(analyzer.session, 'set_deadline'):
            analyzer.session.set_deadline(time.monotonic() + 30)  # the whole lookup, all links together
    try:
        return [check_link(link, analyzer, dns) for link in found]
    finally:
        if own is not None:
            own.session.close()


# Free mailboxes: a person may write from one, a company never does.
FREE_MAIL = {'gmail.com', 'googlemail.com', 'hotmail.com', 'hotmail.com.tr', 'outlook.com', 'outlook.com.tr', 'live.com',
             'msn.com', 'yahoo.com', 'yahoo.com.tr', 'yandex.com', 'yandex.com.tr', 'yandex.ru', 'mail.ru', 'icloud.com',
             'me.com', 'aol.com', 'gmx.com', 'gmx.de', 'proton.me', 'protonmail.com', 'zoho.com', 'mynet.com'}
_ADDRESS = re.compile(r'\b[\w.+-]+@((?:[\w-]+\.)+[a-z]{2,})\b', re.I)


def seen_sender_domain(text):
    """The domain of the first email address in a screenshot: in a mail app that is the sender, shown above the
    reader's own. Only the part after @ is kept, and it never leaves our server."""
    match = _ADDRESS.search(re.sub(r'-\s*\n\s*', '-', text or ''))  # "destek@musteri-" / "hizmet.com" on two lines
    return match.group(1).lower().rstrip('.') if match else None


def _letters_only(value):
    return re.sub(r'[\W_]', '', (value or '').translate(_SQUASH).lower())


_ARABIC_LETTER = re.compile(r'[\u0600-\u06ff]')
_LATIN_LETTER = re.compile(r'[A-Za-z]')


def named_in(name, text):
    """Whether a sender name is really written in the message ("OTO PARK" in "OTOPARK"): the reviewer may not invent one.
    Text read from an Arabic screenshot holds stray Latin letters ("منك أبداً" read as "clio"): there a Latin name in
    lower case only is that noise, not a sender (real ones are written "PTT", "Getir", "WhatsApp")."""
    squashed = _letters_only(name)
    if len(squashed) < 2 or squashed not in _letters_only(text):
        return False
    arabic = len(_ARABIC_LETTER.findall(text or '')) > len(_LATIN_LETTER.findall(text or ''))
    latin_name = bool(_LATIN_LETTER.search(name or '')) and not _ARABIC_LETTER.search(name or '')
    if arabic and latin_name:
        written = re.findall(re.escape((name or '').strip()), text or '', re.I)
        return any(any(c.isupper() or c.isdigit() for c in w) for w in written)
    return True


def drop_invented_sender(opinion, text):
    """Forget a sender the reviewer named but the message doesn't, with the sentences that repeat it."""
    name = opinion.get('claimed_sender') if opinion else None
    if not name or named_in(name, text):
        return opinion
    opinion['claimed_sender'] = None
    said = re.compile(re.escape(name), re.I)
    if said.search(opinion.get('summary') or ''):
        opinion['summary'] = ''
    opinion['reasons'] = [r for r in opinion.get('reasons') or [] if not said.search(r)]
    return opinion


def prepare(text, language='en', analyzer=None, ai=None, image=None, email=None, previous=None, qr=()):
    """Read the message: masking, signs, quick link lookups and the reviewer's answer. Returns the state build()
    needs; it holds only the masked text, never the original or the image. `qr` is what QR codes in the picture
    hold (already added to the text), so their links can be marked."""
    from services import message_ai
    text = (text or '').strip()[:MAX_TEXT]
    sender_domain = None if email else seen_sender_domain(text)
    # From the original: masking must not change an address that gets checked. One link per site is looked up.
    sites = by_site(find_links(text, limit=30))
    found = [first for first, _, _ in sites]
    numbers = phone_numbers(text)
    masked, masked_counts = redact(text)
    signals = find_signals(masked)
    if any(n['kind'] == 'premium' for n in numbers):
        signals.append('premium_number')
    if numbers and any(n['kind'] in ('abroad', 'mobile') for n in numbers) and set(signals) & {'bank', 'account', 'parcel', 'debt'}:
        signals.append('odd_number')  # a "bank" or "courier" that wants you to call a mobile or foreign number
    # Before tidying: a price line ("1.299,90 TL") is mostly digits and would be dropped.
    shop_page = not email and bool(_SHOP.search(masked) or (_PRICE.search(masked) and _SHOP_WORDS.search(masked)))
    masked = tidy(masked)
    auth = (email or {}).get('auth') or {}
    if any(auth.get(k) in ('fail', 'softfail', 'permerror') for k in ('spf', 'dkim', 'dmarc')):
        signals.append('auth_fail')
    if email:
        signals = [k for k in signals if k != 'hidden_cta']  # the original email shows where its buttons go
        sender = sender_check(email.get('sender_name'), email.get('sender_domain'))
        if sender:
            signals.append(sender)
    if any(addresses >= 3 for _, _, addresses in sites):
        signals.append('random_subdomains')
    links = _lookups(found[:6], analyzer)
    for link, (_, count, _) in zip(links, sites):
        if count > 1:
            link['same_site'] = count - 1
    opinion = None
    if ai is not False:
        ask = None if ai is None else (lambda system, body, picture: ai(system, [{'role': 'user', 'text': body}]))
        evidence = message_ai.facts(signals, links, masked_counts)
        if email:
            evidence['original_email'] = {'sender_name': email.get('sender_name'), 'sender_domain': email.get('sender_domain'),
                                          'sender_checks': auth, 'attachments_not_opened': email.get('attachments', 0),
                                          'links_are_the_real_addresses_behind_its_buttons': True}
        if previous:
            evidence['screenshot_check_of_the_same_message'] = {'verdict': previous.get('tone'), 'summary': previous.get('summary')}
        opinion = message_ai.review(masked, evidence, language, image=image, ask=ask)
    if opinion and email:
        opinion['hidden_link'] = False  # the original email's links are the real ones
    if opinion:  # a name the reviewer guessed, translated ("government") or took from misread letters ("clio")
        drop_invented_sender(opinion, text + '\n' + ((email or {}).get('sender_name') or ''))
    if opinion and sender_domain and opinion['claimed_sender'] and opinion['is_message']:
        # The address in the screenshot against the company the message claims to be: same check as an email file.
        claim = sender_check(opinion['claimed_sender'], sender_domain)
        if claim:
            signals.append(claim)
        elif sender_domain in FREE_MAIL and known_sender(opinion):
            signals.append('sender_freemail')
    if opinion:
        # A link on a threat list is kept whatever the reviewer says. Otherwise a web page or an app screen has no
        # message links, and an address the reviewer names as not part of the message (the browser's address bar,
        # the app's menus) is dropped. Leaving a link out is not enough to drop it.
        ignored = {_host(l) for l in opinion['ignored_links']} - {''}
        keep = lambda l: l['state'] == 'bad' or (opinion['is_message'] and _host(l['link']) not in ignored)  # noqa: E731
        links = [l for l in links if keep(l)]
        found = [f for f in found if any(l['link'] == f for l in links)] + [f for f in found[MAX_LINKS:] if opinion['is_message']
                                                                            and _host(f) not in ignored]
        if opinion['is_message']:  # addresses the text recognition missed
            seen = {_host(f) for f in found}
            extra = [l for l in opinion['visible_links'] if _LINKISH.match(l) and _host(l) not in seen and _host(l) not in ignored]
            found += extra
            links += _lookups(extra[:max(0, MAX_LINKS - len(links))], analyzer)
    qr = [str(c).lower() for c in qr or () if c]
    for link in links:
        if any(link['link'].lower() in code for code in qr):
            link['from_qr'] = True
    return {'lang': language, 'masked': masked, 'masked_counts': masked_counts, 'signals': signals,
            'found': len(found), 'links': links[:MAX_LINKS], 'opinion': opinion, 'sender_domain': sender_domain, 'shop_page': shop_page,
            'email': {'sender_name': email.get('sender_name'), 'sender_domain': email.get('sender_domain'), 'sender_checks': auth,
                      'attachments_not_opened': email.get('attachments', 0)} if email else None,
            'previous': previous or None, 'numbers': numbers,
            'reviewer': opinion is not None or (ai is not False and message_ai.ai_on())}


def refresh_review(state, ai=None):
    """After the full link scans: ask the reviewer again (text only, never the image) when a scan found danger or
    warning signs, so its summary agrees with the evidence. Keeps the first answer when this one fails."""
    from services import message_ai
    if state.get('private') or not state.get('opinion') or not any(l.get('scan_verdict') in FULL_SCAN and FULL_SCAN[l['scan_verdict']] in ('bad', 'warn')
                                            for l in state['links']):
        return state
    ask = None if ai is None else (lambda system, body, picture: ai(system, [{'role': 'user', 'text': body}]))
    evidence = message_ai.facts(state['signals'], state['links'], state['masked_counts'])
    if state.get('email'):
        evidence['original_email'] = state['email']
    again = message_ai.review(state['masked'], evidence, state['lang'], ask=ask)
    if again and again['is_message']:
        drop_invented_sender(again, state['masked'] + '\n' + ((state.get('email') or {}).get('sender_name') or ''))
        again['visible_links'], again['hidden_link'] = state['opinion']['visible_links'], state['opinion']['hidden_link']
        again['spam_folder'] = state['opinion']['spam_folder']
        state['opinion'] = again
    return state


# "What do I do now?", by what the message pretends to be. Fixed text: an AI never writes the advice.
PLAYBOOK = (
    ('code', ('code_ask', 'secret', 'code_notice'), ('code', 'password', 'code_theft'),
     'Never share the code with anyone, even someone who says they work for the bank, the police or WhatsApp.'),
    ('friend', ('new_number',), (), 'Call the person on their old number, or ask something only they would know, before sending any money.'),
    ('bank', ('bank',), ('bank',),
     'Don’t call the number in the message. Open your bank’s own app, or call the number on the back of your card.'),
    ('account', ('account', 'update_info'), ('account_block',),
     'Don’t use the button or link in the message. Open the app, or type the site’s address yourself, and check your account there.'),
    ('courier', ('parcel',), ('parcel', 'shopping'),
     'Don’t pay any delivery fee from the message. Open the courier’s own site or app yourself and enter your tracking number.'),
    ('state', ('debt', 'refund'), ('government', 'debt_fine', 'refund'),
     'Check real debts, fines and refunds on e-Devlet yourself: type turkiye.gov.tr, don’t use the link.'),
    ('job', ('job_offer', 'id_request'), ('job', 'investment'),
     'Don’t send your ID, your IBAN or any “starting fee”. Real jobs and investments don’t ask for them in a chat.'),
    ('romance', ('romance', 'voice', 'location'), ('romance',),
     'Don’t tap the button or send photos. If someone threatens you, don’t pay: keep the messages and report it.'),
)


def playbook(tone, signals, opinion):
    """Fixed advice for a risky message: what fits its kind first, then the general steps."""
    lures = set((opinion or {}).get('lures') or []) | set((opinion or {}).get('asks_for') or [])
    fitting = [text for _, keys, kinds, text in PLAYBOOK if set(keys) & set(signals) or set(kinds) & lures][:2]
    if tone == 'danger':
        return fitting + ['Don’t tap the links and don’t reply.',
                          'Block the sender, delete the message and report it to your operator or siberguvenlik.gov.tr.']
    return ['Don’t tap the links yet.'] + (fitting or ['Check with the company through its official app or phone number, not through the message.'])


# How much each reason weighs. Strong: proof on its own. A sign: common in scams. To check: we couldn't confirm.
STRONG = {'A link is on a threat list', 'Our link scan found a dangerous link'} | {
    SIGNAL_TEXT[k][0] for k in ('sender_fake', 'code_ask', 'secret', 'id_request')}


def strength(item):
    if item['tone'] == 'bad' and item['title'] in STRONG:
        return 'strong'
    if item['tone'] in ('bad', 'warn'):
        return 'sign'
    return 'check' if item['tone'] == 'na' else None


def confidence(tone, reasons, opinion, links, found, not_message):
    """high / medium / low: how sure the verdict is, from the kind of evidence behind it (not a probability)."""
    strong = any(r.get('strength') == 'strong' for r in reasons)
    if not_message or tone == 'unknown':
        return 'low'
    if tone == 'danger':
        return 'high' if strong else 'medium'
    if tone == 'safe':
        complete = found <= MAX_LINKS and all(l['state'] in ('ok', 'official') for l in links)
        return 'high' if opinion and opinion['verdict'] == 'safe' and complete else 'medium'
    return 'medium'


CANT_TELL = ('CAN’T TELL', 'We can’t tell without the smart review',
             'It uses words scam messages use too, but without the smart review we can’t tell whether it asks you for anything.')
CANT_TELL_ACTIONS = ['Check it again with the smart review for a clearer answer.', 'Don’t tap links you weren’t expecting.',
                     'Check with the company through its official app or phone number, not through the message.']
# What was checked and how, under the headline (in place of a link's address).
CHECKED_AS = {
    'en': {'image': 'Screenshot', 'email': 'Email', 'text': 'Text', 0: 'no links', 1: '1 link', 'n': '{n} links',
           'review': 'smart review', 'private': 'private check', 'rules': 'our checks only'},
    'tr': {'image': 'Ekran görüntüsü', 'email': 'E-posta', 'text': 'Metin', 0: 'bağlantı yok', 1: '1 bağlantı', 'n': '{n} bağlantı',
           'review': 'akıllı inceleme', 'private': 'gizli kontrol', 'rules': 'yalnızca kontrollerimiz'},
    'ar': {'image': 'لقطة شاشة', 'email': 'بريد إلكتروني', 'text': 'نص', 0: 'بلا روابط', 1: 'رابط واحد', 2: 'رابطان',
           'n': '{n} روابط', 'many': '{n} رابطًا', 'review': 'مراجعة ذكية', 'private': 'فحص خاص', 'rules': 'فحوصنا فقط'},
}
_NAMED = {key for key, *_ in VERIFY} - {'hgs', 'fine', 'court', 'state', 'parcel', 'bank'}


def checked_as(state, found, opinion):
    """('Screenshot · 1 link', ' · smart review') in the reader's language."""
    words = CHECKED_AS.get(state.get('lang'), CHECKED_AS['en'])
    source = words['email'] if state.get('email') else words['image'] if state.get('shown_text') else words['text']
    count = words[found] if found in words else words['many' if 'many' in words and found > 10 else 'n'].format(n=found)
    mode = words['private'] if state.get('private') else words['review'] if opinion else words['rules']
    return f'{source} · {count}', f' · {mode}'


def known_sender(opinion):
    """The company the message claims to come from, when it is one we know (never a person's name)."""
    name = (opinion or {}).get('claimed_sender') or ''
    squashed = re.sub(r'[^a-z]', '', name.translate(_SQUASH).lower())
    if not squashed:
        return None
    known = any(brand in squashed for brand in SENDER_BRANDS) or any(key in squashed for key in _NAMED)
    return name[:60] if known else None


# A screenshot we could read only a few words of: never "no signs found", whatever the words say.
THIN = ('CAN’T TELL', 'We could read only a little of this screenshot',
        'Too little text came out of it to judge the message. Check what we read below, or send a sharper screenshot of just the message.')
THIN_ACTIONS = ['Check that the text we read is the whole message, and correct it if not.',
                'Or take a sharper screenshot of just the message and check it again.', 'Don’t tap links you weren’t expecting.']
THIN_LETTERS = 20  # letters in words (services.message_ocr.letters): fewer from a screenshot is too little to judge
NOT_MESSAGE = ('NO MESSAGE FOUND', 'We couldn’t find a message in this image',
               'It looks like a web page or an app screen, not a message someone sent you. Send a screenshot of the SMS, chat or email itself.')
# A shop's own page: fake shops look just like real ones, so a picture of one is never "no signs found".
SHOP_PAGE = ('A SHOP OR AN AD', 'This looks like a shop or an ad',
             'A screenshot can’t show whether a shop is real: fake shops look just like real ones. Check the shop’s web address with our link check before you pay.')
SHOP_ACTIONS = ['Check the shop’s web address with our link check before you pay.',
                'Pay by card or with buyer protection, never by bank transfer (IBAN) to a shop you don’t know.',
                'Look for the shop’s reviews on other sites, not only on its own page.']
_SHOP = re.compile(r'sepete (?:ekle|at)|add to (?:cart|basket|bag)|أضف (?:إلى|الى) (?:السلة|العربة|سلة)|إضافة إلى السلة', re.I)
# A price next to a shop's usual promises: a product page even when its "add to cart" button wasn't read.
_PRICE = re.compile(r'\d{1,3}(?:[.,]\d{3})*[.,]\d{2}\s?(?:TL|₺)|₺\s?\d', re.I)
_SHOP_WORDS = re.compile(r'ücretsiz kargo|kargo bedava|free (?:shipping|delivery)|\d+ gün (?:içinde )?iade|\bbeden\b|stokta|'
                         r'satıcı:|شحن مجاني|إرجاع (?:مجاني|خلال)', re.I)
QR_ACTION = 'Don’t pay through a QR code on a sign or in a message. Pay only in the official app, on a site you type yourself, or at the counter.'
SCREENSHOT_NOTE = 'read from the picture: check it matches'
QR_NOTE = 'from a QR code in the picture'
ASK_TEXT = {'code': 'Send a code that came to your phone', 'password': 'Give a password, code or card details',
            'card': 'Give a password, code or card details', 'money': 'Send money or pay a fee', 'call': 'Call a number',
            'click_link': 'Tap a link', 'personal_data': 'Give personal details', 'install_app': 'Install an app',
            'reply': 'Reply to the message'}


# What the payment reason says when the message gives an IBAN.
IBAN_TEXT = ('Asks you to send money to a bank account (IBAN)',
             'Real prizes, refunds and deliveries never ask you to pay first, and money sent by IBAN is very hard to get back.')
# Link notes the app already translates itself; every other note is sent in the reader's language.
APP_NOTES = {'listed as dangerous by a threat list', 'short link: the real address is hidden'}


def matched_words(text, keys, limit=3):
    """«kargo», «ödül»: the words that matched, as the message wrote them, so the reader sees which ones."""
    flat = re.sub(r'\s+', ' ', text or '')
    words = []
    for key, _, pattern in _SIGNAL_RE:
        match = pattern.search(flat) if key in keys else None
        word = match.group(0).strip()[:30] if match else ''
        if word and word.lower() not in (w.lower() for w in words):
            words.append(word)
    return ', '.join(f'«{w}»' for w in words[:limit])


def build(state):
    """The result for a prepared message, after any full link scans were merged into state['links']."""
    language, masked, masked_counts = state['lang'], state['masked'], state['masked_counts']
    signals, links, opinion = state['signals'], state['links'], state['opinion']
    found = [None] * state['found']  # only its length matters here
    tone = decide(signals, links, len(found), opinion)
    previous = state.get('previous') or {}
    if previous.get('tone') in RANK and RANK[previous['tone']] > RANK[tone]:
        tone = previous['tone']  # the original email can confirm or raise the screenshot's verdict, never lower it
    not_message = bool(opinion) and not opinion['is_message'] and tone != 'danger'
    # A shop's product page ("Sepete ekle"), whatever the reviewer called it: we can't judge a shop from its picture.
    # Only where we would otherwise say "no signs" or "not sure": never in place of a warning.
    shop = tone in ('safe', 'unknown') and not state.get('email') and (
        bool(state.get('shop_page')) or bool(not_message and opinion and 'shopping' in opinion['lures']))
    if shop:
        not_message, tone = True, 'unknown'
    from services.message_ocr import letters
    thin = tone == 'safe' and bool(state.get('shown_text')) and not state.get('email') and letters(masked) < THIN_LETTERS
    if thin:
        tone = 'unknown'
    unclear = tone == 'unknown' and words_only(signals, links, len(found), opinion) and not previous.get('tone')
    label, headline, summary = SHOP_PAGE if shop else NOT_MESSAGE if not_message else THIN if thin else CANT_TELL if unclear else VERDICTS[tone]
    # When the reviewer read it, our word-matching signs are shown only where they agree with its verdict.
    shown = [] if not_message else signals if not opinion or tone in ('danger', 'caution') else \
        [k for k in signals if k == 'code_notice']
    hidden = not state.get('email') and (bool(opinion and opinion['hidden_link']) or ('hidden_cta' in signals and not links))

    reasons = []
    for link in links:
        full = FULL_SCAN.get(link.get('scan_verdict'))
        if link['state'] == 'bad' and full == 'bad':
            reasons.append(reason('bad', 'Our link scan found a dangerous link', f'Our full scan of {short(link["shown"])} found it dangerous.'))
        elif link['state'] == 'bad':
            reasons.append(reason('bad', 'A link is on a threat list', f'{short(link["shown"])} is listed as dangerous.'))
        elif link['state'] == 'warn' and full == 'warn':
            reasons.append(reason('warn', 'Our link scan found warning signs', f'Our full scan of {short(link["shown"])} found warning signs.'))
        elif link['state'] in ('ok', 'official') and full == 'ok':
            reasons.append(reason('ok', 'Our link scan found no threats', f'Our full scan of {short(link["shown"])} found no threat signs.'))
        elif link['state'] == 'scanning':
            reasons.append(reason('na', 'A link is still being scanned', f'{short(link["shown"])} is still being checked. Open its report in a moment.'))
        elif link['state'] == 'warn':
            imitates = next((n[len('Possible typosquatting of '):] for n in link.get('notes') or [] if n.startswith('Possible typosquatting of ')), None)
            if link.get('host') in SHORTENERS:
                reasons.append(reason('warn', 'A short link hides where it goes', f'{short(link["shown"])} is a short link: the real address behind it is hidden.'))
            elif imitates:
                reasons.append(reason('warn', 'A link imitates a known name', f'{short(link["shown"])} looks like {imitates} but is a different site.'))
            else:
                reasons.append(reason('warn', 'A link has warning signs', f'Our quick check found warning signs in {short(link["shown"])}.'))
        elif link.get('missing'):
            reasons.append(reason('na', 'A link’s site doesn’t exist', f'{short(link["shown"])} isn’t in DNS, so nothing opens there now. '
                                                                       'It may be mistyped, or already taken down.'))
        elif link['state'] == 'official':
            reasons.append(reason('ok', 'A link is the real company’s address', f'{short(link["shown"])} is the official site.'))
        elif link['state'] == 'na':
            reasons.append(reason('na', 'A link could not be checked', f'{short(link["shown"])} could not be looked up right now.'))
    if len(found) > MAX_LINKS:
        reasons.append(reason('na', 'Not every link was checked', f'Its links go to {len(found)} sites; we checked {MAX_LINKS}.'))
    if hidden and not not_message:
        reasons.insert(0, reason('warn', 'The link is hidden behind a button',
                                 'A screenshot can’t show where the button leads, so its link couldn’t be checked.'))
    if opinion and opinion['spam_folder'] and not not_message:
        reasons.append(reason('warn', *SIGNAL_TEXT['spam_mark']))
    for key in shown:
        if key == 'code_notice':
            reasons.append(reason('info', 'Looks like a normal code message',
                                  'It sends you a code and says not to share it, as real ones do. Anyone who asks you for it is a scammer.'))
        elif not (key == 'hidden_cta' and hidden) and not (key == 'spam_mark' and opinion and opinion['spam_folder']):
            # Without the review, words are things to check, not findings.
            text = IBAN_TEXT if key == 'payment' and '[IBAN]' in masked else SIGNAL_TEXT[key]
            reasons.append(reason('na' if unclear else 'bad' if WEIGHT[key] >= 2 else 'warn', *text))
    worded = [k for k in signals if k not in ('code_notice',) and k not in HARD]
    if opinion and worded and tone in ('safe', 'unknown') and not not_message and not hard_evidence(signals, links):
        words = matched_words(masked, worded)
        reasons.append(reason('info', 'Words checked by the review',
                              f'Words like {words} also appear in scam messages, but the review found this message doesn’t ask you to pay, tap or share anything.'
                              if words else 'Some words here also appear in scam messages, but the review found this message doesn’t ask you to pay, tap or share anything.'))
    if opinion and opinion['asks_for']:
        asks = list(dict.fromkeys(ASK_TEXT[a] for a in opinion['asks_for'] if a in ASK_TEXT))
    else:
        asks = what_it_asks(shown, links)
    if not found and tone in ('danger', 'caution') and (any(k in shown for k in ('code_ask', 'secret', 'payment', 'call'))
                                                        or (opinion and set(opinion['asks_for']) & {'code', 'password', 'card', 'money', 'call'})):
        reasons.insert(0, reason('bad', 'No link, but it asks you to act',
                                 'Scams without a link ask you to call, send a code or pay. That request is the risk.'))
    if previous.get('reasons'):
        # Built on the screenshot check of the same message: its findings stay, except the one the email answered.
        seen = {r['title'] for r in reasons} | {'The link is hidden behind a button', 'A button hides where it goes', 'No scam signs found'}
        reasons += [r for r in previous['reasons'] if r.get('title') not in seen]
    if state.get('reviewer') and not opinion:
        reasons.append(reason('na', 'Summary unavailable', 'Our summary could not be written right now, so only our checks decided.'))
    if opinion and tone in ('danger', 'caution') and not not_message and opinion['verdict'] in ('scam', 'suspicious') \
            and not any(r['tone'] in ('bad', 'warn') for r in reasons):
        # The verdict came from the review alone: say why, never "no scam signs found" under a warning.
        why = (opinion['reasons'] or [opinion['summary']])[0] or 'It reads like a scam message, even without a dangerous link.'
        reasons.insert(0, reason('bad' if tone == 'danger' else 'warn', 'The smart review found warning signs', why))
    sender_domain = state.get('sender_domain')
    if sender_domain and not not_message and tone in ('danger', 'caution', 'unknown') and not set(signals) & {
            'sender_fake', 'sender_lookalike', 'sender_freemail'} and sender_domain not in FREE_MAIL \
            and (not opinion or opinion['kind'] == 'email'):
        reasons.append(reason('na', 'Check the sender’s address', f'It came from an address at {defang(sender_domain)}. '
                                                                  'Make sure that is the company’s real domain before you trust it.'))
    if shop:
        reasons.insert(0, reason('na', 'A shop can’t be judged from a picture',
                                 'Fake shops copy real ones: the photos, prices and “free delivery” look the same. Only the shop’s web address can be checked.'))
    if thin:
        reasons.insert(0, reason('na', 'Only a little text could be read',
                                 'The screenshot gave us too few words to judge the message, so we don’t call it safe.'))
    if not reasons:
        reasons.append(reason('ok' if tone == 'safe' else 'na', 'No scam signs found', 'No risky link and no request for money, codes or passwords.'))

    looked = sum(1 for l in links if l['state'] != 'na')
    link_result = 'None' if not found else f'{len(found)} found' if looked == len(found) else f'{looked} of {len(found)} checked'
    strong = [s for s in shown if WEIGHT.get(s, 0) >= 2]
    shown_signals = [s for s in shown if s != 'code_notice']
    review_state = {'danger': 'bad', 'caution': 'warn', 'safe': 'ok', 'unknown': 'info'}
    checks = [check('Links', 'bad' if any(l['state'] == 'bad' for l in links) else 'warn' if any(l['state'] == 'warn' for l in links)
                    else 'na' if any(l['state'] in ('na', 'scanning') for l in links) or len(found) > MAX_LINKS else 'ok' if links else 'info', link_result),
              check('Scam signs', 'bad' if strong else 'warn' if shown_signals else 'info' if not_message else 'ok',  # not a message: no green tick
                    str(len(shown_signals)) if shown_signals else 'None'),
              check('Content review', 'na', 'Too little text') if thin else
              check('Content review', ('info' if not_message else review_state[FROM_AI[opinion['verdict']]]) if opinion else 'na',
                    ('Not a message' if not_message else {'scam': 'Scam', 'suspicious': 'Suspicious', 'safe': 'Looks fine',
                                                          'unsure': 'Not sure'}[opinion['verdict']]) if opinion else
                    'Off: private check' if state.get('private') else 'Off')]
    if masked_counts:
        checks.append(check('Personal data hidden', 'info', str(sum(masked_counts.values()))))
    if shop:
        actions = SHOP_ACTIONS
    elif not_message:
        actions = ['Take a screenshot of the message itself and check it again.']
    else:
        actions = THIN_ACTIONS if thin else CODE_NOTICE_ACTIONS if is_code_notice(signals) and tone == 'safe' else \
            CANT_TELL_ACTIONS if unclear else \
            playbook(tone, signals, opinion) if tone in ('danger', 'caution') else ACTIONS[tone]
    if any(l.get('from_qr') for l in links) and tone in ('danger', 'caution') and not not_message:
        actions = [QR_ACTION] + [a for a in actions if a != QR_ACTION][:2]
    reasons = ordered(reasons, limit=6)
    for item in reasons:
        if strength(item):
            item['strength'] = strength(item)
            if item['strength'] == 'sign' and item['tone'] == 'bad':
                item['tone'] = 'warn'  # the icon's colour matches its label: a warning sign, not proof
    what, how = checked_as(state, len(found), opinion)
    plain = {'tone': tone, 'label': label, 'headline': headline, 'summary': summary,
             'url': {'prefix': '', 'host': what, 'rest': how},
             'confidence': confidence(tone, reasons, opinion, links, len(found), not_message),
             'reasons': reasons, 'actions': list(actions),
             'checks': checks, 'tally': tally(checks), 'share_text': '' if not_message else SHARE.get(tone, '')}
    if opinion and not thin and (opinion['summary'] or opinion['reasons']):  # not a summary of a few stray words
        plain['ai_summary'] = opinion['summary']
        plain['ai_reasons'] = opinion['reasons']
    from services.report_i18n import translate
    say = lambda value: translate(value, language) if language != 'en' else value  # noqa: E731
    # Where to check it yourself: the company the review says the message claims to be from; without the review, the
    # companies the text names. Never a name that only appears somewhere in the picture.
    sender = known_sender(opinion)
    places = (where_to_check(sender) if sender else []) if opinion else where_to_check(masked)
    verify = [{**v, 'how': say(v['how']), 'name': say(v['name'])} for v in places] if tone != 'safe' and not not_message else []
    # Where each link came from, shown under it: a QR code is read exactly, text read from a picture can be misread.
    read_from_picture = bool(state.get('shown_text')) and not state.get('email')
    shown_links = []
    for link in links:
        notes = ([QR_NOTE] if link.get('from_qr') else [SCREENSHOT_NOTE] if read_from_picture else []) + list(link.get('notes') or [])
        shown_links.append({**link, 'notes': [n if n in APP_NOTES or n.startswith('Possible typosquatting of ') else say(n) for n in notes][:3]})
    return {'plain': plain, 'links': shown_links, 'signals': [] if not_message else signals, 'masked': masked_counts,
            'check_site': shop,
            'ai': bool(opinion), 'asks': [say(a) for a in asks], 'verify': verify,
            'hidden_link': hidden and not not_message, 'not_message': not_message,
            'sender': opinion['claimed_sender'] if opinion and not not_message else None,
            'numbers': [] if not_message else [{'shown': n['shown'], 'kind': n['kind'], 'title': say(PHONE_KINDS[n['kind']][0]),
                                                 'detail': say(PHONE_KINDS[n['kind']][1])} for n in state.get('numbers') or []],
            'source': 'email' if state.get('email') else 'message', 'with_email': bool(state.get('email') and previous),
            # Offer the same check again with the smart review (the reader's own copy of the image is sent again).
            'recheck': bool(unclear),
            # The history entry's name: the company it claims to be from, or what was checked (never the message).
            'history_title': sender or what}
