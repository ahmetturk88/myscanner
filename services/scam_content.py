"""Signs that a page is a scam lure, read from its text and forms (url-evidence-v11).

Each signal is something real scam pages need in order to work: a too-good
offer, a way to collect a phone number, card or code, or fake social proof.
Ordinary shops and news sites rarely combine them; the verdict still weighs
them together with the site's age, name and traffic, never alone on an
established site.
"""
import re

# Free money, prizes or gifts "for everyone" (English, Turkish, Arabic).
PRIZE = re.compile(
    r"you(?:'ve| have)? won|claim (?:your|the) (?:prize|reward|gift)|congratulations[,!]? you|free \$\s?\d+|\$\s?\d+ (?:cash|free|for everyone)"
    r"|get \$\s?\d+|gift card (?:winner|for you|worth)|chance to (?:get|win) a gift card|lucky (?:winner|draw)"
    r"|tebrikler|kazandınız|kazandin|kazandın|hediye (?:çeki|kazan|\d)|ücretsiz \d+\s?(?:tl|₺)|\d+\s?(?:tl|₺) (?:hediye|para ödülü)|çekiliş(?:i)? kazan"
    r"|مبروك|ربحت|فزت|لقد فزت|احصل على \d+|جائزة|هدية مجانية|\d+ دولار(?:ا|اً)? نقد|نقد(?:ا|اً) لكل",
    re.I)
# Asking for a phone number, card details or a one-time code.
COLLECT_FIELDS = re.compile(r'phone|mobile|gsm|telefon|tel\b|card|cvv|cvc|expir|iban|tckn|kimlik|otp|sms.?code|doğrulama|pin\b', re.I)
# Comment walls copied from social networks ("Like · Reply", "Beğen · Yanıtla", "يحب · رد").
FAKE_SOCIAL = re.compile(r'(?:like\s*·?\s*reply|beğen\s*·?\s*yanıtla|يحب\s*·?\s*رد|رد\s*·?\s*يحب)', re.I)


# Adult content (English, Turkish, Arabic): its preview is never shown, and on a new or unknown site it is the
# "adult content, tap continue" trap. On a short page (the trap is a warning and a button) one strong word or two
# distinct milder ones are enough; a long page such as an encyclopedia or news front page ("naval escort") needs
# two distinct strong words, a strong and a milder one, or three distinct milder ones.
ADULT_STRONG = re.compile(r'\bporn|\bxxx\b|\bnudes?\b|naked (?:photos?|pics?|girls?)|nude (?:photos?|pics?)|çıplak (?:foto|resim|kız)|'
                          r'\bseks\b|sex (?:video|chat|cam)|\bescort|\bonlyfans|\berotik|\berotic|إباحي|عاري(?:ة)?|صور ساخنة', re.I)
ADULT_MILD = re.compile(r'\+18|18\+|\bsexy\b|\bhot (?:girls?|singles?)|\bsingles? (?:near|in your)|yetişkin içerik|adult content|'
                        r'\bdating\b|\bflört|\bmilf\b|\bwebcam|\bsex\b|للكبار|بنات', re.I)
# The button such pages put in front of you.
CONTINUE = re.compile(r'\b(?:devam(?: et)?|continue|enter|giriş yap|18 yaşından büyüğüm|i am (?:over )?18|i\'m (?:over )?18|'
                      r'yes,? i am 18|متابعة|دخول|أنا فوق 18)\b', re.I)


ADULT_SHORT_PAGE = 2000


def adult_content(text):
    text = text if isinstance(text, str) else ''
    strong = {m.group(0).lower() for m in ADULT_STRONG.finditer(text)}
    mild = {m.group(0).lower() for m in ADULT_MILD.finditer(text)}
    if len(text) < ADULT_SHORT_PAGE:
        return bool(strong) or len(mild) >= 2
    return len(strong) >= 2 or (bool(strong) and bool(mild)) or len(mild) >= 3


# Casino and betting words (English, Turkish, Chinese, Vietnamese): one may be news, three distinct
# ones make a gambling site. Unlicensed betting is illegal in Turkey and often never pays out.
GAMBLING = re.compile(
    r"casino|kumarhane|\bslots?\b|slot oyun|\bbahis|deneme bonusu|free ?spins?|bedava spin|freespin|çevrimsiz|"
    r"canlı casino|live casino|\brulet|roulette|blackjack|baccarat|bakara|\bpoker|jackpot|sportsbook|sports betting|"
    r"yatırım bonusu|hoş ?geldin bonusu|kayıp bonusu|sweet bonanza|gates of olympus|\baviator\b|big bass|"
    r"\begame\b|百家乐|老虎机|娱乐城|棋牌|真人视讯|体育投注|彩票|nhà cái|cá cược|nổ hũ|đá gà|xổ số", re.I)
# Betting brands with no Turkish licence that scam and spam messages push (two terms with one of these are enough).
BETTING_BRANDS = re.compile(r'bet365|1xbet|mostbet|melbet|betway|pin-?up|betboo|bets10|mobilbahis|youwin|superbahis|tipobet|'
                            r'matadorbet|jojobet|casibom|betturkey|grandpashabet|holiganbet|marsbahis|meritking|onwin|sahabet|'
                            r'imajbet|dumanbet|kingroyal|betebet|vdcasino|padişahbet|padisahbet', re.I)
# Betting affiliate links. 1xBet's partner programme (also Melbet, Betwinner) sends players through
# reffpa.com / refpa*.top with /L?tag=d_<partner>m_<campaign>c_; nothing else uses that shape.
BETTING_AFFILIATE_HOST = re.compile(r'(?:^|\.)ref+pa[a-z0-9-]*\.[a-z]{2,}$', re.I)
BETTING_AFFILIATE_TAG = re.compile(r'(?:^|&)tag=d_\d+m_\d+c_', re.I)
# A brand as a whole part of the host name, mirror numbers allowed (casibom742.com), but not inside a word (onwindows).
BETTING_HOST = re.compile(r'(?:^|[.-])(?:' + BETTING_BRANDS.pattern + r')\d*(?:[.-]|$)', re.I)
# Licensed Turkish betting and lottery (Spor Toto, Milli Piyango, TJK) are not flagged.
LICENSED_BETTING = {'iddaa.com', 'nesine.com', 'bilyoner.com', 'misli.com', 'oley.com', 'tjk.org', 'millipiyangoonline.com',
                    'millipiyango.gov.tr', 'sportoto.gov.tr', 'birebin.com', 'hipodrom.com', 'tuttur.com'}


def gambling_site(text, url='', *more_urls):
    """True when the page and its address name three distinct casino or betting terms, or two
    when one of them is in the address itself (hbhdyw.com/egame/… titled "GK Slots") or is an
    unlicensed betting brand. Extra addresses (where a redirect started) count as the address."""
    if more_urls:
        return any(gambling_site(text, u) for u in (url, *more_urls))
    from urllib.parse import urlsplit
    try:
        host = (urlsplit(url).hostname or '').lower() if isinstance(url, str) else ''
    except ValueError:
        host = ''
    if any(host == d or host.endswith('.' + d) for d in LICENSED_BETTING):
        return False
    def terms(value):
        found = {m.group(0).lower().replace(' ', '') for m in GAMBLING.finditer(value or '')}
        return {w[:-1] if w.endswith(('slots', 'spins')) else w for w in found}
    try:
        path = urlsplit(url).path.replace('-', ' ').replace('_', ' ') if isinstance(url, str) else ''
    except ValueError:
        path = ''
    try:
        query = urlsplit(url).query if isinstance(url, str) else ''
    except ValueError:
        query = ''
    if BETTING_AFFILIATE_HOST.search(host) or BETTING_AFFILIATE_TAG.search(query) or BETTING_HOST.search(host):
        return True  # a betting affiliate link, or the brand in the domain itself (1xbet-giris.com)
    words, in_address = terms(text) | terms(path), terms(path)
    brand = BETTING_BRANDS.search(f"{text or ''} {host}") is not None
    lead = (text or '').strip()
    if brand and len(lead.split()) < 40 and BETTING_BRANDS.match(lead):
        # A page that opens with the brand and says little else: 1xBet's "1XBET Erişim reddedildi!"
        # geo-block page (the logo comes first). A news headline names the brand after its own words.
        return True
    # With a brand, one game-page word is enough; plain "bahis" or "casino" next to a brand is how news reads.
    playing = words - {'bahis', 'casino', 'kumarhane', 'poker', 'sportsbetting'}
    return len(words) >= 3 or (len(words) >= 2 and bool(in_address)) or (brand and bool(playing))


def scam_signals(text, inputs):
    """Signal codes for one page. `inputs` are (type, name, placeholder) triples."""
    text = text if isinstance(text, str) else ''
    signals = []
    if PRIZE.search(text):
        signals.append('prize_offer')
    collects = any((kind or '').lower() == 'tel' or COLLECT_FIELDS.search(f'{name or ""} {placeholder or ""}')
                   for kind, name, placeholder in inputs)
    if collects:
        signals.append('collects_phone_or_card')
    if len(FAKE_SOCIAL.findall(text)) >= 3:
        signals.append('fake_comments')
    if adult_content(text):
        signals.append('adult_content')
        if CONTINUE.search(text):
            signals.append('adult_continue')  # "UYARI! Çıplak fotoğraflar göreceksiniz… DEVAM"
    return signals
