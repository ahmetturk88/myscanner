"""What an Android app's own code shows (file-evidence-v7): read, never run.

Fake bank, cargo and e-Devlet apps sent by SMS are the most common mobile scam in Türkiye. They take over the phone
through accessibility, read the one-time codes in incoming SMS, draw fake login screens over the real bank apps, and
send what they steal to a Telegram bot or to their own server. Their code says so: the bank apps they watch for, the
Telegram bot address, the server addresses.

From the classes*.dex files we read only the table of text constants (the "string pool"); from the archive, the names
of its files. Nothing is decompiled, executed or uploaded. The server addresses found go through the same link checks
as links in any other file (USOM, URLhaus, Google Web Risk, look-alike names).
"""
import re
import struct
from datetime import datetime, timezone

MAX_DEX_BYTES = 48 * 1024 * 1024   # all classes*.dex together, uncompressed
MAX_STRINGS = 400000
MAX_STRING = 2048
MAX_URLS = 200

# The real apps' package names, as published on Google Play. A file that names a brand but carries another package is
# not that brand's app. Keys are url_tricks.display() names. (Only brands whose package is known for certain are listed; others are left unjudged.)
OFFICIAL_APPS = {
    'Garanti BBVA': {'com.garanti.cepsubesi'},
    'Akbank': {'com.akbank.android.apps.akbank_direkt'},
    'İş Bankası': {'com.pozitron.iscep'},
    'Ziraat Bankası': {'com.ziraat.ziraatmobil'},
    'Yapı Kredi': {'com.ykb.android'},
    'Halkbank': {'com.tmobtech.halkbank'},
    'VakıfBank': {'com.vakifbank.mobile'},
    'Denizbank': {'com.denizbank.mobildeniz'},
    'QNB': {'com.finansbank.mobile.cepsube'},
    'Finansbank': {'com.finansbank.mobile.cepsube'},
    'Enpara': {'com.enparabank.retail', 'com.enparabank.corporate'},
    'Papara': {'com.mobillium.papara'},
    'e-Devlet': {'tr.gov.turkiye.edevlet.kapisi'},
}
# Bank and wallet apps banking trojans watch for, to draw a fake login over them.
TARGET_APPS = set().union(*OFFICIAL_APPS.values()) | {
    'com.teb', 'com.ingbanktr.ingmobil', 'com.kuveytturk.mobil', 'com.magiclick.odeabank', 'tr.com.sekerbilisim.mbank',
    'com.albarakaapp', 'com.fibabanka.fibabank.mobile', 'com.htsu.hsbcpersonalbanking', 'com.binance.dev',
    'com.paypal.android.p2pmobile', 'com.coinbase.android', 'com.wallet.crypto.trustapp', 'io.metamask',
}
# Native libraries of commercial "packers" that hide an app's real code from scanners.
PACKERS = {'libjiagu': 'Jiagu', 'libsecexe': 'Bangcle', 'libsecmain': 'Bangcle', 'libdexhelper': 'SecNeo',
           'libshella': 'Tencent Legu', 'libshellx': 'Tencent Legu', 'libtup': 'Tencent Legu', 'libprotectclass': 'Ijiami',
           'libmobisec': 'Alibaba', 'libapkprotect': 'APKProtect', 'libnqshield': 'NQ Shield', 'libbaiduprotect': 'Baidu',
           'libnesec': 'NetEase'}
TELEGRAM = re.compile(r'api\.telegram\.org/bot|t\.me/[A-Za-z0-9_]{5,}bot\b', re.I)
URL = re.compile(r'https?://[^\s"\'<>\\^`{|}]{4,300}')
LOADERS = ('Ldalvik/system/DexClassLoader;', 'Ldalvik/system/InMemoryDexClassLoader;', 'Ldalvik/system/PathClassLoader;')
SCREEN = ('dispatchGesture', 'performGlobalAction', 'TYPE_APPLICATION_OVERLAY')
SMS = ('createFromPdu', 'getMessageBody', 'getDisplayMessageBody')
# Addresses every app carries (schemas, libraries, stores): never worth a reputation lookup.
BORING = re.compile(r'^https?://(?:[^/]*\.)?(?:schemas\.android\.com|www\.w3\.org|ns\.adobe\.com|xml\.org|apache\.org|'
                    r'google\.com|googleapis\.com|gstatic\.com|android\.com|firebaseio\.com|crashlytics\.com|'
                    r'facebook\.com|github\.com|play\.google\.com|goo\.gl|example\.(?:com|org|net)|localhost|'
                    r'127\.0\.0\.1|purl\.org|json-schema\.org|xmlpull\.org|java\.sun\.com|oracle\.com|mozilla\.org)(?:[:/]|$)', re.I)


def _uleb(data, at):
    value = shift = 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80 or shift > 28:
            return value, at
        shift += 7


def dex_strings(data):
    """The text constants of one dex file (MUTF-8 read as UTF-8; odd characters replaced)."""
    if len(data) < 0x70 or not data.startswith(b'dex\n'):
        return []
    count, offset = struct.unpack_from('<II', data, 0x38)
    count = min(count, MAX_STRINGS)
    if offset + count * 4 > len(data):
        return []
    found = []
    for index in range(count):
        try:
            at = struct.unpack_from('<I', data, offset + index * 4)[0]
            _, start = _uleb(data, at)
            end = data.find(b'\0', start, start + MAX_STRING * 3)
            if end < 0:
                continue
            found.append(data[start:end].decode('utf-8', 'replace'))
        except (IndexError, struct.error):
            continue
    return found


def read(archive):
    """{'strings': [...], 'names': [...], 'too_large': bool} from an open APK zip."""
    names = archive.namelist()
    dexes = [i for i in archive.infolist() if re.fullmatch(r'classes\d*\.dex', i.filename)]
    total = sum(i.file_size for i in dexes)
    if total > MAX_DEX_BYTES:
        return {'strings': [], 'names': names, 'too_large': True}
    strings, budget = [], MAX_DEX_BYTES
    for info in dexes:
        with archive.open(info) as raw:
            data = raw.read(budget + 1)  # the sizes in a zip can lie: count what really comes out
        if len(data) > budget:
            return {'strings': [], 'names': names, 'too_large': True}
        budget -= len(data)
        strings.extend(dex_strings(data))
        if len(strings) >= MAX_STRINGS:
            break
    return {'strings': strings, 'names': names, 'too_large': False}


def indicators(code, package):
    """Facts from the code: urls, telegram, targets, packer, loader, screen/SMS control."""
    strings = code.get('strings') or []
    names = code.get('names') or []
    joined = set(strings)
    urls = []
    telegram = False
    for text in strings:
        if TELEGRAM.search(text):
            telegram = True
        if 'http' in text:
            for url in URL.findall(text):
                url = url.rstrip('.,;)')
                if not BORING.match(url) and url not in urls:
                    urls.append(url)
        if len(urls) >= MAX_URLS:
            break
    own = (package or '').lower()
    targets = sorted(p for p in TARGET_APPS if p in joined and p != own)
    packers = set()
    for name in names:
        if name.startswith('lib/') and name.endswith('.so'):
            stem = name.rsplit('/', 1)[-1][:-3].lower()
            for marker, packer in PACKERS.items():
                # libjiagu.so, libjiagu_a64.so, libshella-2.10.3.0.so
                if stem == marker or stem.startswith((marker + '_', marker + '-')):
                    packers.add(packer)
    return {'urls': urls, 'telegram': telegram, 'targets': targets, 'packers': sorted(packers),
            'loads_code': any(loader in joined for loader in LOADERS),
            'controls_screen': sum(word in joined for word in SCREEN) >= 2,
            'reads_sms_code': any(word in joined for word in SMS),
            'dex_read': bool(strings), 'too_large': bool(code.get('too_large'))}


def official(brand, package):
    """True: the brand's real package; False: another package; None: we don't know the brand's package."""
    known = OFFICIAL_APPS.get(brand)
    if not known:
        return None
    return (package or '').lower() in known


def certificate_age(archive):
    """Days since the app's signing certificate was made, or None (v2/v3-only signatures carry no META-INF cert)."""
    from cryptography.hazmat.primitives.serialization import pkcs7
    for info in archive.infolist():
        upper = info.filename.upper()
        if upper.startswith('META-INF/') and upper.endswith(('.RSA', '.DSA', '.EC')) and info.file_size < 256 * 1024:
            try:
                certificates = pkcs7.load_der_pkcs7_certificates(archive.read(info))
            except ValueError:
                continue
            if certificates:
                made = certificates[0].not_valid_before_utc
                return max(0, (datetime.now(timezone.utc) - made).days)
    return None
