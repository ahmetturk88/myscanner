"""Buttons under the general assistant's answers (#139).

The assistant cannot scan anything itself, so its answers end with buttons that
open the right MyScanner tool. A button only opens the tool, with the box filled
in at most; the user still taps the tool's own button (#86).

Two sources, both checked here on the server:
- the user's own message: links, email addresses and IP addresses found with
  fixed rules (services/input_kind.py), never by the AI;
- the AI's suggestion: one "TOOLS:" line naming tools from a fixed list. It can
  name a tool but never fill a box or add a link, so a tricked answer can at worst
  suggest the wrong tool.

A message saying something already went wrong ("I paid", "I clicked", "they are
threatening me") also gets a button to the matching help guide (#141), found with
fixed words in English, Arabic and Turkish, or named by the AI as "help:<guide>".
"""
import ipaddress
import re

from services.domain_analyzer import site_input_problem
from services.help_guides import SLUGS as GUIDES
from services.input_kind import classify

MAX_ACTIONS = 3
FILL_LIMIT = 500
TOOLS = ('url', 'site', 'file', 'email', 'ip', 'domain', 'ssl', 'subdomain', 'qr', 'password', 'message', 'contact')
# What each found item opens. A bare name in a chat is usually a link someone was sent, so it
# goes to the URL scanner, which takes names too.
KIND_TOOL = {'url': 'url', 'domain': 'url', 'email': 'email', 'ip': 'ip'}
# Names that look like domains but are file names.
FILE_ENDINGS = {'pdf', 'exe', 'apk', 'zip', 'rar', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'jpg', 'jpeg',
                'png', 'gif', 'webp', 'heic', 'mp3', 'mp4', 'mov', 'js', 'py', 'json', 'csv', 'html', 'htm', 'msi', 'bat',
                'scr', 'dmg', 'iso', 'svg'}
_EDGES = re.compile(r'^[\s"“”«»\'‘’`(\[{<،؛؟.,;:!?]+|[\s"“”«»\'‘’`)\]}>،؛؟.,;:!?]+$')
# "TOOL:" too: the model wrote the singular once, and the line showed in the answer (#140).
_TOOLS_LINE = re.compile(r'(?im)^[ \t]*TOOLS?[ \t]*:(.*)$')


# What already happened, in the order checked: the first match wins, so a threat or an installed
# app is not mistaken for "I clicked". Matched on folded text (_fold): lower case, Arabic hamza
# forms as a plain alef, no Arabic marks.
_GUIDE_WORDS = (
    ('extortion', r'\b(?:blackmail\w*|extort\w*|sextortion|threaten\w*)\b|يبتز|ابتزاز|يهدد|هددني|şantaj|tehdit (?:ediyor|etti)'),
    ('app', r'\binstall(?:ed)?\b.{0,30}\bapps?\b|\bdownloaded (?:an?|the) app\b|\bapk\b'
            r'|(?:ثبت|نزلت|حملت)ت? ?(?:ال)?(?:تطبيق|برنامج)|uygulama\w* (?:yükledim|indirdim|kurdum)'),
    ('code', r'\b(?:gave|sent|shared|told)\b.{0,30}\b(?:code|otp)\b'
             r'|(?:اعطيت|عطيت|بعتت|ارسلت|بعثت|شاركت|اعطيته|عطيته|بعتلو|بعتله).{0,30}(?:كود|رمز)'
             r'|\bkod\w* (?:verdim|gönderdim|paylaştım|söyledim)'),
    ('paid', r'\bi (?:paid|transferred|sent (?:\w+ )?money)\b|\b(?:gave|entered|typed) (?:my|the) card\b'
             r'|\bدفعت|\bحولت|(?:بعتت|ارسلت) (?:مصاري|فلوس|المال|المبلغ|مبلغ)|(?:بيانات|رقم) (?:بطاقتي|البطاقه|البطاقة)'
             r'|ödeme yaptım|\bödedim|para (?:gönderdim|yolladım)|havale (?:yaptım|ettim)|kart bilgilerimi'),
    ('account', r'\b(?:hacked|stolen|taken over|took over)\b|\blocked out\b'
                r'|انسرق|سرقوا|اخترق|انخترق|تهكر|انهكر|هكروا|hacklendi|çalındı|ele geçirildi'),
    ('clicked', r'\b(?:clicked|tapped)\b|\bopened (?:the|a|this|that) link\b'
                r'|\bضغطت|\bكبست|فتحت (?:ال)?رابط|دخلت (?:على |ع )?(?:ال)?(?:رابط|لينك)|tıkladım|(?:linke|bağlantıya) girdim'),
)
_GUIDE_RULES = [(slug, re.compile(words)) for slug, words in _GUIDE_WORDS]
_ARABIC_MARKS = re.compile('[\u064b-\u0652\u0640]')


def _fold(text, capital_i):
    text = _ARABIC_MARKS.sub('', (text or '').replace('İ', 'i').replace('I', capital_i).lower())
    return re.sub('[أإآ]', 'ا', text).replace('ى', 'ي')


def guide_for(message):
    """The help guide for what the user says already happened, or None."""
    # A capital I is "i" in English and "ı" in Turkish ("TIKLADIM"), so both readings are tried.
    texts = (_fold(message, 'i'), _fold(message, 'ı'))
    return next((slug for slug, rule in _GUIDE_RULES if any(rule.search(text) for text in texts)), None)


def _checkable(kind, value):
    """False for private, reserved or malformed targets: no button for something the tool won't check."""
    if kind == 'ip':
        try:
            return ipaddress.ip_address(value.strip('[]')).is_global
        except ValueError:
            return False
    host = value.rsplit('@', 1)[1] if kind == 'email' else value
    if kind == 'domain' and host.rsplit('.', 1)[-1].lower() in FILE_ENDINGS:
        return False
    return site_input_problem(host) is None


def from_message(message):
    """Buttons for the links, email addresses and IP addresses in the user's own message."""
    actions, seen = [], set()
    for token in (message or '').split():
        value = _EDGES.sub('', token)[:FILL_LIMIT]
        if value.lower().startswith('mailto:'):
            value = value[7:].split('?', 1)[0]
        kind = classify(value)
        if kind not in KIND_TOOL or not _checkable(kind, value) or value.lower() in seen:
            continue
        seen.add(value.lower())
        actions.append({'tool': KIND_TOOL[kind], 'fill': value.lower() if kind == 'email' else value})
        if len(actions) == MAX_ACTIONS:
            break
    return actions


def split_reply(text):
    """(answer without its TOOLS line, tools and help:<guide> names there that are on the lists)."""
    named = []
    for match in _TOOLS_LINE.finditer(text):
        # Only whole words on the lists count; anything else on the line (a link, an address) is dropped.
        for name in re.split(r'[\s,;]+', match.group(1).lower()):
            known = name in TOOLS or (name.startswith('help:') and name[5:] in GUIDES)
            if known and name not in named:
                named.append(name)
    return _TOOLS_LINE.sub('', text).strip(), named


def combine(found, named, guide=None):
    """At most three buttons: one help guide (the message's own, else the AI's), the message's items, then
    the tools the AI named."""
    guide = guide or next((name[5:] for name in named if name.startswith('help:')), None)
    actions = ([{'tool': 'help', 'guide': guide}] if guide else []) + list(found)
    for name in named:
        if len(actions) >= MAX_ACTIONS:
            break
        if name in TOOLS and not any(action['tool'] == name for action in actions):
            actions.append({'tool': name})
    return actions[:MAX_ACTIONS]
