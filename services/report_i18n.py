"""Translate the plain-language report summaries ("plain" objects) for the app.

The English builders (services/*_report_view.py) stay the single source of
what a report says; this module only maps their finished sentences onto the
catalogs in services/i18n_tr.py and services/i18n_ar.py. Codes (tone, state) and the scanned address
(url.prefix/host/rest) are never translated, and text with no catalog entry is
returned unchanged, so a missing entry shows English rather than nothing.
"""
import copy
import re

from services.country_names import localise as localise_country
from services.i18n_ar import AR
from services.i18n_tr import TR

CATALOGS = {'tr': TR, 'ar': AR}
TEXT_FIELDS = ('label', 'headline', 'summary', 'why_title', 'checked', 'share_text', 'not_visited', 'no_preview')
TALLY_SEPARATOR = ' · '

# Placeholders that hold scanned data (addresses, names, versions): kept as they are.
VERBATIM = {'url', 'host', 'brand', 'email', 'ip', 'domain', 'issuer', 'owner', 'registrar', 'signature',
            'country', 'version', 'tls', 'tls_also', 'ext', 'type', 'listed', 'asn', 'when', 'name', 'words'}
# What each placeholder may match; anything not listed matches any text (shortest first).
PLACEHOLDER_PATTERNS = {
    'n': r'\d[\d,.]*', 'm': r'\d[\d,.]*', 'r': r'\d[\d,.]*', 'score': r'\d+', 'asn': r'\d+',
    'age': r'\d+ (?:day|days|months|years)',
    'tls': r'(?:TLS|SSL) ?v?\d(?:\.\d)?', 'tls_also': r'(?:TLS|SSL) ?v?\d(?:\.\d)?',
}
_PLACEHOLDER = re.compile(r'\{([a-z_]+)\}')


def _compile(template):
    """An anchored regex for one catalog template, and how many literal characters it has."""
    parts, seen, last = [], set(), 0
    for match in _PLACEHOLDER.finditer(template):
        parts.append(re.escape(template[last:match.start()]))
        name = match.group(1)
        parts.append(f'(?P={name})' if name in seen else f'(?P<{name}>{PLACEHOLDER_PATTERNS.get(name, ".*?")})')
        seen.add(name)
        last = match.end()
    parts.append(re.escape(template[last:]))
    return re.compile(''.join(parts), re.DOTALL), len(_PLACEHOLDER.sub('', template))


def _templates(catalog):
    compiled = [(*_compile(english), turkish) for english, turkish in catalog.items() if _PLACEHOLDER.search(english)]
    # Most specific first: the template with the most literal text wins.
    return sorted(compiled, key=lambda item: -item[1])


TEMPLATES = {lang: _templates(catalog) for lang, catalog in CATALOGS.items()}


def _value(name, text, lang, depth):
    if name == 'country':
        return localise_country(text, lang)
    if name in VERBATIM:
        return text
    return translate(text, lang, depth + 1)


# Arabic counted nouns: (one, two, 3-10, 11-99); 100, 200... take the plain singular.
ARABIC_COUNTS = {
    'يوم': ('يوم واحد', 'يومين', 'أيام', 'يومًا'),
    'شهر': ('شهر واحد', 'شهرين', 'أشهر', 'شهرًا'),
    'سنة': ('سنة واحدة', 'سنتين', 'سنوات', 'سنة'),
    'ساعة': ('ساعة واحدة', 'ساعتين', 'ساعات', 'ساعة'),
    'دقيقة': ('دقيقة واحدة', 'دقيقتين', 'دقائق', 'دقيقة'),
    'ثانية': ('ثانية واحدة', 'ثانيتين', 'ثوانٍ', 'ثانية'),
    'موقع': ('موقع واحد', 'موقعين', 'مواقع', 'موقعًا'),
    'ملف': ('ملف واحد', 'ملفين', 'ملفات', 'ملفًا'),
    'رابط': ('رابط واحد', 'رابطين', 'روابط', 'رابطًا'),
}
_ARABIC_COUNT = re.compile(r'(?<![\d,.])(\d[\d,]*) (' + '|'.join(ARABIC_COUNTS) + r')(?![\u064b-\u065f\w])')


def _arabic_count(match):
    digits, unit = match.groups()
    number = int(digits.replace(',', ''))
    one, two, few, many = ARABIC_COUNTS[unit]
    if number == 1:
        return one
    if number == 2:
        return two
    rest = number % 100
    if 3 <= rest <= 10:
        return f'{digits} {few}'
    if rest >= 11:
        return f'{digits} {many}'
    return f'{digits} {unit}'


def arabic_counts(text):
    """'3 يوم' -> '3 أيام', '15 يوم' -> '15 يومًا': the catalog writes '{n} يوم' and the number decides the form."""
    return _ARABIC_COUNT.sub(_arabic_count, text)


def translate(text, lang, _depth=0):
    """The catalog translation of one finished English sentence, or the sentence unchanged."""
    catalog = CATALOGS.get(lang)
    if not catalog or not isinstance(text, str) or not text or _depth > 3:
        return text
    result = _translate(text, catalog, lang, _depth)
    return arabic_counts(result) if lang == 'ar' and _depth == 0 else result


def _translate(text, catalog, lang, depth):
    if text in catalog:
        return catalog[text]
    country = localise_country(text, lang)  # "Hosted in: Canada" -> "كندا"
    if country != text:
        return country
    for pattern, _, target in TEMPLATES[lang]:
        match = pattern.fullmatch(text)
        if match:
            values = {name: _value(name, value, lang, depth) for name, value in match.groupdict().items()}
            return target.format(**values)
    return text


def translate_tally(text, lang):
    """'2 bad · 1 warning · 3 fine': each part separately."""
    if not isinstance(text, str) or not text:
        return text
    return TALLY_SEPARATOR.join(translate(part, lang) for part in text.split(TALLY_SEPARATOR))


def translate_plain(plain, lang):
    """A translated deep copy of a plain summary; the input itself is never changed."""
    if lang not in CATALOGS or not isinstance(plain, dict):
        return plain
    out = copy.deepcopy(plain)
    for key in TEXT_FIELDS:
        if isinstance(out.get(key), str):
            out[key] = translate(out[key], lang)
    if isinstance(out.get('tally'), str):
        out['tally'] = translate_tally(out['tally'], lang)
    for item in out.get('reasons') or []:
        if isinstance(item, dict):
            for key in ('title', 'detail'):
                if key in item:
                    item[key] = translate(item[key], lang)
    if isinstance(out.get('actions'), list):
        out['actions'] = [translate(action, lang) for action in out['actions']]
    for item in out.get('checks') or []:
        if isinstance(item, dict):
            for key in ('name', 'result', 'note'):
                if key in item:
                    item[key] = translate(item[key], lang)
    url = out.get('url')
    if isinstance(url, dict) and isinstance(url.get('rest'), str) and lang in BYTES:
        # A small file's size ('eicar.txt · 68 bytes'); KB and MB read the same in every language.
        url['rest'] = re.sub(r'(\d+) bytes$', lambda m: BYTES[lang].format(n=m.group(1)), url['rest'])
    if isinstance(out.get('share_text'), str) and out['share_text']:
        out['share_text'] = finish_share(out['share_text'], lang)
    return out


BYTES = {'ar': '{n} بايت', 'tr': '{n} bayt'}
SITE = 'https://myscanners.com'
LRI, PDI = '\u2066', '\u2069'
# A defanged address or name in a share text: hxxps://site[.]com/x, site[.]com, name@site[.]com, 203[.]0[.]113[.]9.
_DEFANGED = re.compile(r'(?:hxxps?://)?[^\s“”«»"]*\[\.\][^\s“”«»"]*?(?=[.,:;!?)]*(?:\s|$|[“”«»"]))')


def finish_share(text, lang):
    """A share text ready for a chat: our address opens in the reader's language, and in Arabic each defanged
    address is isolated left-to-right so its letters and brackets keep their order inside the sentence."""
    if lang in CATALOGS:
        text = re.sub(re.escape(SITE) + r'(?![\w/.?])', f'{SITE}/?lang={lang}', text)
    if lang == 'ar':
        text = _DEFANGED.sub(lambda m: f'{LRI}{m.group(0)}{PDI}', text)
    return text


def preferred_language(header):
    """The primary language of an Accept-Language header ('tr-TR,en;q=0.8' -> 'tr')."""
    if not isinstance(header, str):
        return ''
    first = header.split(',', 1)[0].split(';', 1)[0].strip()
    return first.split('-', 1)[0].lower()
