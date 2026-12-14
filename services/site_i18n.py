"""Website language: English pages translated after rendering.

Templates stay in English. When a visitor picks Turkish or Arabic (?lang=tr, kept
in a cookie, or the browser's language), finished HTML has every text node and a few
attributes (placeholder, aria-label, title, alt, meta content) swapped for the
catalog translation when one exists. Anything without a translation stays
English, so a missing entry never breaks a page. Report summaries returned by
the website's JSON endpoints are translated with the report catalog.
"""
import html
import json
import re

from flask import g, request

from services.report_i18n import ARABIC_COUNTS, CATALOGS as REPORT_CATALOGS, arabic_counts, preferred_language, translate_plain

LANGUAGES = ('en', 'tr', 'ar')
# Languages offered in the switcher and picked from the browser.
PUBLIC_LANGUAGES = ('en', 'tr', 'ar')
# Languages the mobile app gets report summaries in. The app sends its own language setting, and only app 0.9.0
# and later can choose Arabic, so older versions never receive Arabic summaries next to English screens.
APP_LANGUAGES = ('en', 'tr', 'ar')
RIGHT_TO_LEFT = ('ar',)
COOKIE = 'lang'
COOKIE_DAYS = 365


def _catalogs():
    cached = getattr(_catalogs, 'cached', None)
    if cached is None:
        from services.i18n_site_ar import MIRRORED, SITE_AR
        from services.i18n_site_tr import SITE_TR
        # Right-to-left pages also turn standalone arrows around, so "next" still points forward.
        cached = _catalogs.cached = {'tr': SITE_TR, 'ar': {**SITE_AR, **MIRRORED}}
    return cached


def _patterns(lang):
    if lang not in ('tr', 'ar'):
        return [], {}
    compiled = getattr(_patterns, 'compiled', {})
    if lang not in compiled:
        if lang == 'tr':
            from services.i18n_site_tr import MONTHS, SITE_TR_PATTERNS as PATTERNS
        else:
            from services.i18n_site_ar import MONTHS, SITE_AR_PATTERNS as PATTERNS
        compiled[lang] = ([(re.compile(p), r) for p, r in PATTERNS], MONTHS)
        _patterns.compiled = compiled
    return compiled[lang]


def direction(lang):
    return 'rtl' if lang in RIGHT_TO_LEFT else 'ltr'


def current_language():
    """The page language for this request: ?lang=, then the cookie, then the browser."""
    cached = getattr(g, 'site_language', None)
    if cached:
        return cached
    asked = (request.args.get('lang') or '').lower()
    if asked in LANGUAGES:
        g.site_language_chosen = asked
        lang = asked
    else:
        cookie = (request.cookies.get(COOKIE) or '').lower()
        browser = preferred_language(request.headers.get('Accept-Language'))
        lang = cookie if cookie in LANGUAGES else (browser if browser in PUBLIC_LANGUAGES else 'en')
    g.site_language = lang
    return lang


_SPACE = re.compile(r'\s+')
_PARTS = re.compile(r'(<!--.*?-->|<script\b.*?</script>|<style\b.*?</style>|<textarea\b.*?</textarea>|<[^>]+>)', re.S | re.I)
_ATTRIBUTE = re.compile(r'\b(placeholder|aria-label|title|alt|content|data-label)="([^"]*)"')
_TITLE_LIKE = ('<meta ',)


_MONTH_WORD = re.compile(r'\b(January|February|March|April|May|June|July|August|September|October|November|December|Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\b')


_LEAD = re.compile(r'^([^\w(]+)(?=\w)', re.U)


def _lookup(text, catalog, lang):
    key = _SPACE.sub(' ', html.unescape(text)).strip()
    if not key:
        return None
    found = catalog.get(key)
    if found is not None:
        return found
    if not key[:1].isalnum():
        # "✓ Valid", "⚠️ Detected", "🌐 DNS Records": keep the symbol, translate the words.
        lead = _LEAD.match(key)
        if lead:
            rest = _lookup(key[lead.end():], catalog, lang)
            return None if rest is None else lead.group(1) + rest
        return None
    patterns, months = _patterns(lang)
    for pattern, replacement in patterns:
        if pattern.match(key):
            found = _MONTH_WORD.sub(lambda m: months.get(m.group(1), m.group(1)), pattern.sub(replacement, key))
            return arabic_counts(found) if lang == 'ar' else found
    return None


def _translate_text(segment, catalog, lang):
    found = _lookup(segment, catalog, lang)
    if found is None:
        return segment
    lead = segment[:len(segment) - len(segment.lstrip())]
    trail = segment[len(segment.rstrip()):]
    return lead + html.escape(found, quote=False) + trail


def _translate_tag(tag, catalog, lang):
    if tag.startswith(('</', '<!')):
        return tag
    if tag[:6].lower() == '<meta ' and not re.search(r'\b(name|property)="(description|og:title|og:description|twitter:title|twitter:description)"', tag):
        return tag

    def swap(match):
        found = _lookup(match.group(2), catalog, lang)
        return match.group(0) if found is None else f'{match.group(1)}="{html.escape(found, quote=True)}"'
    return _ATTRIBUTE.sub(swap, tag)


_TAG_NAME = re.compile(r'<(/?)([a-zA-Z][a-zA-Z0-9-]*)')
_TRANSLATE = re.compile(r'\stranslate="(yes|no)"', re.I)
_CONTROLS = ('button', 'input', 'select')
_VOID = ('area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr')


def _track_region(tag, regions):
    """Keep the stack of translate="yes|no" blocks up to date for one tag."""
    found = _TAG_NAME.match(tag)
    if not found:
        return
    closing, name = found.group(1), found.group(2).lower()
    if closing:
        if regions and regions[-1][0] == name:
            regions[-1][2] -= 1
            if regions[-1][2] == 0:
                regions.pop()
        return
    flag = _TRANSLATE.search(tag)
    void = name in _VOID or tag.endswith('/>')
    if name in _CONTROLS and regions and not regions[-1][1]:
        regions.append([name, True, 0 if void else 1])  # a void tag's entry only covers itself
    elif flag:
        regions.append([name, flag.group(1).lower() == 'yes', 0 if void else 1])
    elif regions and regions[-1][0] == name and not void:
        regions[-1][2] += 1


def translate_html(page, lang):
    catalog = _catalogs().get(lang)
    if not catalog:
        return page
    out = []
    # translate="no" keeps a block as written (the technical evidence stays English); the page's own
    # controls inside it (buttons, boxes) and translate="yes" follow the page language again.
    regions = []  # [tag name, translated?, open count]
    for part in _PARTS.split(page):
        if not part:
            continue
        if part.startswith('<'):
            low = part[:9].lower()
            if low.startswith(('<script', '<style', '<!--')):
                out.append(part)
                continue
            _track_region(part, regions)
            if regions and not regions[-1][1]:
                out.append(part)
            elif low.startswith('<textarea'):  # translate the placeholder, never what is typed inside
                end = part.index('>') + 1
                out.append(_translate_tag(part[:end], catalog, lang) + part[end:])
            else:
                out.append(_translate_tag(part, catalog, lang))
            if regions and regions[-1][2] == 0:
                regions.pop()
        elif regions and not regions[-1][1]:
            out.append(part)
        else:
            out.append(_translate_text(part, catalog, lang))
    result = ''.join(out)
    dir_attribute = f' dir="{direction(lang)}"' if lang in RIGHT_TO_LEFT else ''
    return re.sub(r'<html lang="en"', f'<html lang="{lang}"{dir_attribute}', result, count=1)


def _localise_plain(value, lang):
    if isinstance(value, dict):
        return {key: translate_plain(item, lang) if key == 'plain' and isinstance(item, dict) and 'headline' in item
                else _localise_plain(item, lang) for key, item in value.items()}
    if isinstance(value, list):
        return [_localise_plain(item, lang) for item in value]
    return value


ERROR_FIELDS = ('error', 'message')


def _localise_error(response, lang):
    """An API answer's error or message in the reader's language; everything else is left alone."""
    if lang == 'en' or response.mimetype != 'application/json' or response.is_streamed or response.direct_passthrough:
        return
    try:
        data = json.loads(response.get_data(as_text=True))
    except ValueError:
        return
    if not isinstance(data, dict):
        return
    catalog = _catalogs().get(lang) or {}
    changed = False
    for field in ERROR_FIELDS:
        text = data.get(field)
        if isinstance(text, str) and text:
            found = _lookup(text, catalog, lang) or translate_plain_text(text, lang)
            if found and found != text:
                data[field], changed = found, True
    if changed:
        response.set_data(json.dumps(data, ensure_ascii=False))


def translate_plain_text(text, lang):
    from services.report_i18n import translate
    return translate(text, lang)


def localise_response(response):
    """after_request: translate pages and report summaries, and remember an explicit choice."""
    if request.path.startswith('/static/'):
        return response
    # A failed background job answers 200 with its error in the body (state FAILURE).
    task_answer = request.path.startswith(('/api/mobile/v1/tasks/', '/api/task-status/'))
    if request.path.startswith('/api/mobile/'):
        if response.status_code >= 400 or task_answer:
            _localise_error(response, current_language())
        return response
    lang = current_language()
    if response.status_code >= 400 or task_answer:
        _localise_error(response, lang)
    chosen = getattr(g, 'site_language_chosen', None)
    if chosen:
        response.set_cookie(COOKIE, chosen, max_age=COOKIE_DAYS * 86400, samesite='Lax', secure=request.is_secure)
    vary = response.headers.get('Vary', '')
    for header in ('Cookie', 'Accept-Language'):
        if header.lower() not in vary.lower():
            vary = f'{vary}, {header}' if vary else header
    response.headers['Vary'] = vary
    page_not_found = response.status_code == 404 and response.mimetype == 'text/html'  # an expired share link, a missing page
    if lang == 'en' or (response.status_code != 200 and not page_not_found) or response.is_streamed or response.direct_passthrough:
        return response
    if response.mimetype == 'text/html':
        response.set_data(translate_html(response.get_data(as_text=True), lang))
    elif response.mimetype == 'application/json' and lang in REPORT_CATALOGS:
        data = json.loads(response.get_data(as_text=True))
        localised = _localise_plain(data, lang)
        if localised != data:
            response.set_data(json.dumps(localised, ensure_ascii=False))
    return response


def client_catalog(lang):
    """The catalog as a script for static/site_i18n.js, and a short version for cache busting."""
    import hashlib
    cached = getattr(client_catalog, 'cache', {}).get(lang)
    if cached:
        return cached
    catalog = _catalogs().get(lang)
    if not catalog:
        return None
    patterns, months = _patterns(lang)
    if lang == 'ar':  # the page arrives with its arrows already flipped; flipping again would undo it
        from services.i18n_site_ar import MIRRORED
        catalog = {key: value for key, value in catalog.items() if key not in MIRRORED}
    payload = {'words': catalog, 'months': months,
               'patterns': [[p.pattern, re.sub(r'\\(\d)', r'$\1', r)] for p, r in patterns]}
    if lang == 'ar':
        payload['counts'] = ARABIC_COUNTS  # static/site_i18n.js picks the noun form from the number
    body = 'window.MYSCANNER_I18N=' + json.dumps(payload, ensure_ascii=False, separators=(',', ':')) + ';'
    result = (body, hashlib.sha256(body.encode()).hexdigest()[:10])
    client_catalog.cache = {**getattr(client_catalog, 'cache', {}), lang: result}
    return result
