""""About this tool" for each tool page: what it is, what it does, its features,
when to use it, what it does not do, and a full explanation behind a button.

The text lives in services/tool_about.json, in English, Arabic and Turkish.
The app shows the same file (mobile/src/lib/tool-about.json; a test keeps the
two copies equal). It is written in each language rather than translated after
rendering, so the section is marked translate="no" on the page."""
import json
from functools import lru_cache
from pathlib import Path

HEADINGS = {
    'en': {'about': 'About this tool', 'does': 'What it does', 'features': 'Features', 'when': 'When to use it',
           'limits': 'What it doesn’t do', 'full': 'The full explanation', 'open': 'Read the full explanation'},
    'ar': {'about': 'عن هذه الأداة', 'does': 'ماذا تفعل', 'features': 'ميزاتها', 'when': 'متى تستخدمها',
           'limits': 'ما لا تفعله', 'full': 'الشرح الكامل', 'open': 'اقرأ الشرح الكامل'},
    'tr': {'about': 'Bu araç hakkında', 'does': 'Ne yapar', 'features': 'Özellikleri', 'when': 'Ne zaman kullanılır',
           'limits': 'Ne yapmaz', 'full': 'Ayrıntılı açıklama', 'open': 'Ayrıntılı açıklamayı oku'},
}
PARTS = ('does', 'features', 'when', 'limits')


@lru_cache(maxsize=1)
def texts():
    return json.loads((Path(__file__).with_name('tool_about.json')).read_text(encoding='utf-8'))


def tool_about(tool, lang):
    """The section for one tool in one language (English when the language has none), or None."""
    entry = texts().get(tool)
    if not entry:
        return None
    lang = lang if lang in entry and lang in HEADINGS else 'en'
    about = entry[lang]
    return {'lang': lang, 'tool': tool, 'name': about['name'], 'line': about['line'], 'full': about['full'],
            'heads': HEADINGS[lang],
            'parts': [(part, HEADINGS[lang][part], about[part]) for part in PARTS if about.get(part)]}
