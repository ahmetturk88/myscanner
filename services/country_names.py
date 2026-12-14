"""Country names in the reader's language ("Canada" -> "كندا", "Kanada") from the Unicode CLDR data that
Babel ships. The location sources (DB-IP) name countries in English only."""
from functools import lru_cache

# English names the location data uses that differ from CLDR's ("Hong Kong SAR China").
ALIASES = {'Turkey': 'TR', 'Hong Kong': 'HK', 'Macao': 'MO', 'Macau': 'MO', 'Palestine': 'PS', 'Myanmar': 'MM',
           'Czech Republic': 'CZ', 'Russian Federation': 'RU', 'Republic of Korea': 'KR', 'Korea, Republic of': 'KR',
           'Ivory Coast': 'CI', "Cote d'Ivoire": 'CI', 'Viet Nam': 'VN', 'Iran, Islamic Republic of': 'IR',
           'Syrian Arab Republic': 'SY', 'The Netherlands': 'NL', 'United States of America': 'US', 'USA': 'US',
           'UK': 'GB', 'Republic of Moldova': 'MD', 'Swaziland': 'SZ', 'Macedonia': 'MK', 'Cape Verde': 'CV',
           'Congo, The Democratic Republic of the': 'CD', 'Republic of the Congo': 'CG', 'Bosnia and Herzegovina': 'BA'}

# CLDR's formal names are long for a report line ("هونغ كونغ الصينية (منطقة إدارية خاصة)").
SHORT = {'HK': {'en': 'Hong Kong', 'ar': 'هونغ كونغ', 'tr': 'Hong Kong'},
         'MO': {'en': 'Macao', 'ar': 'ماكاو', 'tr': 'Makao'}}


@lru_cache(maxsize=4)
def _names(lang):
    try:
        from babel import Locale
        names = Locale.parse(lang).territories
    except Exception:  # Babel missing or an unknown language: names stay as they are
        return {}
    found = {code: name for code, name in names.items() if len(code) == 2 and code.isalpha()}
    found.update({code: short[lang] for code, short in SHORT.items() if lang in short})
    return found


@lru_cache(maxsize=1)
def _codes():
    codes = {name: code for code, name in _names('en').items()}
    codes.update({name: code for code, short in SHORT.items() for name in short.values()})
    codes.update(ALIASES)
    return codes


def english(code, fallback=''):
    """The CLDR English name for a two-letter code, else the name the source gave."""
    return _names('en').get(str(code or '').upper()) or fallback


def localise(name, lang):
    """The country's name in lang, or the name unchanged when it is not a country we know."""
    code = _codes().get(name) if isinstance(name, str) else None
    return _names(lang).get(code, name) if code and lang != 'en' else name
