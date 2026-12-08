"""What threat lists and the name itself say about a domain, without opening its website (domain-evidence-v3).

The link scanner's own reputation checks, run on the domain's home address with no page visit: Türkiye's USOM list,
URLhaus (our copy of its list and its own lookup), Google Web Risk, and the name itself (a copied bank or brand,
swapped letters, scam words, a cheap ending, a machine-made name). Their verdict comes from the same rules the link
scanner uses (services/url_assessment.py), given the registration age the domain lookup already read.

Also here: whether the domain is a known brand's own (services/url_tricks.BRANDS), whether URLhaus recorded malware
links anywhere on it recently, and where its website is hosted (the local DB-IP files; the address never leaves
the server).
"""
from services.url_assessment import ESTABLISHED_DAYS, mapping

NAME_CODES = ('homograph_name', 'lookalike_name', 'brand_in_subdomain', 'brand_in_name')
BUDGET = 20  # seconds for the threat lists, run while the DNS and registration lookups run


def official_brand(domain):
    """The display name of the brand that owns this domain, or None."""
    from services.url_tricks import BRANDS, display, split_host
    _, registrable, shared = split_host(domain)
    if shared or not registrable:
        return None
    for brand, owned in BRANDS.items():
        if registrable in owned:
            return display(brand)
    return None


def hosting(ip):
    """{'ip', 'country', 'country_code', 'org', 'asn'} for the website's address, or None."""
    from services import ip_location
    from services.source_switches import source_enabled
    if not ip or not source_enabled('dbip'):
        return None
    try:
        fields = ip_location.lookup(ip)
    except Exception:
        return None
    if not fields or not (fields.get('country') or fields.get('org')):
        return None
    return {'ip': ip, 'country': fields.get('country'), 'country_code': fields.get('country_code'),
            'org': fields.get('org'), 'asn': fields.get('asn')}


def _status(value):
    value = mapping(value).get('status')
    return value if value in ('matched', 'not_found') else 'unavailable'


def gather(domain):
    """The network part, started first and run while the DNS and registration lookups run: (local, deep, malware host)."""
    from services import urlhaus_feed
    from services.url_analyzer import URLDeepAnalyzer
    analyzer = URLDeepAnalyzer()
    try:
        local, deep = analyzer.reputation_only_analysis('https://' + domain + '/', budget=BUDGET)
    finally:
        analyzer.session.close()
    try:
        malware_host = urlhaus_feed.check_host(domain)['status']
    except Exception:
        malware_host = 'unavailable'
    return local, deep, malware_host


def judge(domain, gathered, age_days=None):
    """{'status', 'verdict', 'codes', 'brand', 'lists', 'malware_host', 'established'} by the link scanner's rules."""
    from services.url_assessment import assess_url
    from services.url_report_view import imitated
    from services.url_tricks import address_signals, display
    local, deep, malware_host = gathered
    deep = dict(deep)
    if isinstance(age_days, int) and not isinstance(age_days, bool) and age_days > 0:
        deep['whois'] = {'age_days': age_days}
    assessment = assess_url(local, deep)
    osint = mapping(deep.get('osint'))
    lists = {'usom': _status(osint.get('usom')), 'web_risk': _status(osint.get('web_risk')),
             'urlhaus': {'matched': 'matched', 'not_found': 'not_found'}.get(osint.get('urlhaus_status'), 'unavailable')}
    codes = [r.get('code') for r in assessment.get('reasons') or [] if isinstance(r, dict) and isinstance(r.get('code'), str)]
    brand = None
    for item in address_signals('https://' + domain + '/'):  # the brand a look-alike name copies, by its display name
        if isinstance(item.get('brand'), str) and item.get('code') in NAME_CODES:
            brand = display(item['brand'].split('.')[0])
            break
    brand = brand or imitated(local, deep) or None
    return {'status': 'assessed' if 'unavailable' not in lists.values() else 'partial',
            'verdict': assessment.get('verdict') if isinstance(assessment.get('verdict'), str) else 'unknown',
            'codes': codes, 'brand': brand if isinstance(brand, str) and len(brand) <= 40 else None,
            'lists': lists, 'malware_host': malware_host,
            'established': isinstance(age_days, int) and not isinstance(age_days, bool) and age_days >= ESTABLISHED_DAYS}


UNAVAILABLE = {'status': 'unavailable', 'verdict': 'unknown', 'codes': [], 'brand': None,
               'lists': {'usom': 'unavailable', 'web_risk': 'unavailable', 'urlhaus': 'unavailable'},
               'malware_host': 'unavailable', 'established': False}


def assess(domain, age_days=None):
    return judge(domain, gather(domain), age_days)
