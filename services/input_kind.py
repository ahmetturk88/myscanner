"""What a person typed into a tool's box, and the tool it belongs to (#92).

Each box checks its own kind of input before anything is charged or looked up:
an IP address typed into the link scanner is sent to IP Lookup, an email address
typed into Domain Lookup to the Email Checker, and so on. The website
(static/input_kind.js) and the app (mobile/src/lib/input-kind.ts) use the same
rules; tests/input_kind_cases.json keeps the three in step.

A link whose host is an IP address (http://1.2.3.4/login) is still a link: it
stays in the link scanner, where an address instead of a name is itself a
warning sign. Only a bare address goes to IP Lookup.
"""
import ipaddress
import re

SCHEME = re.compile(r'^[a-z][a-z0-9+.-]*://', re.I)
EMAIL = re.compile(r'^[^\s@/:]+@[a-z0-9-]+(\.[a-z0-9-]+)+$', re.I)
DOMAIN = re.compile(r'^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\.?$', re.I)
HOST_THEN_MORE = re.compile(r'^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}(?::\d{1,5})?[/?#]', re.I)
IPV4_THEN_MORE = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?[/?#]')
IPV4_PORT = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}$')
IPV4_LIKE = re.compile(r'^\d+(?:\.\d+){1,}$')
IPV6_LIKE = re.compile(r'^\[?[0-9a-f:.]*:[0-9a-f:.]*\]?$', re.I)


def classify(value):
    """'empty', 'ip', 'bad_ip', 'email', 'url', 'domain', 'text' or 'other'."""
    text = value.strip() if isinstance(value, str) else ''
    if not text:
        return 'empty'
    if re.search(r'\s', text):
        return 'text'
    if text.lower().startswith('mailto:'):
        text = text[7:].split('?', 1)[0]
    if SCHEME.match(text) or text.lower().startswith('www.') or HOST_THEN_MORE.match(text) or IPV4_THEN_MORE.match(text) or IPV4_PORT.match(text):
        return 'url'
    bare = text[1:-1] if text.startswith('[') and text.endswith(']') else text
    try:
        if '%' not in bare:  # no zone ids (fe80::1%eth0): the website and the app don't read them either
            ipaddress.ip_address(bare)
            return 'ip'
    except ValueError:
        pass
    if IPV4_LIKE.match(text) or (IPV6_LIKE.match(text) and text.count(':') >= 2):
        return 'bad_ip'
    if EMAIL.match(text):
        return 'email'
    if DOMAIN.match(text):
        return 'domain'
    return 'other'


# What each tool takes. A kind missing here is left to the tool's own checks.
ACCEPTS = {
    'url': {'url', 'domain'},
    'ip': {'ip'},
    'email': {'email'},
    'domain': {'domain', 'url'},
    'subdomain': {'domain', 'url'},
    'ssl': {'domain', 'url'},
    'site': {'domain', 'url'},
}
# The tool for each kind of input.
HOME = {'ip': 'ip', 'bad_ip': 'ip', 'email': 'email', 'url': 'url', 'domain': 'domain', 'text': 'message'}
SAYS = {
    'ip': 'This is an IP address. IP Lookup is the tool for it.',
    'email': 'This is an email address. Email Checker is the tool for it.',
    'url': 'This is a link. URL Scanner is the tool for it.',
    'domain': 'This is a domain name. Domain Lookup is the tool for it.',
    'message': 'This looks like a message, not a link. Message Check is the tool for it.',
}
BAD_IP = 'This isn’t a valid IP address. Each of the four numbers goes from 0 to 255, like 8.8.8.8.'
PAGES = {'ip': '/ip-check', 'email': '/email-check', 'url': '/', 'domain': '/domain-lookup', 'message': '/message-check'}
# Quota service names (services/permissions.py) for the tools above.
SERVICES = {'url_analyzer': 'url', 'ip_check': 'ip', 'email_check': 'email', 'domain_lookup': 'domain',
            'subdomain_finder': 'subdomain', 'ssl_check': 'ssl', 'site_scan': 'site'}


def mismatch(tool, value):
    """None when `value` suits `tool`; otherwise {'error', 'wrong_tool': {'kind', 'tool', 'page'}}."""
    accepts = ACCEPTS.get(SERVICES.get(tool, tool))
    if accepts is None:
        return None
    kind = classify(value)
    if kind in accepts or kind in ('empty', 'other'):
        return None
    name = SERVICES.get(tool, tool)
    if kind == 'bad_ip':
        return {'error': BAD_IP, 'wrong_tool': {'kind': kind, 'tool': None, 'page': None}} if name in ('ip', 'url') else None
    if kind == 'text' and name != 'url':
        return None  # words in a name or address box: the tool's own check says what it needs
    home = HOME[kind]
    if home in accepts:
        return None
    return {'error': SAYS[home], 'wrong_tool': {'kind': kind, 'tool': home, 'page': PAGES[home]}}
