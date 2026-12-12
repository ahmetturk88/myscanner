"""Readable labels and values for raw evidence keys shown in reports.

'tls_version' -> 'TLS version', 'aaaa_records' -> 'AAAA records', 'has_spf' -> 'SPF'.
MX answers read 'mx.example.net (priority 10)', and a null MX says no mail is accepted.
"""
import re

ACRONYMS = {'ip', 'ipv4', 'ipv6', 'dns', 'dnssec', 'tls', 'ssl', 'mx', 'spf', 'dkim', 'dmarc', 'url', 'urls',
            'ct', 'asn', 'http', 'https', 'tcp', 'rdap', 'whois', 'sha256', 'sha512', 'sha1', 'md5', 'id',
            'ttl', 'cname', 'aaaa', 'txt', 'ns', 'soa', 'caa', 'ptr', 'api', 'uri', 'cn', 'san', 'ocsp',
            'mime', 'pdf', 'exif', 'gps', 'utc', 'ssh', 'smtp', 'hsts', 'csp'}
NAMED = {'a records': 'A records', 'ipv4': 'IPv4', 'ipv6': 'IPv6', 'dnssec': 'DNSSEC'}
NULL_MX = 'Null MX (no mail accepted)'


def label(key):
    """A sentence-case label that keeps acronyms: 'has_spf' -> 'SPF'."""
    words = re.sub(r'([a-z])([A-Z])', r'\1 \2', str(key)).replace('_', ' ').replace('-', ' ').split()
    if len(words) > 1 and words[0].lower() in ('has', 'is'):
        words = words[1:]
    if not words:
        return ''
    text = ' '.join(w.lower() for w in words)
    if text in NAMED:
        return NAMED[text]
    out = [NAMED.get(w.lower(), w.upper() if w.lower() in ACRONYMS else w.lower()) for w in words]
    out[0] = out[0][:1].upper() + out[0][1:]
    return ' '.join(out)


def host(text):
    """A host name without the root dot DNS answers carry."""
    text = str(text).strip()
    return text[:-1] if re.fullmatch(r'[\w.-]+\.', text) else text


def mx(record):
    """One MX answer in words, or None when it isn't one."""
    if not isinstance(record, dict) or 'exchange' not in record:
        return None
    name = host(record.get('exchange') or '')
    if not name or name == '.':
        return NULL_MX
    priority = record.get('preference', record.get('priority'))
    return f'{name} (priority {priority})' if priority is not None else name


def item(value):
    """One list entry as text: an MX answer, a host name, or the value itself."""
    worded = mx(value)
    if worded:
        return worded
    return host(value) if isinstance(value, str) else str(value)
