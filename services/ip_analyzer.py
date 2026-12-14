"""Bounded public-IP metadata and report evidence; never a safety probability."""
import ipaddress
import math
import time
from datetime import datetime, timezone
from services.safe_http import PublicHTTPSession, _public_address, TargetResolutionError, UnsafeTargetError
from requests.exceptions import Timeout, ConnectionError

# Big cloud and hosting networks, by words in their network owner's name (DB-IP), for when AbuseIPDB gives no usage type.
HOSTING_WORDS = ('amazon', 'aws', 'google cloud', 'google llc', 'microsoft', 'azure', 'digitalocean', 'hetzner', 'ovh',
                 'linode', 'akamai', 'vultr', 'choopa', 'contabo', 'netcup', 'alibaba', 'tencent', 'oracle', 'leaseweb',
                 'm247', 'cloudflare', 'fastly', 'hostinger', 'scaleway', 'online s.a.s', 'ionos', '1&1', 'godaddy',
                 'namecheap', 'datacamp', 'cdn77', 'hosting', 'host', 'server', 'cloud', 'data center', 'datacenter',
                 'colocation', 'vps', 'dedicated', 'radore', 'turhost', 'natro', 'veridyen', 'isimtescil', 'gname')
PTR_SECONDS = 3


def hosting_network(org, usage=None):
    """True when the address belongs to a hosting or cloud network, None when there is nothing to tell by."""
    usage = (usage or '').lower()
    if usage:
        return 'hosting' in usage or 'data center' in usage or 'content delivery' in usage
    org = (org or '').lower()
    if not org:
        return None
    return any(word in org for word in HOSTING_WORDS)


def reverse_name(ip):
    """The address's own name (PTR record) from the server's resolver, or None. Bounded: never holds up the lookup."""
    import socket
    from concurrent.futures import ThreadPoolExecutor, TimeoutError as Late
    pool = ThreadPoolExecutor(max_workers=1)
    try:
        name = pool.submit(socket.gethostbyaddr, ip).result(timeout=PTR_SECONDS)[0]
    except (Late, OSError, UnicodeError, ValueError):
        return None
    finally:
        pool.shutdown(wait=False)
    name = name.rstrip('.').lower() if isinstance(name, str) else ''
    return name[:253] if name and name != ip and all(c.isalnum() or c in '.-_' for c in name) else None


def threat_lists(ip, version):
    """{'tor', 'drop', 'feodo', 'usom', 'urlhaus'}: each {'status': 'matched'|'not_found'|'unavailable'} from local copies."""
    from services import ip_lists, urlhaus_feed, usom
    found = ip_lists.check(ip)
    try:
        found['usom'] = usom.check('http://' + (ip if version == 4 else f'[{ip}]') + '/')
    except Exception:
        found['usom'] = {'status': 'unavailable'}
    try:
        found['urlhaus'] = urlhaus_feed.check_host(ip)
    except Exception:
        found['urlhaus'] = {'status': 'unavailable'}
    return {name: {key: value for key, value in (entry or {}).items() if key in ('status', 'id', 'reason')} for name, entry in found.items()}


PRIVATE_ADDRESS = ('This is a private address inside a local network, like a home router or a device on your Wi-Fi. '
                   'Nothing online can look it up. To see what it is, open your router’s list of connected devices.')


RESERVED_ADDRESS = 'This address is reserved and isn’t used on the public internet, so it can’t be looked up.'


def not_public(ip):
    """Why a valid address can't be looked up (a home-network or reserved address exists in millions of places at
    once, so no public source knows it), or None. Asked before the daily allowance is charged (#93)."""
    try:
        address = ipaddress.ip_address(ip.strip().strip('[]'))
    except (ValueError, TypeError, AttributeError):
        return None
    if _public_address(str(address)):
        return None
    return PRIVATE_ADDRESS if address.is_private or address.is_loopback or address.is_link_local else RESERVED_ADDRESS


class IPAnalyzer:
    def __init__(self):
        self.deadline = time.monotonic() + 25
        self.session = PublicHTTPSession(response_limit=1024*1024, deadline=self.deadline)
        self.timeout = 8

    @staticmethod
    def _text(value):
        return value[:512] if isinstance(value, str) and value else None

    def _json(self, url, **kwargs):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError()
        response = self.session.get(url, timeout=min(self.timeout, remaining), allow_redirects=False, **kwargs)
        try:
            if response.status_code != 200:
                error = ValueError()
                error.source_status = response.status_code
                raise error
            data = response.json()
            if not isinstance(data, dict):
                raise ValueError()
            return data
        finally:
            response.close()

    @staticmethod
    def _reason(error):
        if isinstance(error, TargetResolutionError): return 'source_dns_failed'
        if isinstance(error, UnsafeTargetError): return 'source_connection_blocked'
        if isinstance(error, (Timeout, TimeoutError)): return 'source_timeout'
        if isinstance(error, ConnectionError): return 'source_connection_failed'
        code = getattr(error, 'source_status', None)
        if code == 429: return 'rate_limited'
        if code in (401, 403): return 'source_access_denied'
        if type(code) is int: return 'source_http_error'
        return 'source_response_invalid'

    def _get_ip_info(self, ip):
        """Approximate location from the local DB-IP Lite files; the IP never leaves the server."""
        from services import ip_location
        from services.source_switches import source_enabled
        unavailable = {'coverage': {'metadata': 'unavailable'}, 'metadata_source': ip_location.SOURCE}
        if not source_enabled('dbip'):
            return {**unavailable, 'metadata_reason': 'disabled_by_operator'}
        try:
            fields = ip_location.lookup(ip)
        except Exception:
            return {**unavailable, 'metadata_reason': 'source_response_invalid'}
        if fields is None:
            return {**unavailable, 'metadata_reason': 'database_not_installed'}
        return {'coverage': {'metadata': 'assessed'}, 'metadata_source': ip_location.SOURCE,
                'metadata_attribution': ip_location.ATTRIBUTION, **fields,
                'metadata_note': 'Approximate network location; not a person, device or verified owner location.'}

    def _check_abuseipdb(self, ip, key):
        try:
            data = self._json('https://api.abuseipdb.com/api/v2/check', params={'ipAddress':ip,'maxAgeInDays':90}, headers={'Key':key,'Accept':'application/json'})['data']
            if not isinstance(data, dict) or str(ipaddress.ip_address(data.get('ipAddress'))) != ip:
                raise ValueError()
            score, reports = data['abuseConfidenceScore'], data['totalReports']
            if type(score) is not int or not 0 <= score <= 100 or type(reports) is not int or reports < 0:
                raise ValueError()
            result = {'status':'matched' if score > 0 or reports > 0 else 'not_found', 'score':score, 'reports':reports, 'window_days':90, 'source':'AbuseIPDB', 'scope':'Community reports in the requested 90-day window; not an independent malware verdict or universal blocklist.'}
            result['distinct_reporters'] = data.get('numDistinctUsers') if type(data.get('numDistinctUsers')) is int and data['numDistinctUsers'] >= 0 else None
            result['last_reported_at'] = self._text(data.get('lastReportedAt'))
            result['usage_type'] = self._text(data.get('usageType'))
            result['is_tor'] = data.get('isTor') if type(data.get('isTor')) is bool else None
            result['is_whitelisted'] = data.get('isWhitelisted') if type(data.get('isWhitelisted')) is bool else None
            return result
        except Exception as error:
            return {'status':'unavailable','source':'AbuseIPDB','reason':self._reason(error)}

    def analyze_ip(self, ip, abuseipdb_api_key=None):
        try:
            try:
                if not isinstance(ip, str) or len(ip) > 64 or '%' in ip:
                    raise ValueError()
                address = ipaddress.ip_address(ip.strip())
                ip = str(address)
            except (ValueError, TypeError):
                return {'error':'A public IPv4 or IPv6 address is required','verdict':'unknown'}
            reason = not_public(ip)
            if reason:
                return {'error':reason,'verdict':'unknown'}
            result = {'schema_version':2,'ip':ip,'ip_version':address.version,'verdict':'unknown','is_proxy':None,'is_hosting':None,'is_mobile':None,'blacklist_count':None,'blacklist_results':[], 'scope':'Network metadata, local copies of public blocklists and AbuseIPDB community reports; no port scan, target connection, malware execution or safety guarantee.'}
            result.update(self._get_ip_info(ip))
            reputation = self._check_abuseipdb(ip, abuseipdb_api_key) if abuseipdb_api_key else {'status':'not_configured','source':'AbuseIPDB','reason':'api_key_not_configured'}
            result['reputation'] = reputation
            result['lists'] = threat_lists(ip, address.version)
            result['ptr'] = reverse_name(ip)
            result['is_hosting'] = hosting_network(result.get('org'), reputation.get('usage_type'))
            result['is_tor'] = True if result['lists']['tor']['status'] == 'matched' or reputation.get('is_tor') is True else (
                False if result['lists']['tor']['status'] == 'not_found' or reputation.get('is_tor') is False else None)
            result['reputation_status'] = reputation['status']
            result['coverage']['reputation'] = reputation['status']
            if reputation['status'] in ('matched','not_found'):
                result['abuse_score'] = reputation['score']
                result['total_reports'] = reputation['reports']
                # Legacy fields remain null: a report lookup is not a blocklist membership check.
                result['verdict'] = 'reported' if reputation['status'] == 'matched' else 'not_found'
            completed = sum(status in ('assessed','matched','not_found') for status in result['coverage'].values())
            result['assessment'] = {'score':completed*50,'checks_completed':completed,'checks_total':2,'label':'Source coverage','warning':'Source coverage is not a safety score. A returned source may omit individual fields.'}
            result['coverage_status'] = 'completed' if completed == 2 else 'partial'
            result['analyzed_at'] = datetime.now(timezone.utc).isoformat()
            result['findings'] = []
            if reputation['status'] == 'matched':
                score, reports = reputation['score'], reputation['reports']
                if reputation.get('is_whitelisted') is True or score == 0:
                    # Busy shared infrastructure (public DNS, CDNs) collects stray reports that AbuseIPDB itself discounts.
                    reason = 'AbuseIPDB lists this address as whitelisted' if reputation.get('is_whitelisted') is True else 'AbuseIPDB gives these reports a confidence score of 0/100'
                    result['findings'].append({'code':'abuse_reports_discounted','severity':'info','title':'Reports exist, but the provider discounts them','detail':f"AbuseIPDB returned {reports} reports in 90 days. {reason}, which is typical for widely shared infrastructure such as public DNS or CDNs. This is not a safety guarantee."})
                else:
                    result['findings'].append({'code':'abuse_reports','severity':'high' if score >= 50 else 'warning','title':'Elevated provider confidence in abuse reports' if score >= 50 else 'Community abuse reports — review advised','detail':f"AbuseIPDB returned {reports} reports in 90 days and a provider confidence score of {score}/100. Review the source evidence; reports do not prove every use of this shared IP is malicious."})
            result['summary'] = [f"Public IPv{address.version} address {ip}.", f"Network organization: {result.get('org') or result.get('isp') or 'unavailable'}; ASN: {result.get('asn') or 'unavailable'}.", f"Approximate network location: {result.get('country') or 'unavailable'}. This does not locate an individual.", f"AbuseIPDB returned {reputation['reports']} reports in its 90-day window." if reputation['status'] in ('matched','not_found') else 'AbuseIPDB evidence was not available; no reputation conclusion is possible.', 'Metadata and missing reports do not establish safety.']
            return result
        finally:
            self.session.close()

    def analyze_with_tip(self, ip, user_id=None):
        # Compatibility only; local-index coverage is not part of this lookup.
        return self.analyze_ip(ip)
