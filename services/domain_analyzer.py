"""Read-only domain metadata. Coverage never represents safety."""
import ipaddress
import re
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit
from services.safe_http import PublicHTTPSession, normalize_url, TargetResolutionError, UnsafeTargetError
from requests.exceptions import Timeout, ConnectionError, HTTPError

KINDS = {1: 'A', 28: 'AAAA', 15: 'MX', 2: 'NS', 16: 'TXT', 5: 'CNAME', 6: 'SOA'}

def nxdomain_answers(evidence):
    return bool(evidence) and all(v.get('status') == 'not_found' for v in evidence.values())


def mapping_status(spf):
    status = spf.get('status') if isinstance(spf, dict) else None
    return status if status in ('published', 'multiple_records', 'not_found') else 'unavailable'


# #125: say why a name can't be looked up instead of a bare "not valid".
RESERVED_SUFFIXES = ('.local', '.localhost', '.internal', '.test', '.invalid')
RESERVED_ERROR = ('This name is reserved for testing or internal networks and can never be registered on the internet, '
                  'so there is nothing to look up. Enter a real domain, like example.com.')
NOT_A_DOMAIN_ERROR = 'This doesn’t look like a domain name. Enter one like example.com.'


NOT_A_SITE_ERROR = 'This doesn’t look like a domain or website link. Enter one like example.com.'
PRIVATE_ERROR = 'This address belongs to a private or internal network, so it isn’t checked.'


def site_input_problem(text):
    """#130: why a domain or link can't be checked, in plain words, or None to go ahead. The network policy still
    decides; this only picks the message."""
    raw = re.sub(r'^[a-z][a-z0-9+.-]*://', '', text.strip(), flags=re.I)
    netloc = re.split(r'[/?#]', raw, maxsplit=1)[0]
    if '@' in netloc:
        return NOT_A_SITE_ERROR  # a name and password before the address
    host = netloc
    host = (host[1:host.index(']')] if host.startswith('[') and ']' in host else host.split(':')[0]).lower().rstrip('.')
    if not host:
        return NOT_A_SITE_ERROR
    if host == 'localhost' or host.endswith(('.localhost', '.local', '.internal')):
        return PRIVATE_ERROR
    if host.endswith(RESERVED_SUFFIXES):
        return RESERVED_ERROR
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return None if address.is_global else PRIVATE_ERROR
    try:
        ascii_host = host.encode('idna').decode('ascii')
    except UnicodeError:
        return NOT_A_SITE_ERROR
    labels = ascii_host.split('.')
    if len(labels) < 2 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in labels):
        return NOT_A_SITE_ERROR
    return None


class ReservedName(ValueError):
    """A special-use name (RFC 6761 and similar) that no registry will ever hold."""


class DomainAnalyzer:
    def __init__(self):
        self.deadline = time.monotonic() + 30
        self.session = PublicHTTPSession(response_limit=1024*1024, deadline=self.deadline)
        self.timeout = 5
        self.dns_evidence = {}

    def _json(self, url, params):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError()
        response = self.session.get(url, params=params, timeout=min(self.timeout, remaining), allow_redirects=False)
        try:
            response.raise_for_status()
            if response.status_code != 200:
                raise ValueError()
            data = response.json()
            if not isinstance(data, dict):
                raise ValueError()
            return data
        finally:
            response.close()

    @staticmethod
    def normalize(domain):
        if not isinstance(domain, str) or len(domain) > 2048 or '#' in domain:
            raise ValueError()
        parts = urlsplit(normalize_url(domain.strip()))
        host = parts.hostname
        if parts.path != '/' or parts.query or parts.fragment or parts.port not in (None, 80, 443):
            raise ValueError()
        if host and host.rstrip('.').endswith(RESERVED_SUFFIXES):
            raise ReservedName()
        if not host or len(host) > 253 or '.' not in host:
            raise ValueError()
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError()
        if any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in host.split('.')):
            raise ValueError()
        return host

    def _get_dns_records(self, domain):
        records = []
        self.dns_evidence = {}
        for kind in KINDS.values():
            try:
                data = self._dns_json(domain, kind)
                if type(data.get('Status')) is not int or data['Status'] not in (0, 3):
                    raise ValueError()
                answers = data.get('Answer', [])
                if not isinstance(answers, list):
                    raise ValueError()
                parsed = []
                for answer in answers[:30]:
                    if not isinstance(answer, dict) or not isinstance(answer.get('data'), str) or type(answer.get('type')) is not int:
                        raise ValueError()
                    rr = {'type': KINDS.get(answer['type'], str(answer['type'])), 'value': answer['data'][:4096], 'name': str(answer.get('name', domain))[:253], 'ttl': answer.get('TTL') if type(answer.get('TTL')) is int else None}
                    parsed.append(rr)
                    if rr not in records:
                        records.append(rr)
                status = 'not_found' if data['Status'] == 3 else ('completed' if parsed else 'no_record')
                self.dns_evidence[kind] = {'status': status, 'records': parsed, 'dnssec_validated': data.get('AD') is True, 'limited': len(answers) > 30}
            except Exception as error:
                self.dns_evidence[kind] = {'status': 'unavailable', 'records': [], 'reason': self._failure_reason(error)}
        return records, 'assessed' if all(v['status'] != 'unavailable' for v in self.dns_evidence.values()) else 'unavailable'

    @staticmethod
    def _failure_reason(error):
        if isinstance(error, TargetResolutionError):
            return 'resolver_connection_dns_failed'
        if isinstance(error, UnsafeTargetError):
            return 'resolver_connection_blocked'
        if isinstance(error, (Timeout, TimeoutError)):
            return 'source_timeout'
        if isinstance(error, HTTPError):
            return 'source_http_error'
        if isinstance(error, ConnectionError):
            return 'source_connection_failed'
        return 'source_response_invalid'

    def _dns_json(self, domain, kind):
        # One bounded retry for transient transport failures; never bypass policy.
        try:
            return self._json('https://dns.google/resolve', {'name': domain, 'type': kind})
        except (TargetResolutionError, Timeout, ConnectionError) as error:
            if isinstance(error, UnsafeTargetError) and not isinstance(error, TargetResolutionError):
                raise
            if self.deadline - time.monotonic() < 2:
                raise
            return self._json('https://dns.google/resolve', {'name': domain, 'type': kind})

    @staticmethod
    def spf_observation(domain, evidence):
        txt = evidence.get('TXT', {})
        values = []
        for row in txt.get('records', []):
            if row.get('type') != 'TXT' or str(row.get('name', '')).lower().rstrip('.') != domain:
                continue
            raw = row.get('value', '')
            # DNS TXT presentation can contain multiple quoted chunks in one RR.
            chunks = re.findall(r'"((?:[^"\\]|\\.)*)"', raw)
            value = ''.join(chunks) if raw.startswith('"') and chunks else raw
            if re.match(r'^v=spf1(?:\s|$)', value, re.I) and value not in values:
                values.append(value)
        return {'status': 'multiple_records' if len(values) > 1 else ('published' if values else ('unavailable' if txt.get('status') == 'unavailable' else 'not_found')), 'records': values, 'scope': 'Exact-domain TXT record count only; no sender-IP or full SPF policy evaluation.'}

    def _get_whois_info(self, domain):
        try:
            bootstrap = self._json('https://data.iana.org/rdap/dns.json', {})
            matches = []
            for suffixes, endpoints in bootstrap.get('services', []):
                for suffix in suffixes:
                    if domain == suffix or domain.endswith('.' + suffix):
                        matches.append((len(suffix), endpoints))
            if not matches:
                return {'_whois_status': 'unavailable', '_no_rdap': True, 'registration_source': 'RDAP'}
            suffix_length, endpoints = max(matches, key=lambda row: row[0])
            endpoint = next(u for u in endpoints if isinstance(u, str) and u.startswith('https://'))
            # #131: a registry holds only the registered name (badssl.com), not its subdomains (expired.badssl.com),
            # so on "not found" the parent names are asked, at most three, never the suffix itself.
            labels = domain.split('.')
            suffix_labels = domain[len(domain) - suffix_length:].count('.') + 1
            candidates = ['.'.join(labels[i:]) for i in range(len(labels) - suffix_labels)][:3]
            if nxdomain_answers(self.dns_evidence):
                # A name missing from DNS is an unregistered name, not a subdomain: asking its parent could reach a
                # registry-level name such as co.uk.
                candidates = candidates[:1]
            data, holder = None, domain
            for holder in candidates:
                try:
                    data = self._json(endpoint.rstrip('/') + '/domain/' + holder, {})
                    break
                except HTTPError as error:
                    if getattr(getattr(error, 'response', None), 'status_code', None) != 404 or holder == candidates[-1]:
                        raise
            if data.get('objectClassName') != 'domain' or str(data.get('ldhName', '')).lower().rstrip('.') != holder:
                raise ValueError()
            dates = {}
            for event in data.get('events') or []:
                if isinstance(event, dict) and isinstance(event.get('eventDate'), str):
                    dates[event.get('eventAction')] = event['eventDate']
            registrar = None
            for entity in data.get('entities') or []:
                if isinstance(entity, dict) and 'registrar' in (entity.get('roles') or []):
                    vcard = entity.get('vcardArray') or []
                    if len(vcard) == 2 and isinstance(vcard[1], list):
                        registrar = next((v[3] for v in vcard[1] if isinstance(v, list) and len(v) == 4 and v[0] == 'fn' and isinstance(v[3], str)), None)
            result = {'_whois_status': 'assessed', 'registration_source': 'RDAP', 'registrar': registrar,
                      **({'registered_domain': holder} if holder != domain else {}), 'created': dates.get('registration'), 'expires': dates.get('expiration'), 'whois_updated': dates.get('last changed'), 'nameservers': [n['ldhName'] for n in (data.get('nameservers') or [])[:20] if isinstance(n, dict) and isinstance(n.get('ldhName'), str)], 'status': [s for s in (data.get('status') or [])[:20] if isinstance(s, str)]}
            now = datetime.now(timezone.utc)
            for field, target in (('created', 'age_days'), ('expires', 'days_until_expiry')):
                try:
                    date = datetime.fromisoformat(result[field].replace('Z', '+00:00'))
                    if date.tzinfo is None:
                        date = date.replace(tzinfo=timezone.utc)
                    delta = (now-date).days if field == 'created' else (date-now).days
                    result[target] = delta if field != 'created' or delta >= 0 else None
                except (ValueError, TypeError, AttributeError):
                    result[target] = None
            return result
        except HTTPError as error:
            # RDAP answers 404 for a name the registry does not hold.
            status = getattr(getattr(error, 'response', None), 'status_code', None)
            return {'_whois_status': 'not_found' if status == 404 else 'unavailable', 'registration_source': 'RDAP'}
        except Exception:
            return {'_whois_status': 'unavailable', 'registration_source': 'RDAP'}

    def analyze_domain(self, domain):
        try:
            try:
                domain = self.normalize(domain)
            except ReservedName:
                return {'error': RESERVED_ERROR, 'verdict': 'unknown'}
            except Exception:
                return {'error': NOT_A_DOMAIN_ERROR, 'verdict': 'unknown'}
            result = {'schema_version': 2, 'domain': domain, 'registrar': None, 'created': None, 'expires': None, 'ip': None, 'country': None, 'isp': None, 'nameservers': [], 'verdict': 'unknown', 'scope': 'DNS and registration metadata only. No website, malware, mailbox or ownership verification.'}
            from concurrent.futures import ThreadPoolExecutor
            from services import domain_reputation
            pool = ThreadPoolExecutor(max_workers=1)
            # The threat lists run alongside DNS and registration; none of them opens the website.
            started = time.monotonic()
            gathering = pool.submit(domain_reputation.gather, domain)
            result['dns'], dns_status = self._get_dns_records(domain)
            result['dns_evidence'] = self.dns_evidence
            result['spf_observation'] = self.spf_observation(domain, self.dns_evidence)
            result['findings'] = []
            if result['spf_observation']['status'] == 'multiple_records':
                result['findings'].append({'severity': 'warning', 'code': 'multiple_spf', 'title': 'Multiple SPF records published', 'detail': 'More than one SPF TXT record was observed for this domain. SPF record selection returns PermError; consolidate authorized senders into one policy after reviewing your mail configuration.'})
            result.update(self._get_whois_info(domain))
            registration_status = result.pop('_whois_status')
            no_rdap = result.pop('_no_rdap', False)
            if no_rdap and not nxdomain_answers(self.dns_evidence) and self.deadline - time.monotonic() > 8:
                fallback = self._whois_age(domain)  # registries without RDAP (.tr among them) still answer WHOIS
                if fallback:
                    result.update(fallback)
                    registration_status = 'assessed'
            result['coverage'] = {'dns': dns_status, 'whois': registration_status}
            completed = sum(v['status'] != 'unavailable' for v in self.dns_evidence.values()) + (registration_status in ('assessed', 'not_found'))
            # Every lookup answering NXDOMAIN means the name itself is absent from DNS.
            nxdomain = bool(self.dns_evidence) and all(v['status'] == 'not_found' for v in self.dns_evidence.values())
            result['domain_status'] = 'not_found' if nxdomain else 'found'
            if nxdomain:
                result['verdict'] = 'no_domain'
                result['findings'].append({'severity': 'warning', 'code': 'nxdomain', 'title': 'This domain does not exist in DNS',
                                           'detail': 'Every DNS lookup answered NXDOMAIN' + (' and the registry has no registration record' if registration_status == 'not_found' else '') + '. Nothing can be reached at this name; check the spelling.'})
            result['assessment'] = {'checks_completed': completed, 'checks_total': 8, 'score': round(completed / 8 * 100), 'label': 'Metadata coverage', 'warning': 'Coverage is not a safety score.'}
            result['coverage_status'] = 'completed' if completed == 8 else 'partial'
            result['ip'] = next((r['value'] for r in result['dns'] if r['type'] == 'A'), None)
            if nxdomain:
                result['reputation'] = {'status': 'not_applicable'}
            else:
                try:
                    result['reputation'] = domain_reputation.judge(domain, gathering.result(timeout=max(1, started + domain_reputation.BUDGET + 5 - time.monotonic())), result.get('age_days'))
                except Exception:
                    result['reputation'] = dict(domain_reputation.UNAVAILABLE)
                result['official_brand'] = domain_reputation.official_brand(domain)
                result['hosting'] = domain_reputation.hosting(result['ip'])
                result['email_protection'] = self._email_protection(domain, result['spf_observation'])
                result['dnssec'] = any(v.get('dnssec_validated') is True for v in self.dns_evidence.values())
            pool.shutdown(wait=False)
            result['analyzed_at'] = datetime.now(timezone.utc).isoformat()
            registration_line = {'assessed': 'Registration data is available.', 'not_found': 'The registry returned no registration record for this name.'}.get(registration_status, 'Registration data could not be retrieved; this does not mean the domain is unregistered.')
            if nxdomain:
                result['summary'] = [f"Metadata lookup for {domain}.", 'The domain does not exist in DNS (NXDOMAIN) for any record type.', registration_line, 'No website or mail server can be reached at this name.', 'Check the spelling of the domain.']
            else:
                result['summary'] = [f"Metadata lookup for {domain}.", f"{completed} of 8 metadata checks returned usable responses.", f"{len(result['dns'])} DNS observations were returned; absence and outages are distinguished.", registration_line, 'These observations do not establish that the domain is safe.']
            return result
        finally:
            self.session.close()

    def _whois_age(self, domain):
        """Registration dates from WHOIS, for registries with no RDAP service; None when it doesn't answer."""
        try:
            import whois
            record = whois.whois(domain, timeout=6)
            created = record.creation_date[0] if isinstance(record.creation_date, list) else record.creation_date
            expires = record.expiration_date[0] if isinstance(record.expiration_date, list) else record.expiration_date
            if not isinstance(created, datetime):
                return None
            now = datetime.now(timezone.utc)
            created = created if created.tzinfo else created.replace(tzinfo=timezone.utc)
            found = {'registration_source': 'WHOIS', 'created': created.isoformat(), 'age_days': max(0, (now - created).days),
                     'registrar': record.registrar[:120] if isinstance(record.registrar, str) else None}
            if isinstance(expires, datetime):
                expires = expires if expires.tzinfo else expires.replace(tzinfo=timezone.utc)
                found.update(expires=expires.isoformat(), days_until_expiry=(expires - now).days)
            return found
        except Exception:
            return None

    def _email_protection(self, domain, spf):
        """{'spf', 'dmarc'}: whether others can send email in this domain's name ('reject', 'quarantine', 'none',
        'missing' or 'unavailable' for DMARC)."""
        dmarc = 'unavailable'
        try:
            data = self._dns_json('_dmarc.' + domain, 'TXT')
            if type(data.get('Status')) is int and data['Status'] in (0, 3):
                values = []
                for answer in data.get('Answer') or []:
                    raw = answer.get('data', '') if isinstance(answer, dict) and isinstance(answer.get('data'), str) else ''
                    chunks = re.findall(r'"((?:[^"\\]|\\.)*)"', raw)
                    values.append(''.join(chunks) if raw.startswith('"') and chunks else raw)
                records = [v for v in values if v.lower().replace(' ', '').startswith('v=dmarc1')]
                dmarc = 'missing'
                if len(records) == 1:
                    tags = {k.strip().lower(): v.strip().lower() for k, _, v in (p.partition('=') for p in records[0].split(';')) if v}
                    dmarc = tags.get('p') if tags.get('p') in ('reject', 'quarantine', 'none') else 'missing'
        except Exception:
            dmarc = 'unavailable'
        return {'spf': mapping_status(spf), 'dmarc': dmarc}

    def analyze_with_tip(self, domain, user_id=None):
        # Retained compatibility: a metadata lookup does not imply reputation checks.
        return self.analyze_domain(domain)
