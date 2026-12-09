"""One verified, pinned TLS connection; no synthetic certificate-lifetime grade.

ssl-evidence-v3 adds three bounded observations after a verified handshake:
whether the server still accepts TLS 1.0 or 1.1, whether plain http moves to
https and sends HSTS, and what the certificate itself says (validation type,
key, signature, issue date). Revocation (OCSP/CRL) stays unchecked on purpose:
its addresses come from the certificate, so the site would choose where we connect.
"""
import hashlib
import re
import ssl
import socket
import time
import warnings
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlsplit
from datetime import datetime, timezone
import requests
from services.safe_http import validate_public_url, normalize_url, public_connection, UnsafeTargetError, TargetResolutionError

# OpenSSL verify codes mapped to the check they fail and a plain explanation.
VERIFY_REASONS = {
    9: ('not_yet_valid', 4, 'Certificate is not yet valid', 'The certificate validity period has not started yet.'),
    10: ('expired', 4, 'Certificate has expired', 'The certificate validity period has ended. Browsers will warn visitors.'),
    18: ('self_signed', 2, 'Self-signed certificate', 'The certificate is signed by itself, not by a trusted certificate authority.'),
    19: ('self_signed_chain', 2, 'Untrusted root in chain', 'The chain ends in a self-signed root that is not in the trusted store.'),
    20: ('untrusted_issuer', 2, 'Issuer not trusted', 'The issuing certificate could not be found or is not trusted.'),
    21: ('incomplete_chain', 2, 'Incomplete certificate chain', 'The server did not send the intermediate certificates needed to verify it.'),
    23: ('revoked', 2, 'Certificate revoked', 'The certificate has been revoked by its issuer.'),
    62: ('hostname_mismatch', 3, 'Hostname does not match', 'The certificate was not issued for this hostname.'),
}


PROBE_TIMEOUT = 6
# OpenSSL: unable to get the issuer certificate locally / unable to verify the first certificate.
INCOMPLETE_CHAIN_CODES = (20, 21)
# The server refused our modern offer outright (no shared protocol or cipher), not a network failure.
LEGACY_ONLY_REASONS = ('SSLV3_ALERT_HANDSHAKE_FAILURE', 'TLSV1_ALERT_PROTOCOL_VERSION', 'NO_SHARED_CIPHER',
                       'UNSUPPORTED_PROTOCOL', 'TLSV1_ALERT_INSUFFICIENT_SECURITY')
# Some sites answer scripts differently (or not at all); ask the way a browser does.
BROWSER = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36'}
LEGACY_VERSIONS = (('TLSv1', ssl.TLSVersion.TLSv1), ('TLSv1.1', ssl.TLSVersion.TLSv1_1))
# CA/Browser Forum certificate policy identifiers.
VALIDATION_POLICIES = {'2.23.140.1.1': 'extended', '2.23.140.1.2.2': 'organization',
                       '2.23.140.1.2.3': 'individual', '2.23.140.1.2.1': 'domain'}
HSTS_LONG = 180 * 86400
NEW_CERTIFICATE_DAYS = 3
WEAK_HASHES = ('md5', 'sha1')
# Errors raised by our own TLS library when it can't offer an old version at all.
LOCAL_REFUSALS = ('NO_PROTOCOLS_AVAILABLE', 'NO_CIPHERS_AVAILABLE', 'UNSUPPORTED_PROTOCOL_VERSION')


def legacy_protocols(host, port=443, timeout=PROBE_TIMEOUT):
    """Try a bare handshake with each old TLS version; nothing is sent after it."""
    accepted, tested = [], []
    for label, version in LEGACY_VERSIONS:
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.set_ciphers('DEFAULT:@SECLEVEL=0')
            with warnings.catch_warnings():  # old versions are deprecated; we only probe for them
                warnings.simplefilter('ignore', DeprecationWarning)
                context.minimum_version = context.maximum_version = version
        except (ValueError, ssl.SSLError):
            continue
        try:
            with public_connection(host, port=port, timeout=timeout) as connection:
                with context.wrap_socket(connection, server_hostname=host) as tls:
                    if tls.version() == label:
                        accepted.append(label)
            tested.append(label)
        except UnsafeTargetError:
            raise
        except (ssl.SSLEOFError, ssl.SSLZeroReturnError, ConnectionResetError):
            tested.append(label)
        except ssl.SSLError as error:
            if getattr(error, 'reason', None) not in LOCAL_REFUSALS:
                tested.append(label)
        except (OSError, TimeoutError):
            pass
    status = 'completed' if len(tested) == len(LEGACY_VERSIONS) else 'partial' if tested else 'unavailable'
    return {'status': status, 'tested': tested, 'legacy_accepted': accepted}


def parse_hsts(value):
    if not isinstance(value, str):
        return None
    parts = [p.strip().lower() for p in value.split(';')]
    found = next((re.fullmatch(r'max-age\s*=\s*"?(\d{1,12})"?', p) for p in parts if p.startswith('max-age')), None)
    if not found:
        return None
    return {'max_age': int(found.group(1)), 'include_subdomains': 'includesubdomains' in parts, 'preload': 'preload' in parts}


def _same_site(host, other):
    other = (other or '').lower().rstrip('.')
    return other == host or other == 'www.' + host or host == 'www.' + other


def _hops(http, url, timeout, limit=5):
    """Follow redirects one hop at a time, keeping each hop's status and headers but never its body."""
    from services.safe_http import ResponseTooLarge
    steps = []
    for _ in range(limit + 1):
        try:
            response = http.get(url, timeout=timeout, allow_redirects=False, headers=BROWSER)
        except ResponseTooLarge as error:  # a big page still answered; its headers are all we need
            response = error.response
        steps.append((url, response.status_code, response.headers))
        location = response.headers.get('Location') if 300 <= response.status_code < 400 else None
        if not location:
            break
        url = urljoin(url, location)
        if urlsplit(url).scheme not in ('http', 'https'):
            break
    return steps


def https_policy(host, session=None, timeout=PROBE_TIMEOUT):
    """Follow http://host/ to where it lands; read HSTS from this site's own https answers."""
    from services.safe_http import PublicHTTPSession
    http = session or PublicHTTPSession(response_limit=64 * 1024)
    http.set_deadline(time.monotonic() + 2 * timeout)
    result = {'status': 'unavailable', 'http_available': None, 'redirects_to_https': None, 'served_over_http': None, 'hsts': None}
    steps = []
    try:
        steps = _hops(http, f'http://{host}/', timeout)
        final_url, final_status, _ = steps[-1]
        result['http_available'] = True
        result['redirects_to_https'] = urlsplit(final_url).scheme == 'https'
        result['served_over_http'] = urlsplit(final_url).scheme == 'http' and final_status < 400
    except UnsafeTargetError:
        raise
    except requests.exceptions.SSLError:  # a redirect to a broken https address: say nothing about it
        return result
    except requests.exceptions.ConnectionError:
        result['http_available'] = False
    except requests.exceptions.RequestException:
        return result
    own = [headers for url, _, headers in steps if urlsplit(url).scheme == 'https' and _same_site(host, urlsplit(url).hostname)]
    if not own:
        try:
            own = [headers for _, _, headers in _hops(http, f'https://{host}/', timeout, limit=1)]
        except UnsafeTargetError:
            raise
        except requests.exceptions.RequestException:
            return result
    found = [parse_hsts(headers.get('Strict-Transport-Security')) for headers in own]
    result['hsts'] = next((h for h in found if h), None)
    result['status'] = 'completed'
    return result


def certificate_profile(binary, now=None):
    """Facts printed in the certificate: who was checked, key size, signature hash, issue date."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa
    cert = x509.load_der_x509_certificate(binary)
    try:
        policies = [p.policy_identifier.dotted_string for p in cert.extensions.get_extension_for_class(x509.CertificatePolicies).value]
    except x509.ExtensionNotFound:
        policies = []
    validation = next((VALIDATION_POLICIES[p] for p in policies if p in VALIDATION_POLICIES), 'unknown')
    organization = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    key = cert.public_key()
    key_type = 'RSA' if isinstance(key, rsa.RSAPublicKey) else 'EC' if isinstance(key, ec.EllipticCurvePublicKey) \
        else 'DSA' if isinstance(key, dsa.DSAPublicKey) else type(key).__name__.replace('PublicKey', '').lstrip('_')
    bits = getattr(key, 'key_size', None)
    digest = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None
    weak_key = (key_type in ('RSA', 'DSA') and isinstance(bits, int) and bits < 2048) or (key_type == 'EC' and isinstance(bits, int) and bits < 256)
    now = now or datetime.now(timezone.utc)
    return {'validation': validation, 'organization': str(organization[0].value)[:120] if organization and validation != 'domain' else None,
            'key_type': key_type, 'key_bits': bits, 'signature_hash': digest,
            'weak_key': weak_key, 'weak_signature': digest in WEAK_HASHES,
            'issued_days_ago': int((now - cert.not_valid_before_utc).total_seconds() // 86400)}


def _hostname_matches(host, names):
    host = host.lower().rstrip('.')
    for name in names:
        name = name.lower().rstrip('.')
        if name == host or (name.startswith('*.') and '.' in host and host.split('.', 1)[1] == name[2:]):
            return True
    return False


def _profile(binary):
    try:
        return certificate_profile(binary)
    except Exception:
        return None


def _bounded(function, *args):
    try:
        return function(*args)
    except Exception:  # includes a redirect into a private address
        return {'status': 'unavailable'}


class SSLAnalyzer:
    def extra_observations(self, host):
        """Old-version probe and the http/HSTS check, run side by side so the wait stays short."""
        with ThreadPoolExecutor(max_workers=2) as pool:
            legacy = pool.submit(_bounded, legacy_protocols, host)
            policy = pool.submit(_bounded, https_policy, host)
            return legacy.result(), policy.result()

    def _context(self, legacy=False, verify=True):
        context = ssl.create_default_context()
        if not verify:
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        if legacy or not verify:
            context.set_ciphers('DEFAULT:@SECLEVEL=0')
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', DeprecationWarning)
                context.minimum_version = ssl.TLSVersion.TLSv1
        return context

    def _handshake(self, host, context):
        for attempt in (1, 2):
            try:
                with public_connection(host, timeout=8) as connection:
                    with context.wrap_socket(connection, server_hostname=host) as tls:
                        return tls.getpeercert(), tls.getpeercert(binary_form=True), tls.version(), tls.cipher()
            except (ConnectionResetError, ssl.SSLEOFError):
                if attempt == 2:  # one retry: some servers drop a connection now and then
                    raise

    def _complete_chain(self, host, error, legacy=False):
        """Retry a chain that lacks its intermediate with the public intermediate list, as browsers do.

        The retry keeps hostname checking and must still end at a root in our own trust store.
        """
        from services import intermediate_certs
        if getattr(error, 'verify_code', None) not in INCOMPLETE_CHAIN_CODES or not intermediate_certs.available():
            return None
        try:
            leaf = self._handshake(host, self._context(verify=False))[1]
            pems = intermediate_certs.issuers_for(leaf)
            if not pems:
                return None
            context = self._context(legacy=legacy)
            context.verify_flags &= ~getattr(ssl, 'VERIFY_X509_PARTIAL_CHAIN', 0)  # an intermediate is never an anchor
            context.load_verify_locations(cadata=pems)
            return self._handshake(host, context)
        except UnsafeTargetError:
            raise
        except Exception:
            return None

    def _unverified_details(self, host):
        """Read the presented certificate without trusting it, to explain a failed verification."""
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        context = self._context(verify=False)
        with public_connection(host, timeout=8) as connection:
            with context.wrap_socket(connection, server_hostname=host) as tls:
                binary = tls.getpeercert(binary_form=True)
                version, cipher = tls.version(), tls.cipher()
        cert = x509.load_der_x509_certificate(binary)
        def name(value):
            for oid in (NameOID.ORGANIZATION_NAME, NameOID.COMMON_NAME):
                attrs = value.get_attributes_for_oid(oid)
                if attrs:
                    return str(attrs[0].value)
            return 'Not provided'
        try:
            sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            names = [str(v) for v in sans.get_values_for_type(x509.DNSName)][:100]
        except x509.ExtensionNotFound:
            names = []
        before, after = cert.not_valid_before_utc, cert.not_valid_after_utc
        return {'issuer': name(cert.issuer), 'subject': name(cert.subject), 'valid_from': before.isoformat(), 'valid_until': after.isoformat(),
                'expiry_date': after.date().isoformat(), 'days_remaining': int((after - datetime.now(timezone.utc)).total_seconds() // 86400),
                'serial_number': format(cert.serial_number, 'X'), 'certificate_sha256': hashlib.sha256(binary).hexdigest(), 'subject_names': names,
                'self_signed': cert.issuer == cert.subject, 'tls_version': version, 'certificate_profile': _profile(binary),
                'cipher': {'name': cipher[0], 'protocol_label': cipher[1], 'secret_bits': cipher[2]} if cipher else None,
                '_before': before, '_after': after}

    def analyze_certificate(self, domain):
        if not isinstance(domain,str) or not domain.strip() or len(domain)>2048:
            raise ValueError('Provide a domain or HTTPS URL of at most 2048 characters')
        normalized=normalize_url(domain.strip())
        parsed=urlsplit(normalized)
        if parsed.port not in (None,80,443):raise ValueError('Only standard website ports are supported')
        host=parsed.hostname
        checks=[{'name':name,'status':'unavailable'} for name in
                ('Public target','Verified handshake','Chain trust','Hostname identity','Validity period','Negotiated TLS','Certificate details',
                 'Legacy protocols','HTTPS enforcement','Certificate profile')]
        checks[0]['status']='unavailable'
        report={'schema_version':3,'policy_version':'ssl-evidence-v3','domain':host,'port':443,'status':'unavailable','valid':None,'grade':None,
                'scope':'One verified TLS handshake on port 443, a probe for TLS 1.0 and 1.1, and one home-page request for the http redirect and HSTS. Not a website safety assessment or an exhaustive TLS configuration audit.',
                'checks':checks,'findings':[],'analyzed_at':datetime.now(timezone.utc).isoformat(),
                'not_checked':['Every supported cipher suite','OCSP/CRL revocation status','Certificate transparency completeness','HTTP security headers other than HSTS'],
                'connection_note':'Hostname/SNI retained; connection uses an address validated by the public-network policy.'}
        try:
            target=validate_public_url(normalized)
            checks[0]['status']='completed'
            legacy=False
            try:
                try:
                    cert,binary,version,cipher=self._handshake(host,self._context())
                except ssl.SSLCertVerificationError:
                    raise
                except ssl.SSLError as error:
                    # The server refused every modern option: try again, still fully verified, allowing old ones.
                    if getattr(error,'reason',None) not in LEGACY_ONLY_REASONS:raise
                    legacy=True
                    cert,binary,version,cipher=self._handshake(host,self._context(legacy=True))
                    report['legacy_only']=True
                    report['findings'].append({'severity':'warning','title':'Only outdated encryption accepted',
                        'detail':'The server refused every modern TLS option; the connection worked only with old protocols or cipher suites that current browsers are removing.'})
            except ssl.SSLCertVerificationError as error:
                completed=self._complete_chain(host,error,legacy)
                if not completed:raise
                cert,binary,version,cipher=completed
                report['chain_completed']=True
                report['findings'].append({'severity':'warning','title':'Incomplete certificate chain',
                    'detail':'The server does not send its intermediate certificate. We completed the chain from the public list of intermediates, '
                             'as browsers do, but some apps and older devices will fail to connect.'})
            if not cert or not binary:raise ValueError('No certificate')
            for index in (1,2,3):checks[index]['status']='completed'
            def name(parts):
                values={k:v for part in parts for k,v in part}
                return values.get('organizationName') or values.get('commonName') or 'Not provided'
            before=datetime.fromtimestamp(ssl.cert_time_to_seconds(cert['notBefore']),timezone.utc)
            after=datetime.fromtimestamp(ssl.cert_time_to_seconds(cert['notAfter']),timezone.utc)
            now=datetime.now(timezone.utc)
            remaining=(after-now).total_seconds()
            checks[4]['status']='completed' if before<=now<after else 'invalid'
            checks[5]['status']='completed' if version and cipher else 'unavailable'
            checks[6]['status']='completed'
            report.update(status='assessed',valid=before<=now<after,issuer=name(cert.get('issuer',())),
                subject=name(cert.get('subject',())),valid_from=before.isoformat(),valid_until=after.isoformat(),
                expiry_date=after.date().isoformat(),days_remaining=int(remaining//86400),
                tls_version=version,cipher={'name':cipher[0],'protocol_label':cipher[1],'secret_bits':cipher[2]} if cipher else None,
                serial_number=cert.get('serialNumber'),certificate_sha256=hashlib.sha256(binary).hexdigest(),
                subject_names=[v for k,v in cert.get('subjectAltName',()) if k in ('DNS','IP Address')][:100])
            profile=_profile(binary)
            if profile:
                checks[9]['status']='completed'
                report['certificate_profile']=profile
                if profile['weak_key'] or profile['weak_signature']:
                    report['findings'].append({'severity':'warning','title':'Weak certificate key or signature',
                        'detail':f"The certificate uses {profile['key_type']} {profile['key_bits']} bits signed with {profile['signature_hash']}."})
            legacy,policy=self.extra_observations(host)
            report['protocols']=legacy
            report['https_policy']=policy
            if legacy.get('status')=='completed':checks[7]['status']='completed'
            if policy.get('status')=='completed':checks[8]['status']='completed'
            if legacy.get('legacy_accepted'):
                report['findings'].append({'severity':'warning','title':'Old TLS versions accepted',
                    'detail':'The server still accepts '+' and '.join(legacy['legacy_accepted'])+'. Modern browsers no longer use them; turn them off.'})
            if policy.get('status')=='completed' and policy.get('served_over_http') and policy.get('redirects_to_https') is False:
                report['findings'].append({'severity':'warning','title':'Plain http does not redirect',
                    'detail':'The http:// address serves the site without moving visitors to https://.'})
            if remaining<14*86400:
                report['findings'].append({'severity':'warning','title':'Certificate renewal window','detail':'The observed certificate expires in less than 14 days. Renewal may be automatic; monitor it.'})
            if version not in ('TLSv1.2','TLSv1.3'):
                report['findings'].append({'severity':'warning','title':'Review negotiated TLS','detail':'This connection did not negotiate TLS 1.2 or TLS 1.3.'})
        except TargetResolutionError:
            report.update(status='unavailable',reason_code='dns_unavailable',error_msg='Target DNS unavailable; certificate validity remains unknown.')
        except UnsafeTargetError:
            raise
        except ssl.SSLCertVerificationError as error:
            checks[1]['status']='invalid'
            reason=VERIFY_REASONS.get(getattr(error,'verify_code',None))
            report.update(status='invalid',valid=False,reason_code=reason[0] if reason else 'certificate_verification_failed',
                          error_msg=f'Certificate verification failed: {reason[2].lower()}.' if reason else 'Certificate verification failed. The trust chain, hostname or validity period did not pass verification.')
            if reason:checks[reason[1]]['status']='invalid'
            report['findings'].append({'severity':'danger','title':reason[2] if reason else 'Certificate verification failed',
                                       'detail':(reason[3]+' ' if reason else '')+'Do not treat this connection as verified.'})
            try:
                details=self._unverified_details(host)
            except Exception:
                details=None
            if details:
                before,after=details.pop('_before'),details.pop('_after')
                now=datetime.now(timezone.utc)
                # Facts read from the presented (untrusted) certificate; trust itself stays failed.
                checks[4]['status']='completed' if before<=now<after else 'invalid'
                checks[3]['status']='completed' if _hostname_matches(host,details['subject_names']) else 'invalid'
                if details['self_signed'] or (reason and reason[1]==2):checks[2]['status']='invalid'
                checks[5]['status']='completed' if details['tls_version'] else 'unavailable'
                checks[6]['status']='completed'
                if details.get('certificate_profile'):checks[9]['status']='completed'
                report.update(details,details_unverified=True)
                report['connection_note']='Certificate details below were read from an untrusted handshake made only to explain the failure.'
        except (socket.timeout,TimeoutError):
            report.update(reason_code='connection_timeout',error_msg='TLS connection timed out; certificate validity remains unknown.')
        except Exception:
            report.update(reason_code='tls_unavailable',error_msg='TLS observation unavailable; certificate validity remains unknown.')
        completed=sum(c['status'] in ('completed','invalid') for c in checks)
        report['assessment']={'score':round(completed/len(checks)*100),'checks_completed':completed,'checks_total':len(checks),
                              'label':'Observation coverage','warning':'Coverage is not a safety or TLS security score. Failed verification is a usable negative observation.'}
        report['coverage_status']='completed' if completed==len(checks) else 'partial'
        report['verdict']='verified_connection' if report['valid'] is True else 'verification_failed' if report['valid'] is False else 'unknown'
        report['summary']=[f"TLS observation for {host}:443.",
                           'Certificate verification passed.' if report['valid'] is True else report.get('error_msg','Certificate validity remains unknown.'),
                           f"{completed} of {len(checks)} observations available.",
                           'Negotiated protocol: '+str(report.get('tls_version') or 'unavailable')+'.',
                           'A verified connection does not establish that the website is safe; supported protocol enumeration and revocation checks were not performed.']
        report['recommendations']=['Monitor automatic certificate renewal and expiry.','Review the untested TLS configuration and revocation checks separately.']
        if report['valid'] is False:report['recommendations'].insert(0,'Review certificate trust, hostname and validity; do not bypass verification to declare success.')
        return report
