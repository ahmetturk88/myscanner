"""Measure the SSL tool against sites whose answer is known in advance (ssl-evidence-v3).

Runs the same check and summary as the website's SSL tool, but saves nothing and uses no account or quota.
Run it inside the web container:
    dc exec -T web python scripts/ssl_check.py --refresh   # download the intermediate certificate list first
    dc exec -T web python scripts/ssl_check.py
    dc exec -T web python scripts/ssl_check.py --why ptt.gov.tr tls-v1-2.badssl.com:1012   # why a check failed

1. Everyday sites must come out SECURE CONNECTION. NOT SECURE, OUTDATED or NOT SURE on one of them is
   printed by name as a false alarm (or a failed check). Owner-side warnings (old TLS versions still on,
   http not redirected) are counted and printed too, since they are true facts, not alarms.
2. badssl.com, a public test site built for this, serves deliberately broken certificates. Each one must
   come out NOT SECURE. ptt.gov.tr leaves out its intermediate certificate and must come out SECURE with
   "Intermediate missing" (browsers complete it too). incomplete-chain.badssl.com is a known gap: its
   intermediate (Let's Encrypt YR2, 2026) isn't in the public CCADB list yet; the daily copy picks it up when it is. e-devlet.gov.tr only offers old encryption and must come out OUTDATED.
   revoked.badssl.com is a known gap: revocation isn't checked, so it is only printed.
3. The old-version probe is run against badssl's TLS 1.0 / 1.1 / 1.2-only test ports.
"""
import os
import sys
import time
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

EVERYDAY = ['google.com', 'youtube.com', 'microsoft.com', 'apple.com', 'wikipedia.org', 'github.com', 'cloudflare.com',
            'amazon.com', 'mozilla.org', 'whatsapp.com', 'instagram.com', 'linkedin.com', 'netflix.com', 'spotify.com',
            'trendyol.com', 'hepsiburada.com', 'turkiye.gov.tr', 'akbank.com', 'garantibbva.com.tr', 'isbank.com.tr',
            'ziraatbank.com.tr', 'yapikredi.com.tr', 'turkcell.com.tr', 'vodafone.com.tr', 'turktelekom.com.tr',
            'hurriyet.com.tr', 'sozcu.com.tr', 'sahibinden.com', 'yemeksepeti.com', 'n11.com', 'thy.com',
            'pegasus.com.tr', 'metu.edu.tr', 'itu.edu.tr', 'ptt.gov.tr', 'bbc.com', 'getir.com',
            'migros.com.tr', 'a101.com.tr', 'arcelik.com.tr']
BROKEN = ['expired.badssl.com', 'wrong.host.badssl.com', 'self-signed.badssl.com', 'untrusted-root.badssl.com']
INCOMPLETE = 'ptt.gov.tr'
KNOWN_GAP = [('revoked.badssl.com', 'revocation is not checked'),
             ('incomplete-chain.badssl.com', 'its new Let\'s Encrypt intermediate is not in the public list yet')]
# Real sites with a known weakness: (host, expected label, expected check row or None).
KNOWN_WEAK = [('e-devlet.gov.tr', 'OUTDATED', ('Modern encryption offered', 'No'))]
PROTOCOL_PORTS = [('tls-v1-0.badssl.com', 1010, ['TLSv1']), ('tls-v1-1.badssl.com', 1011, ['TLSv1.1']),
                  ('tls-v1-2.badssl.com', 1012, [])]


def run(host):
    from services.simple_report_view import plain_ssl_report
    from services.ssl_analyzer import SSLAnalyzer
    started = time.monotonic()
    try:
        result = SSLAnalyzer().analyze_certificate(host)
    except Exception as error:
        return None, type(error).__name__, time.monotonic() - started
    return result, plain_ssl_report(result), time.monotonic() - started


def test_port(test_port_number):
    import socket
    from services.safe_http import validate_public_url

    def connect(host, port=443, timeout=6):
        family, socktype, protocol, _, address = validate_public_url(f'https://{host}').addresses[0]
        connection = socket.socket(family, socktype, protocol)
        connection.settimeout(timeout)
        try:
            connection.connect((address[0], test_port_number) + tuple(address[2:]))
        except BaseException:
            connection.close()
            raise
        return connection
    return connect


def rows(plain):
    return {c['name']: c['result'] for c in plain.get('checks') or []}


def chain(host):
    """Show how the intermediate list would complete this chain, and why the retry fails if it does."""
    import ssl
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from services import intermediate_certs
    from services.ssl_analyzer import SSLAnalyzer
    analyzer = SSLAnalyzer()
    leaf = x509.load_der_x509_certificate(analyzer._handshake(host, analyzer._context(verify=False))[1])
    print(f'{host}: leaf issuer {leaf.issuer.rfc4514_string()[:100]}')
    pems = intermediate_certs.issuers_for(leaf.public_bytes(serialization.Encoding.DER))
    found = [x509.load_pem_x509_certificate(('-----BEGIN' + block).encode()) for block in pems.split('-----BEGIN')[1:]]
    print(f'{host}: list gives {len(found)} certificate(s)' + ''.join(
        f'\n    {c.subject.rfc4514_string()[:70]}  <- issued by {c.issuer.rfc4514_string()[:70]}' for c in found))
    if not found:
        return
    context = analyzer._context()
    context.verify_flags &= ~getattr(ssl, 'VERIFY_X509_PARTIAL_CHAIN', 0)
    context.load_verify_locations(cadata=pems)
    try:
        analyzer._handshake(host, context)
        print(f'{host}: completed chain verifies')
    except ssl.SSLCertVerificationError as error:
        print(f'{host}: completed chain still fails, code {error.verify_code}: {error.verify_message}')


def why(target):
    """Print why one handshake failed: the error, and what the untrusted certificate says about its issuer."""
    import socket
    import ssl
    from services.ssl_analyzer import public_connection
    host, _, port = target.partition(':')
    port = int(port or 443)
    connect = test_port(port) if port != 443 else public_connection
    try:
        with connect(host, timeout=8) as connection:
            print(f'{target}: TCP connect ok')
            with ssl.create_default_context().wrap_socket(connection, server_hostname=host) as tls:
                print(f'{target}: verified handshake ok, {tls.version()}')
                return
    except ssl.SSLCertVerificationError as error:
        print(f'{target}: verification failed, code {error.verify_code}: {error.verify_message}')
        if error.verify_code in (20, 21) and port == 443:
            chain(host)
    except (ssl.SSLError, OSError) as error:
        print(f'{target}: {type(error).__name__} {getattr(error, "reason", "")} {str(error)[:160]}')
        if not isinstance(error, ssl.SSLError):
            return
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    context.set_ciphers('DEFAULT:@SECLEVEL=0')
    try:
        with connect(host, timeout=8) as connection, context.wrap_socket(connection, server_hostname=host) as tls:
            from cryptography import x509
            cert = x509.load_der_x509_certificate(tls.getpeercert(binary_form=True))
            try:
                aia = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
                issuers = [d.access_location.value for d in aia if d.access_method.dotted_string == '1.3.6.1.5.5.7.48.2']
            except x509.ExtensionNotFound:
                issuers = []
            print(f'{target}: untrusted handshake {tls.version()} {tls.cipher()[0]}; issuer {cert.issuer.rfc4514_string()[:120]}; '
                  f'valid until {cert.not_valid_after_utc.date()}; issuer download address given: {"yes" if issuers else "no"}')
    except (ssl.SSLError, OSError) as error:
        print(f'{target}: untrusted handshake also failed: {type(error).__name__} {str(error)[:160]}')


def main():
    from services import intermediate_certs
    if len(sys.argv) > 1 and sys.argv[1] == '--refresh':
        print(f'intermediate certificates: {intermediate_certs.refresh()}')
    if not intermediate_certs.available():
        print('! intermediate certificate list missing or stale: run with --refresh (otherwise once a day)')
    if len(sys.argv) > 2 and sys.argv[1] == '--why':
        for target in sys.argv[2:]:
            why(target)
        return 0
    failures = 0
    print('== Everyday sites (must be SECURE CONNECTION)')
    labels, warnings, timings = Counter(), Counter(), []
    for host in EVERYDAY:
        result, plain, seconds = run(host)
        timings.append(seconds)
        if result is None:
            labels['ERROR'] += 1
            print(f'! {host}: error {plain}')
            continue
        labels[plain['label']] += 1
        checks = rows(plain)
        notes = {name: checks[name] for name in ('Old versions off', 'Forces HTTPS') if checks.get(name) not in ('Yes', 'Yes, with HSTS', None)}
        for name, value in notes.items():
            warnings[f'{name}: {value}'] += 1
        if plain['label'] != 'SECURE CONNECTION':
            print(f'! {host}: {plain["label"]} ({result.get("reason_code") or result.get("tls_version")}) {seconds:.1f}s')
        elif notes:
            print(f'  {host}: SECURE, ' + ', '.join(f'{k} = {v}' for k, v in notes.items()))
    alarms = sum(n for label, n in labels.items() if label in ('NOT SECURE', 'OUTDATED'))
    print(f'Everyday: {labels["SECURE CONNECTION"]}/{len(EVERYDAY)} secure, {alarms} false alarms, labels {dict(labels)}')
    print(f'Owner-side notes (true facts, not alarms): {dict(warnings) or "none"}')
    timings.sort()
    print(f'Time per check: median {timings[len(timings) // 2]:.1f}s, slowest {timings[-1]:.1f}s')
    failures += alarms

    print('\n== Broken test certificates (must be NOT SECURE)')
    caught = 0
    for host in BROKEN:
        result, plain, seconds = run(host)
        label = plain['label'] if result else f'error {plain}'
        ok = label == 'NOT SECURE'
        caught += ok
        print(f'{"  " if ok else "! "}{host}: {label} ({(result or {}).get("reason_code")})')
    print(f'Broken: {caught}/{len(BROKEN)} caught')
    failures += len(BROKEN) - caught
    result, plain, seconds = run(INCOMPLETE)
    ok = bool(result) and plain['label'] == 'SECURE CONNECTION' and rows(plain).get('Complete chain') == 'Intermediate missing'
    failures += not ok
    print(f'{"  " if ok else "! "}{INCOMPLETE}: {plain["label"] if result else plain}, chain {rows(plain).get("Complete chain") if result else "-"} '
          '(expected SECURE CONNECTION, Intermediate missing)')
    for host, why_not in KNOWN_GAP:
        result, plain, seconds = run(host)
        print(f'  known gap {host}: {plain["label"] if result else plain} ({why_not})')

    print('\n== Sites with a known weakness')
    for host, label, row in KNOWN_WEAK:
        result, plain, seconds = run(host)
        ok = bool(result) and plain['label'] == label and (row is None or rows(plain).get(row[0]) == row[1])
        failures += not ok
        print(f'{"  " if ok else "! "}{host}: {plain["label"] if result else plain} (expected {label}{", " + row[0] + " = " + row[1] if row else ""})')

    print('\n== Old-version probe (badssl test ports)')
    unreachable = 0
    from unittest.mock import patch
    from services.ssl_analyzer import legacy_protocols
    for host, port, expected in PROTOCOL_PORTS:
        try:
            # The tool itself only connects to port 443; here the same public-address check is made on 443
            # and the connection goes to that checked address on badssl's test port.
            with patch('services.ssl_analyzer.public_connection', test_port(port)):
                found = legacy_protocols(host)
        except Exception as error:
            found = {'status': type(error).__name__}
        if found.get('status') == 'unavailable':
            unreachable += 1
            print(f'  {host}:{port}: unreachable from this server')
            continue
        ok = found.get('status') == 'completed' and found.get('legacy_accepted') == expected
        failures += not ok
        print(f'{"  " if ok else "! "}{host}:{port}: accepted {found.get("legacy_accepted")} (expected {expected}), status {found.get("status")}')
    if unreachable == len(PROTOCOL_PORTS):
        print('  (the test ports are blocked or down; the probe is covered by the local server tests instead)')

    print('\nRESULT:', 'PASS' if failures == 0 else f'FAIL ({failures})')
    return 0 if failures == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
