"""Incomplete chains: a real local TLS server that sends only its leaf certificate (ssl-evidence-v3).

The public intermediate list may complete the chain, but the result must still end at a root we trust,
with the hostname checked; an intermediate from an untrusted root must never make the site pass.
"""
import base64
import os
import socket
import ssl
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from services import intermediate_certs
from services.ssl_analyzer import SSLAnalyzer

NOW = datetime.now(timezone.utc)


def issue(name, issuer=None, ca=True, san=None, rsa_key=False):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048) if rsa_key else ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer[0].subject if issuer else subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(NOW - timedelta(days=1)).not_valid_after(NOW + timedelta(days=30))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if ca:
        builder = builder.add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                                      data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                                                      encipher_only=False, decipher_only=False), critical=True)
    else:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
    if issuer:
        builder = builder.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer[1].public_key()), critical=False)
    builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    return builder.sign(issuer[1] if issuer else key, hashes.SHA256()), key


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode()


class IncompleteChainTests(unittest.TestCase):
    def setUp(self):
        self.root = issue('Test Root')
        self.intermediate = issue('Test Intermediate', self.root)
        self.leaf = issue('localhost', self.intermediate, ca=False, san='localhost')
        self.other_root = issue('Untrusted Root')
        self.other_intermediate = issue('Other Intermediate', self.other_root)
        self.other_leaf = issue('localhost', self.other_intermediate, ca=False, san='localhost')
        folder = self.folder = tempfile.mkdtemp()
        self.serve_leaf(self.leaf)
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen(8)
        self.addCleanup(listener.close)
        listen_port = listener.getsockname()[1]

        def serve():
            while True:
                try:
                    connection, _ = listener.accept()
                except OSError:
                    return
                try:
                    self.server.wrap_socket(connection, server_side=True).close()
                except Exception:
                    connection.close()
        threading.Thread(target=serve, daemon=True).start()

        real = ssl.create_default_context
        root_pem = pem(self.root[0])

        def trusting_test_root(*args, **kwargs):
            context = real(*args, **kwargs)
            context.load_verify_locations(cadata=root_pem)
            return context
        self.list_file = os.path.join(folder, 'intermediates.txt')
        for p in (patch('services.ssl_analyzer.ssl.create_default_context', trusting_test_root),
                  patch('services.ssl_analyzer.public_connection', lambda host, port=443, timeout=8: socket.create_connection(('127.0.0.1', listen_port), timeout=timeout)),
                  patch('services.ssl_analyzer.validate_public_url', return_value=SimpleNamespace(hostname='localhost', port=443)),
                  patch('services.ssl_analyzer.normalize_url', return_value='https://localhost/'),
                  patch.object(SSLAnalyzer, 'extra_observations', return_value=({'status': 'unavailable'}, {'status': 'unavailable'})),
                  patch.dict(os.environ, {'INTERMEDIATES_PATH': self.list_file})):
            p.start()
            self.addCleanup(p.stop)
        intermediate_certs._loaded.update(mtime=None, index={})

    def serve_leaf(self, leaf, chain=(), ciphers=None):
        with open(os.path.join(self.folder, 'leaf.pem'), 'w') as out:
            out.write(pem(leaf[0]) + ''.join(pem(c[0]) for c in chain))
        with open(os.path.join(self.folder, 'key.pem'), 'wb') as out:
            out.write(leaf[1].private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(os.path.join(self.folder, 'leaf.pem'), os.path.join(self.folder, 'key.pem'))  # leaf only
        if ciphers:  # an old server: TLS 1.2 at most, one cipher suite without forward secrecy
            server.maximum_version = ssl.TLSVersion.TLSv1_2
            server.set_ciphers(ciphers)
        self.server = server

    def write_list(self, *certs):
        entries = [(c[0].subject.public_bytes().hex(), c[0].public_bytes(serialization.Encoding.DER)) for c in certs]
        with open(self.list_file, 'w') as out:
            out.write('\n'.join(f'{s}\t{base64.b64encode(d).decode()}' for s, d in entries))
        intermediate_certs._loaded.update(mtime=None, index={})

    def test_without_the_list_the_missing_intermediate_fails(self):
        r = SSLAnalyzer().analyze_certificate('localhost')
        self.assertEqual((r['valid'], r['reason_code']), (False, 'untrusted_issuer'))

    def test_the_list_completes_the_chain_and_warns_the_owner(self):
        self.write_list(self.intermediate)
        r = SSLAnalyzer().analyze_certificate('localhost')
        self.assertEqual((r['valid'], r.get('chain_completed')), (True, True))
        self.assertIn('Incomplete certificate chain', [f['title'] for f in r['findings']])

    def test_an_intermediate_from_an_untrusted_root_never_passes(self):
        self.serve_leaf(self.other_leaf)
        self.write_list(self.other_intermediate, self.other_root, self.intermediate)
        r = SSLAnalyzer().analyze_certificate('localhost')
        self.assertEqual(r['valid'], False)
        self.assertNotIn('chain_completed', r)


class LegacyOnlyServerTests(IncompleteChainTests):
    # AES128-SHA: RSA key exchange, no forward secrecy (what e-devlet.gov.tr offered), so an RSA leaf.
    def test_a_server_with_only_old_ciphers_is_still_verified_and_flagged(self):
        leaf = issue('localhost', self.intermediate, ca=False, san='localhost', rsa_key=True)
        self.serve_leaf(leaf, chain=[self.intermediate], ciphers='AES128-SHA:@SECLEVEL=0')
        r = SSLAnalyzer().analyze_certificate('localhost')
        self.assertEqual((r['valid'], r.get('legacy_only'), r['cipher']['name']), (True, True, 'AES128-SHA'))
        self.assertIn('Only outdated encryption accepted', [f['title'] for f in r['findings']])

    def test_old_ciphers_never_skip_verification(self):
        leaf = issue('localhost', self.other_intermediate, ca=False, san='localhost', rsa_key=True)
        self.serve_leaf(leaf, chain=[self.other_intermediate], ciphers='AES128-SHA:@SECLEVEL=0')
        r = SSLAnalyzer().analyze_certificate('localhost')
        self.assertEqual(r['valid'], False)


class ParseTests(unittest.TestCase):
    def test_parse_keeps_unexpired_ca_certificates_from_any_csv_layout(self):
        root = issue('Root')
        intermediate = issue('Intermediate', root)
        leaf = issue('example.com', intermediate, ca=False, san='example.com')
        csv = ('"Name","PEM Info"\n"A","\'' + pem(intermediate[0]) + '\'"\n"B","\'' + pem(leaf[0]) + '\'"\n"R","' + pem(root[0]) + '"\n').encode()
        found = intermediate_certs.parse(csv)
        self.assertEqual([d for _, d in found], [intermediate[0].public_bytes(serialization.Encoding.DER)])
        self.assertEqual(intermediate_certs.parse(csv, now=NOW + timedelta(days=60)), [])

    def test_refresh_refuses_a_short_list(self):
        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def raise_for_status(self):
                pass

            def iter_content(self, n):
                return [b'"x","y"']
        session = SimpleNamespace(get=lambda *a, **k: Response())
        with self.assertRaises(ValueError):
            intermediate_certs.refresh(session)


if __name__ == '__main__':
    unittest.main()
