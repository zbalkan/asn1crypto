"""Temporary qualification harness; not part of the production package."""

import base64
import hashlib
import html.parser
import os
from pathlib import Path
import re
import ssl
import sys
import urllib.request
from unittest.mock import patch

import asn1crypto
from asn1crypto import core, keys, x509

PARAMETERS = {
    'mldsa44': (1312, 2560, 2420),
    'mldsa65': (1952, 4032, 3309),
    'mldsa87': (2592, 4896, 4627),
}

# Microsoft Trusted Root Program, 27 August 2026 deployment notice.
# SHA-1 identifies the published certificate file; SHA-256 authenticates it.
PILOTS = (
    ('ComSign', 'E7A1B6A92D452AFB3E2429DC8288EEEB94E6A6ED',
     '01AD5BE684509B24E9AAA5F20B67CA9534C7BD6E442F21DC68FAF91A201719D3'),
    ('DigiCert', '057F507D6C93D3A348628572D517F4F10EB2B967',
     '28999F984E12FE25EDFF2472ACB17CA195A1C5DCD64BEE6F14D5DFC82DFFEBE6'),
    ('HARICA', 'C3C46804231FEBEA6429F6DE0FDADF6426789AF1',
     '14872608F2B05FA79583F19057CBE95DA8153D6DF201DBF3E449FA5E9414AFC6'),
    ('IdenTrust', '8DF7C6B50AAB97A2E066BFAB5EB307977C69C33E',
     'F6041FB4B500F2927B98BBAD9C60DF84960ECD2DF88DCF967E7F1D2C80FD56CC'),
    ('SSL.com', '6A009672E87C0B3C0C6761889184D972C6F3DF15',
     '9474F424AB3D8E892C1EAEDED7BAD828DB13C11A4377604ADF79967E2B27962D'),
    ('Sectigo', '6892CE955BF3B030678254299D196B7BB77EFFE7',
     'D8156E234404B1424568B89A353F33080A33850F7AD270B8D6842F48074BD2AF'),
    ('UniTrust', 'C07FE0D3EDC22D38C7EAD0419302FF3DEECF8281',
     'DC742564D508EDF06FCBE7F681A3324C54D13DF4E5C5A9C00681DC3643F763D8'),
)

ROOT_DIR = Path(os.environ.get('RUNNER_TEMP', '.')) / 'mldsa-pilot-roots'
ROOT_URL = 'http://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en/'


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def check_public(key, name):
    size = PARAMETERS[name][0]
    require(key.algorithm == name, 'Unexpected public-key algorithm')
    require(isinstance(key['algorithm']['parameters'], core.Void), 'Public-key parameters present')
    require(len(key.native['public_key']) == size, 'Unexpected public-key length')
    require(key.byte_size == size and key.bit_size == 8 * size, 'Incorrect key-size metadata')


def check_cert(der, expected=None):
    cert = x509.Certificate.load(der, strict=True)
    name = cert.public_key.algorithm
    require(name in PARAMETERS, 'Not ML-DSA')
    require(expected is None or expected == name, 'Unexpected algorithm')
    native = cert.native
    require(bool(native), 'Incomplete native conversion')
    check_public(cert.public_key, name)
    require(cert.signature_algo == name, 'Incorrect signature metadata')
    require(len(cert.signature) == PARAMETERS[name][2], 'Unexpected signature length')
    outer = cert['signature_algorithm']
    inner = cert['tbs_certificate']['signature']
    require(isinstance(outer['parameters'], core.Void), 'Signature parameters present')
    require(outer.dump() == inner.dump(), 'Signature identifiers differ')
    require(cert.dump(force=True) == der, 'DER round-trip mismatch')
    print('PASS certificate:', name, cert.subject.human_friendly, hashlib.sha256(der).hexdigest())
    return cert


class TextParser(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)


def check_rfc():
    # RFC examples are independent of the synthetic regression vectors.
    with urllib.request.urlopen('https://www.rfc-editor.org/rfc/rfc9881.html', timeout=45) as response:
        parser = TextParser()
        parser.feed(response.read().decode('utf-8'))
    text = ''.join(parser.parts)
    blocks = re.findall(r'-----BEGIN (PRIVATE KEY|PUBLIC KEY|CERTIFICATE)-----\s*'
                        r'([A-Za-z0-9+/=\s]+?)-----END \1-----', text)
    public_seen, private_seen, cert_seen = set(), set(), set()
    for label, body in blocks:
        der = base64.b64decode(''.join(body.split()), validate=True)
        if label == 'CERTIFICATE':
            cert_seen.add(check_cert(der).public_key.algorithm)
        elif label == 'PUBLIC KEY':
            key = keys.PublicKeyInfo.load(der, strict=True)
            check_public(key, key.algorithm)
            require(key.dump(force=True) == der, 'SPKI round-trip mismatch')
            public_seen.add(key.algorithm)
            print('PASS public key:', key.algorithm)
        else:
            key = keys.PrivateKeyInfo.load(der, strict=True)
            name = key.algorithm
            choice = key['private_key'].parsed.name
            require(isinstance(key['private_key_algorithm']['parameters'], core.Void), 'Private-key parameters present')
            value = key.native['private_key']
            if choice == 'seed':
                require(len(value) == 32, 'Incorrect seed length')
            elif choice == 'expandedKey':
                require(len(value) == PARAMETERS[name][1], 'Incorrect expanded length')
            elif choice == 'both':
                require(len(value['seed']) == 32, 'Incorrect seed length')
                require(len(value['expandedKey']) == PARAMETERS[name][1], 'Incorrect expanded length')
            else:
                raise AssertionError('Unknown private-key choice')
            require(key.dump(force=True) == der, 'Private-key DER round-trip mismatch')
            private_seen.add((name, choice))
            print('PASS private key:', name, choice)
    require(public_seen == set(PARAMETERS), 'Missing public-key examples')
    require(cert_seen == set(PARAMETERS), 'Missing certificate examples')
    expected = {(name, choice) for name in PARAMETERS for choice in ('seed', 'expandedKey', 'both')}
    require(private_seen == expected, 'Missing private-key alternatives')
    print('PASS RFC 9881 structural coverage (seed/expanded consistency is not cryptographically checked)')


def pilot_bytes(acquire=False):
    if acquire:
        ROOT_DIR.mkdir(parents=True, exist_ok=True)
        local = {hashlib.sha256(der).hexdigest().upper(): der
                 for der, encoding, _ in ssl.enum_certificates('ROOT') if encoding == 'x509_asn'}
    errors, result = [], []
    for name, sha1, sha256 in PILOTS:
        path = ROOT_DIR / (sha1 + '.cer')
        try:
            if acquire:
                der = local.get(sha256)
                source = 'Windows ROOT store'
                if der is None:
                    source = 'Microsoft Windows Update certificate file (not installed)'
                    with urllib.request.urlopen(ROOT_URL + sha1 + '.crt', timeout=25) as response:
                        der = response.read(65536)
            else:
                der = path.read_bytes()
                source = 'verified local test fixture'
            require(hashlib.sha256(der).hexdigest().upper() == sha256, 'SHA-256 mismatch')
            require(hashlib.sha1(der).hexdigest().upper() == sha1, 'SHA-1 mismatch')
            if acquire:
                path.write_bytes(der)
            print('PASS fingerprint:', name, source, sha256)
            result.append((name, der))
        except Exception as exc:
            errors.append((name, repr(exc)))
            print('BLOCKED fixture:', name, repr(exc))
    require(not errors and len(result) == len(PILOTS), 'Pilot acquisition/check failed: %r' % errors)
    return result


def baseline():
    for name, der in pilot_bytes(acquire=True):
        try:
            x509.Certificate.load(der, strict=True).native
        except KeyError as exc:
            require(exc.args == ('2.16.840.1.101.3.4.3.19',), 'Unexpected baseline exception')
            print('PASS expected baseline KeyError:', name)
        else:
            raise AssertionError('Expected baseline exception not reproduced: ' + name)


def pilots():
    for name, der in pilot_bytes():
        check_cert(der, 'mldsa87')
    print('PASS all seven verified pilot roots')


def cryptolyzer():
    from oscrypto import trust_list
    from cryptolyzer.common.x509 import CertificateChainX509Validator

    original = trust_list.get_list()
    require(bool(original), 'OS trust list empty')
    pilot_der = {der for _, der in pilot_bytes()}
    present = {root.dump() for root, _, _ in original} & pilot_der
    print('OS trust list:', len(original), 'pilot roots actually present:', len(present))
    # Preserve native roots, add verified missing pilot roots to the process-local
    # returned list only. No installation or modification of OS trust.
    supplemented = list(original) + [(x509.Certificate.load(der), set(), set())
                                     for der in pilot_der - present]
    with patch.object(trust_list, 'get_list', return_value=supplemented):
        validator = CertificateChainX509Validator()
        validator._parse_trust_roots_completely()
        require(CertificateChainX509Validator._trust_roots_parsed, 'Preparse did not complete')
    print('PASS CryptoLyzer trust-root preparse with all seven pilot roots in memory')
    print('This is not evidence that the runner OS trusts missing pilot roots or supports ML-DSA verification.')


if __name__ == '__main__':
    print('Python:', sys.version, 'asn1crypto:', asn1crypto.__file__, asn1crypto.__version__)
    {'rfc': check_rfc, 'baseline': baseline, 'pilots': pilots, 'cryptolyzer': cryptolyzer}[sys.argv[1]]()
