# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

import unittest
from datetime import datetime

from asn1crypto import algos, core, keys, parser, x509, util

from ._unittest_compat import patch

patch()


# RFC 9881, sections 2, 4 and 6. These are structural test vectors,
# not cryptographically valid keys or signatures.
PARAMETER_SETS = (
    ('mldsa44', '2.16.840.1.101.3.4.3.17', 1312, 2560, 2420),
    ('mldsa65', '2.16.840.1.101.3.4.3.18', 1952, 4032, 3309),
    ('mldsa87', '2.16.840.1.101.3.4.3.19', 2592, 4896, 4627),
)


def _sequence(contents):
    return parser.emit(0, 1, 16, contents)


class MldsaTests(unittest.TestCase):

    def test_algorithm_identifiers(self):
        for name, oid, _, _, _ in PARAMETER_SETS:
            encoded = _sequence(core.ObjectIdentifier(oid).dump())
            for cls in (algos.SignedDigestAlgorithm, keys.PublicKeyAlgorithm, keys.PrivateKeyAlgorithm):
                value = cls.load(encoded, strict=True)
                self.assertEqual(name, value['algorithm'].native)
                self.assertEqual(oid, value['algorithm'].dotted)
                self.assertIsInstance(value['parameters'], core.Void)
                self.assertEqual(encoded, cls({'algorithm': name}).dump())
                self.assertEqual(encoded, value.dump(force=True))
                # Non-conforming NULL is preserved by the ASN.1 parser;
                # PKIX semantic validation belongs to the consumer.
                with_null = _sequence(core.ObjectIdentifier(oid).dump() + core.Null().dump())
                self.assertEqual(with_null, cls.load(with_null, strict=True).dump(force=True))

    def test_public_keys_and_certificates(self):
        for name, oid, public_size, _, signature_size in PARAMETER_SETS:
            algorithm = _sequence(core.ObjectIdentifier(oid).dump())
            public = b'\x00\xff' + b'\xa5' * (public_size - 2)
            spki = _sequence(algorithm + core.OctetBitString(public).dump())
            key = keys.PublicKeyInfo.load(spki, strict=True)
            self.assertEqual(name, key.algorithm)
            self.assertEqual(public, key.native['public_key'])
            self.assertEqual(spki, key.dump(force=True))
            self.assertEqual(public_size * 8, key.bit_size)
            self.assertEqual(public_size, key.byte_size)
            subject = x509.Name.build({'common_name': 'ML-DSA parser test'})
            validity = x509.Validity({
                'not_before': x509.Time({'utc_time': datetime(2026, 1, 1, tzinfo=util.timezone.utc)}),
                'not_after': x509.Time({'utc_time': datetime(2027, 1, 1, tzinfo=util.timezone.utc)}),
            })
            tbs = _sequence(core.Integer(1).dump() + algorithm + subject.dump() +
                            validity.dump() + subject.dump() + spki)
            signature = b'\xa5' * signature_size
            encoded = _sequence(tbs + algorithm + core.OctetBitString(signature).dump())
            cert = x509.Certificate.load(encoded, strict=True)
            self.assertEqual(public, cert.native['tbs_certificate']['subject_public_key_info']['public_key'])
            self.assertEqual(signature, cert.signature)
            self.assertEqual(name, cert.signature_algo)
            self.assertRaises(ValueError, lambda: cert.hash_algo)
            self.assertEqual(encoded, cert.dump(force=True))

    def test_private_key_choices(self):
        for name, oid, _, expanded_size, _ in PARAMETER_SETS:
            algorithm = _sequence(core.ObjectIdentifier(oid).dump())
            seed = b'\x11' * 32
            expanded = b'\x22' * expanded_size
            seed_der = parser.emit(2, 0, 0, seed)
            expanded_der = core.OctetString(expanded).dump()
            both_der = _sequence(core.OctetString(seed).dump() + expanded_der)
            for choice, inner, expected in (
                ('seed', seed_der, seed),
                ('expandedKey', expanded_der, expanded),
                ('both', both_der, {'seed': seed, 'expandedKey': expanded}),
            ):
                encoded = _sequence(core.Integer(0).dump() + algorithm + core.OctetString(inner).dump())
                key = keys.PrivateKeyInfo.load(encoded, strict=True)
                self.assertEqual(name, key.algorithm)
                self.assertEqual(choice, key['private_key'].parsed.name)
                self.assertEqual(expected, key.native['private_key'])
                self.assertEqual(encoded, key.dump(force=True))
                self.assertRaises(ValueError, lambda: key.bit_size)
                self.assertRaises(ValueError, lambda: key.byte_size)
                self.assertEqual(inner, keys.MLDSAPrivateKey(name=choice, value=expected).dump())
