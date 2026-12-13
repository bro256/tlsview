"""Generates test/fixtures/certs.json: one self-made certificate per key
type, for the tests of lib/certkeys.js. Needs Python 3 with a version of
the "cryptography" package that supports ML-DSA (made with 50.0.1):

    python3 test/fixtures/make-certs.py

Every certificate is signed by the same throwaway Ed25519 key, so only the
subject's key differs. The keys are generated anew and not kept.
"""
import base64
import datetime
import json
import pathlib

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, rsa, x25519
from cryptography.x509.oid import NameOID

ISSUER_KEY = ed25519.Ed25519PrivateKey.generate()
NAME = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TLSView test")])
START = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)


def cert(public_key):
    der = (
        x509.CertificateBuilder()
        .subject_name(NAME)
        .issuer_name(NAME)
        .public_key(public_key)
        .serial_number(1)
        .not_valid_before(START)
        .not_valid_after(START + datetime.timedelta(days=1))
        .sign(ISSUER_KEY, None)
        .public_bytes(serialization.Encoding.DER)
    )
    return base64.b64encode(der).decode()


RSA_ENCRYPTION = bytes.fromhex("06092a864886f70d010101")
RSASSA_PSS = bytes.fromhex("06092a864886f70d01010a")


def rsa_pss(bits):
    # The same certificate with the key's algorithm set to id-RSASSA-PSS:
    # rsaEncryption appears only in the SubjectPublicKeyInfo here.
    der = base64.b64decode(cert(rsa.generate_private_key(65537, bits).public_key()))
    assert der.count(RSA_ENCRYPTION) == 1
    return base64.b64encode(der.replace(RSA_ENCRYPTION, RSASSA_PSS)).decode()


CERTS = {
    "ec-p256": cert(ec.generate_private_key(ec.SECP256R1()).public_key()),
    "ec-p384": cert(ec.generate_private_key(ec.SECP384R1()).public_key()),
    "ec-p521": cert(ec.generate_private_key(ec.SECP521R1()).public_key()),
    "ec-secp256k1": cert(ec.generate_private_key(ec.SECP256K1()).public_key()),
    "rsa-2048": cert(rsa.generate_private_key(65537, 2048).public_key()),
    "rsa-3072": cert(rsa.generate_private_key(65537, 3072).public_key()),
    "rsa-4096": cert(rsa.generate_private_key(65537, 4096).public_key()),
    "rsa-pss-2048": rsa_pss(2048),
    "ed25519": cert(ed25519.Ed25519PrivateKey.generate().public_key()),
    "ed448": cert(ed448.Ed448PrivateKey.generate().public_key()),
    "x25519": cert(x25519.X25519PrivateKey.generate().public_key()),
    "ml-dsa-44": cert(mldsa.MLDSA44PrivateKey.generate().public_key()),
    "ml-dsa-65": cert(mldsa.MLDSA65PrivateKey.generate().public_key()),
    "ml-dsa-87": cert(mldsa.MLDSA87PrivateKey.generate().public_key()),
}

out = pathlib.Path(__file__).with_name("certs.json")
out.write_text(json.dumps(CERTS, indent=1) + "\n")
print(f"wrote {out}")
