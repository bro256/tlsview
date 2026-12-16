"""Generates test/fixtures/certs.json: self-made certificates for the tests
of lib/certkeys.js. Needs Python 3 with a version of the "cryptography"
package that supports ML-DSA (made with 50.0.1):

    python3 test/fixtures/make-certs.py

One certificate per key type, all signed by the same throwaway Ed25519 key,
so only the subject's key differs; and one per signature algorithm ("sig-"),
all with an EC P-256 subject key, so only the signature differs. The keys
are generated anew and not kept.
"""
import base64
import datetime
import json
import pathlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, padding, rsa, x25519
from cryptography.x509.oid import NameOID

ISSUER_KEY = ed25519.Ed25519PrivateKey.generate()
NAME = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TLSView test")])
START = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)


def cert(public_key, issuer_key=ISSUER_KEY, algorithm=None, rsa_padding=None):
    der = (
        x509.CertificateBuilder()
        .subject_name(NAME)
        .issuer_name(NAME)
        .public_key(public_key)
        .serial_number(1)
        .not_valid_before(START)
        .not_valid_after(START + datetime.timedelta(days=1))
        .sign(issuer_key, algorithm, rsa_padding=rsa_padding)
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


def der_element(der, at):
    """(start of content, end) of the DER element at offset at."""
    length = der[at + 1]
    start = at + 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(der[start:start + count], "big")
        start += count
    return start, start + length


def der_sequence(content):
    n = len(content)
    length = bytes([n]) if n < 0x80 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x30" + length + content


def with_signature_algorithm(b64, algorithm_identifier):
    # The certificate with its outer signatureAlgorithm replaced; only the
    # parser reads it, so the signature itself does not have to match.
    der = base64.b64decode(b64)
    start, _ = der_element(der, 0)
    _, tbs_end = der_element(der, start)
    _, alg_end = der_element(der, tbs_end)
    return base64.b64encode(der_sequence(der[start:tbs_end] + algorithm_identifier + der[alg_end:])).decode()


SUBJECT = ec.generate_private_key(ec.SECP256R1()).public_key()
RSA_ISSUER = rsa.generate_private_key(65537, 2048)
PSS_SHA256 = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)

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
    "sig-sha256-rsa": cert(SUBJECT, RSA_ISSUER, hashes.SHA256()),
    "sig-sha384-rsa": cert(SUBJECT, RSA_ISSUER, hashes.SHA384()),
    "sig-pss-sha256": cert(SUBJECT, RSA_ISSUER, hashes.SHA256(), PSS_SHA256),
    "sig-ecdsa-sha256": cert(SUBJECT, ec.generate_private_key(ec.SECP256R1()), hashes.SHA256()),
    "sig-ecdsa-sha384": cert(SUBJECT, ec.generate_private_key(ec.SECP384R1()), hashes.SHA384()),
    "sig-ed448": cert(SUBJECT, ed448.Ed448PrivateKey.generate()),
    "sig-ml-dsa-65": cert(SUBJECT, mldsa.MLDSA65PrivateKey.generate()),
}
# id-RSASSA-PSS with empty RSASSA-PSS-params: every field at its default,
# so the hash is SHA-1 (RFC 4055, section 3.1).
CERTS["sig-pss-defaults"] = with_signature_algorithm(
    CERTS["sig-pss-sha256"], der_sequence(bytes.fromhex("06092a864886f70d01010a") + der_sequence(b"")))
# sha1WithRSAEncryption, with its NULL parameters (RFC 3279): the library
# no longer signs with SHA-1.
CERTS["sig-sha1-rsa"] = with_signature_algorithm(
    CERTS["sig-sha256-rsa"], der_sequence(bytes.fromhex("06092a864886f70d0101050500")))
# An algorithm TLSView does not know: OID 1.2.3.4.
CERTS["sig-unknown"] = with_signature_algorithm(CERTS["sig-ed448"], der_sequence(bytes.fromhex("06032a0304")))

out = pathlib.Path(__file__).with_name("certs.json")
out.write_text(json.dumps(CERTS, indent=1) + "\n")
print(f"wrote {out}")
