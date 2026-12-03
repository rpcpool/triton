#!/usr/bin/env python3
"""Writes test-ark.pem, test-ask.pem and test-vcek.der: a fake AMD chain for tests only.
The ARK and ASK keys are random and discarded. The VCEK key is SHA-384 of a fixed label,
so src/testing.rs can sign reports with it. Run from this folder with python3-cryptography."""
import datetime
import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48)
NOT_BEFORE = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
NOT_AFTER = datetime.datetime(2126, 1, 1, tzinfo=datetime.timezone.utc)


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def cert(subject, issuer, public_key, signing_key, extensions=()):
    b = (
        x509.CertificateBuilder()
        .subject_name(name(subject))
        .issuer_name(name(issuer))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
    )
    for ext in extensions:
        b = b.add_extension(ext, critical=False)
    return b.sign(signing_key, hashes.SHA384(), rsa_padding=PSS)


def der_int(v):
    assert 0 <= v < 0x80
    return bytes([0x02, 0x01, v])


ark_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ask_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ark = cert("TEST-ONLY-ARK-Milan", "TEST-ONLY-ARK-Milan", ark_key.public_key(), ark_key)
ask = cert("TEST-ONLY-SEV-Milan", "TEST-ONLY-ARK-Milan", ask_key.public_key(), ark_key)

scalar = int.from_bytes(hashlib.sha384(b"triton-attest test VCEK").digest(), "big")
vcek_key = ec.derive_private_key(scalar, ec.SECP384R1())
amd = "1.3.6.1.4.1.3704."
product = b"Milan-B0"
exts = [
    x509.UnrecognizedExtension(x509.ObjectIdentifier(amd + "1.2"), bytes([0x16, len(product)]) + product),
    x509.UnrecognizedExtension(x509.ObjectIdentifier(amd + "1.3.1"), der_int(3)),
    x509.UnrecognizedExtension(x509.ObjectIdentifier(amd + "1.3.2"), der_int(0)),
    x509.UnrecognizedExtension(x509.ObjectIdentifier(amd + "1.3.3"), der_int(8)),
    x509.UnrecognizedExtension(x509.ObjectIdentifier(amd + "1.3.8"), der_int(0x73)),
    x509.UnrecognizedExtension(x509.ObjectIdentifier(amd + "1.4"), hashlib.sha512(b"triton-attest test chip").digest()),
]
vcek = cert("TEST-ONLY-SEV-VCEK", "TEST-ONLY-SEV-Milan", vcek_key.public_key(), ask_key, exts)

open("test-ark.pem", "wb").write(ark.public_bytes(serialization.Encoding.PEM))
open("test-ask.pem", "wb").write(ask.public_bytes(serialization.Encoding.PEM))
open("test-vcek.der", "wb").write(vcek.public_bytes(serialization.Encoding.DER))
