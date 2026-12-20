"""Envelope encryption, per-account signatures and authenticated service records."""

import hashlib
import hmac
import ipaddress
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID

OAEP = padding.OAEP(
    mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=b"ExamVault/v1"
)
PAPER_FIELDS = (
    "id",
    "owner",
    "course",
    "title",
    "created",
    "digest",
    "size",
    "pages",
    "scan",
)
GRANT_FIELDS = ("paper", "controller", "recipient", "opens", "closes", "issued")


def canonical(*fields):
    return json.dumps(fields, ensure_ascii=False, separators=(",", ":")).encode()


def sha(value):
    return hashlib.sha256(value).hexdigest()


def private_write(path, data):
    fd = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600
    )
    with os.fdopen(fd, "wb") as out:
        out.write(data)


def local_tls(directory):
    """Create a loopback-only teaching certificate. Never install it into a trust store."""
    cert, key = directory / "localhost.crt", directory / "localhost.key"
    if not cert.exists() and not key.exists():
        pk = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = datetime.now(timezone.utc)
        builder = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(pk.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=10))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.DNSName("localhost"),
                        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    ]
                ),
                critical=False,
            )
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
        )
        private_write(
            key,
            pk.private_bytes(
                ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()
            ),
        )
        private_write(
            cert, builder.sign(pk, hashes.SHA256()).public_bytes(ser.Encoding.PEM)
        )
    fingerprint = (
        x509.load_pem_x509_certificate(cert.read_bytes())
        .fingerprint(hashes.SHA256())
        .hex(":")
    )
    return str(cert), str(key), fingerprint


class IntegrityError(ValueError):
    """An authenticated object failed verification."""


class Keys:
    def __init__(self, directory: Path):
        root = directory / "master.key"
        wrap = directory / "wrapping.pem"
        if (
            not root.exists()
            and not wrap.exists()
            and not (directory / "vault.db").exists()
        ):
            private_write(root, os.urandom(32))
            pk = rsa.generate_private_key(public_exponent=65537, key_size=3072)
            private_write(
                wrap,
                pk.private_bytes(
                    ser.Encoding.PEM,
                    ser.PrivateFormat.PKCS8,
                    ser.BestAvailableEncryption(root.read_bytes()),
                ),
            )
        if not root.exists() or not wrap.exists():
            raise RuntimeError("Missing key files. Restore the matching vault backup.")
        self.root = root.read_bytes()
        self.key = ser.load_pem_private_key(wrap.read_bytes(), self.root)
        self.protector = AESGCM(self.derive("account secrets"))

    def derive(self, label):
        return hmac.digest(self.root, canonical("EV1", label), "sha256")

    def mac(self, label, *values):
        return hmac.digest(self.derive(label), canonical(*values), "sha256").hex()

    def protect(self, data, context):
        n = os.urandom(12)
        return n + self.protector.encrypt(n, data, context.encode())

    def recover(self, data, context):
        return self.protector.decrypt(data[:12], data[12:], context.encode())

    def teacher_key(self, handle):
        sk = ed25519.Ed25519PrivateKey.generate()
        return self.protect(
            sk.private_bytes_raw(), "sign:" + handle
        ), sk.public_key().public_bytes_raw()

    def grant_mac(self, g):
        return self.mac("release", *(g[k] for k in GRANT_FIELDS))

    def valid_grant(self, g):
        return hmac.compare_digest(self.grant_mac(g), g["proof"])

    @staticmethod
    def manifest(p):
        return canonical("ExamVault/paper/v1", *(p[k] for k in PAPER_FIELDS))

    def seal(self, raw, info, teacher):
        aad = self.manifest(info)
        dek = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(12)
        sealed = AESGCM(dek).encrypt(nonce, raw, aad)
        wrapped = self.key.public_key().encrypt(dek, OAEP)
        sk = ed25519.Ed25519PrivateKey.from_private_bytes(
            self.recover(teacher["signing"], "sign:" + teacher["handle"])
        )
        return dict(nonce=nonce, sealed=sealed, wrapped=wrapped, signature=sk.sign(aad))

    def open(self, p, verification):
        try:
            aad = self.manifest(p)
            ed25519.Ed25519PublicKey.from_public_bytes(verification).verify(
                p["signature"], aad
            )
            dek = self.key.decrypt(p["wrapped"], OAEP)
            raw = AESGCM(dek).decrypt(p["nonce"], p["sealed"], aad)
            if len(raw) != p["size"] or not hmac.compare_digest(sha(raw), p["digest"]):
                raise ValueError("Invalid contents")
            return raw
        except (InvalidTag, InvalidSignature, ValueError, TypeError) as e:
            raise IntegrityError("Integrity check failed") from e
