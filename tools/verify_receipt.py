"""Offline verification of a PDF and the teacher-signed manifest. No server or database needed."""

import argparse
import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def verify(receipt, pdf, expected_key):
    public = bytes.fromhex(receipt["public_key"])
    if (
        hashlib.sha256(public).hexdigest()
        != expected_key.replace(":", "").strip().lower()
    ):
        raise ValueError("Unrecognised signing key")
    signed = bytes.fromhex(receipt["manifest"])
    Ed25519PublicKey.from_public_bytes(public).verify(
        bytes.fromhex(receipt["signature"]), signed
    )
    version, pid, owner, course, title, created, digest, size, pages, scan = json.loads(
        signed
    )
    if (
        version != "ExamVault/paper/v1"
        or size != len(pdf)
        or hashlib.sha256(pdf).hexdigest() != digest
    ):
        raise ValueError("PDF does not match this version of the signed record")
    return pid, course


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("pdf", type=Path)
    parser.add_argument(
        "fingerprint", help="Trusted signer SHA-256 fingerprint, obtained separately"
    )
    args = parser.parse_args()
    try:
        result = verify(
            json.loads(args.receipt.read_text(encoding="utf8")),
            args.pdf.read_bytes(),
            args.fingerprint,
        )
    except (OSError, KeyError, TypeError, ValueError, InvalidSignature):
        parser.exit(
            1, "Verification failed. Check the trusted fingerprint, PDF and receipt.\n"
        )
    print("Verified signed PDF", *result)
