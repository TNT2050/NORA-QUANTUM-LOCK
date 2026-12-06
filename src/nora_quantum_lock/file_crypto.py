"""Versioned AES-256-GCM file-envelope primitives.

This local-file MVP is not a custom network protocol and requires independent
security review before production use.
"""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

FORMAT: Final = "NQL-FILE"
VERSION: Final = 1
SALT_BYTES: Final = 16
NONCE_BYTES: Final = 12
KEY_BYTES: Final = 32
SCRYPT_N: Final = 2**15
SCRYPT_R: Final = 8
SCRYPT_P: Final = 1
MAX_HEADER_BYTES: Final = 4096


class NQLDecryptionError(ValueError):
    """Raised when an NQL envelope cannot be authenticated or decoded."""


def _derive_key(password: str, salt: bytes) -> bytes:
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string.")
    if len(salt) != SALT_BYTES:
        raise ValueError("Invalid salt length.")
    return Scrypt(
        salt=salt, length=KEY_BYTES, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P
    ).derive(password.encode("utf-8"))


def encrypt_bytes(plaintext: bytes, password: str) -> bytes:
    """Encrypt bytes into an authenticated, versioned NQL envelope."""
    if not isinstance(plaintext, bytes):
        raise TypeError("plaintext must be bytes")
    salt, nonce = os.urandom(SALT_BYTES), os.urandom(NONCE_BYTES)
    header = {
        "format": FORMAT, "version": VERSION, "kdf": "scrypt",
        "kdf_n": SCRYPT_N, "kdf_r": SCRYPT_R, "kdf_p": SCRYPT_P,
        "cipher": "AES-256-GCM",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
    }
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode()
    key = _derive_key(password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, header_bytes)
    return len(header_bytes).to_bytes(4, "big") + header_bytes + ciphertext


def decrypt_bytes(envelope: bytes, password: str) -> bytes:
    """Authenticate and decrypt an NQL envelope; reject unknown parameters."""
    if not isinstance(envelope, bytes) or len(envelope) < 4:
        raise NQLDecryptionError("Invalid or truncated NQL envelope.")
    header_length = int.from_bytes(envelope[:4], "big")
    if header_length <= 0 or header_length > MAX_HEADER_BYTES:
        raise NQLDecryptionError("Invalid NQL header length.")
    if len(envelope) < 4 + header_length + 16:
        raise NQLDecryptionError("Truncated NQL envelope.")

    header_bytes = envelope[4:4 + header_length]
    ciphertext = envelope[4 + header_length:]
    try:
        header = json.loads(header_bytes.decode("utf-8"))
        expected = {
            "format": FORMAT, "version": VERSION, "kdf": "scrypt",
            "kdf_n": SCRYPT_N, "kdf_r": SCRYPT_R, "kdf_p": SCRYPT_P,
            "cipher": "AES-256-GCM",
        }
        if any(header.get(k) != v for k, v in expected.items()):
            raise NQLDecryptionError("Unsupported NQL envelope parameters.")
        salt = base64.b64decode(header["salt"], validate=True)
        nonce = base64.b64decode(header["nonce"], validate=True)
        if len(salt) != SALT_BYTES or len(nonce) != NONCE_BYTES:
            raise NQLDecryptionError("Invalid NQL salt or nonce.")
        return AESGCM(_derive_key(password, salt)).decrypt(
            nonce, ciphertext, header_bytes
        )
    except NQLDecryptionError:
        raise
    except (InvalidTag, KeyError, TypeError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise NQLDecryptionError(
            "Decryption failed: wrong password or modified data."
        ) from exc


def encrypt_file(source: str | Path, destination: str | Path, password: str) -> None:
    """Encrypt a file and write the envelope to destination."""
    Path(destination).write_bytes(encrypt_bytes(Path(source).read_bytes(), password))


def decrypt_file(source: str | Path, destination: str | Path, password: str) -> None:
    """Decrypt an NQL envelope and write plaintext to destination."""
    Path(destination).write_bytes(decrypt_bytes(Path(source).read_bytes(), password))
