"""
common/crypto.py
Cryptographic utilities for the Zero-Trust VPN system.

"""

import hashlib
import os
import struct
from typing import Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    PrivateFormat,
    NoEncryption,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.exceptions import InvalidSignature

from .types import Certificate


# ---------------------------------------------------------------------------
# Key generation & identity
# ---------------------------------------------------------------------------

def generate_keypair() -> Tuple[bytes, Ed25519PrivateKey]:
    """
    Create a new Ed25519 keypair.
    Returns (public_key_bytes, private_key_object).
    """
    private_key = Ed25519PrivateKey.generate()
    public_key_bytes = private_key.public_key().public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )
    return public_key_bytes, private_key


def compute_node_id(public_key_bytes: bytes) -> str:
    return hashlib.sha256(public_key_bytes).hexdigest()


# ---------------------------------------------------------------------------
# Challenge (nonce) generation
# ---------------------------------------------------------------------------

def generate_challenge(length: int = 32) -> bytes:
    return os.urandom(length)


# ---------------------------------------------------------------------------
# Signing & verification
# ---------------------------------------------------------------------------

def sign(data: bytes, private_key: Ed25519PrivateKey) -> bytes:
    return private_key.sign(data)


def verify(public_key_bytes: bytes, message: bytes, signature: bytes) -> bool:
    try:
        pub_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
        pub_key.verify(signature, message)
        return True
    except InvalidSignature:
        return False
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Certificate signature helpers
# ---------------------------------------------------------------------------

def certificate_sign_message(cert: Certificate) -> bytes:
    pub_hex = cert.public_key.hex()
    msg = f"{cert.node_id}:{cert.service_name}:{pub_hex}:{int(cert.expires_at.timestamp())}"
    return msg.encode("utf-8")


def verify_certificate_signature(cert: Certificate, controller_public_key_bytes: bytes) -> bool:
    message = certificate_sign_message(cert)
    return verify(controller_public_key_bytes, message, cert.controller_sig)



_XCHACHA_NONCE_SIZE = 24   
_CHACHA_KEY_SIZE = 32


def derive_shared_secret(
    our_private_key: Ed25519PrivateKey,
    their_public_key_bytes: bytes,
) -> bytes:
    our_pub_bytes = our_private_key.public_key().public_bytes(
        encoding=Encoding.Raw, format=PublicFormat.Raw
    )

    h = hashlib.sha256()
    h.update(b"zero-trust-vpn-shared-key-v1")

    # Sort to ensure both sides arrive at the same key regardless of who calls first
    if our_pub_bytes < their_public_key_bytes:
        h.update(our_pub_bytes)
        h.update(their_public_key_bytes)
    else:
        h.update(their_public_key_bytes)
        h.update(our_pub_bytes)

    shared_key = h.digest()
    print(f"[CRYPTO DEBUG] Derived shared key: {shared_key[:8].hex()}...")
    return shared_key


class SecureChannel:
    def __init__(self, key: bytes) -> None:
        if len(key) != _CHACHA_KEY_SIZE:
            raise ValueError(f"Key must be {_CHACHA_KEY_SIZE} bytes, got {len(key)}")
        self._aead = ChaCha20Poly1305(key)
        self._counter: int = 0

    def _make_nonce(self) -> bytes:
        nonce = struct.pack("<Q", self._counter) + b"\x00" * 4  # 8 + 4 = 12 bytes
        return nonce

    def encrypt(self, plaintext: bytes) -> bytes:
        self._counter += 1
        nonce = self._make_nonce()
        ciphertext = self._aead.encrypt(nonce, plaintext, associated_data=None)
        return nonce + ciphertext

    def decrypt(self, data: bytes) -> bytes:
        nonce_size = 12
        if len(data) < nonce_size:
            raise ValueError("Ciphertext too short")
        nonce = data[:nonce_size]
        ciphertext = data[nonce_size:]
        try:
            return self._aead.decrypt(nonce, ciphertext, associated_data=None)
        except Exception as exc:
            raise ValueError(f"Decryption failed (authentication tag mismatch): {exc}") from exc


def new_secure_channel(key: bytes) -> SecureChannel:
    return SecureChannel(key)
