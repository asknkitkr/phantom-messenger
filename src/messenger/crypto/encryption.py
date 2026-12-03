"""Hybrid end-to-end message encryption and authentication."""

from __future__ import annotations

import struct
import time

from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)
from nacl.secret import SecretBox
from nacl.signing import SigningKey, VerifyKey
from nacl.utils import random

from messenger.config import NONCE_SIZE

_MESSAGE_MAGIC = b"PMM4"
_MESSAGE_CONTEXT = b"PhantomMessenger-Message-v4"
_ED_SIGNATURE_SIZE = 64
_MLDSA65_SIGNATURE_SIZE = 3309
_KEM_CIPHERTEXT_SIZE = 1088
_EPHEMERAL_PUBLIC_KEY_SIZE = 32
_HEADER_SIZE = len(_MESSAGE_MAGIC) + 2


class MessageEncryptor:
    """Encrypt with a hybrid key and require Ed25519 plus ML-DSA signatures."""

    _TIMESTAMP_FORMAT = ">d"
    _TIMESTAMP_SIZE = struct.calcsize(_TIMESTAMP_FORMAT)

    def __init__(
        self,
        shared_secret: bytes,
        signing_key: SigningKey,
        pq_signing_key: MLDSA65PrivateKey,
    ) -> None:
        if len(shared_secret) != SecretBox.KEY_SIZE:
            raise ValueError("Invalid hybrid message key length")
        self._box = SecretBox(shared_secret)
        self._signing_key = signing_key
        self._pq_signing_key = pq_signing_key

    @staticmethod
    def extract_kem_ciphertext(data: bytes) -> bytes:
        """Read the authenticated ML-KEM ciphertext before decrypting a message."""
        return MessageEncryptor.extract_key_material(data)[1]

    @staticmethod
    def extract_key_material(data: bytes) -> tuple[bytes, bytes]:
        """Read the authenticated ephemeral X25519 and ML-KEM fields."""
        minimum = (
            _HEADER_SIZE
            + _EPHEMERAL_PUBLIC_KEY_SIZE
            + _KEM_CIPHERTEXT_SIZE
            + NONCE_SIZE
            + SecretBox.MACBYTES
            + _ED_SIGNATURE_SIZE
            + _MLDSA65_SIGNATURE_SIZE
        )
        if len(data) < minimum or not data.startswith(_MESSAGE_MAGIC):
            raise ValueError("Message too short or not a supported hybrid envelope")
        kem_length = struct.unpack(">H", data[len(_MESSAGE_MAGIC) : _HEADER_SIZE])[0]
        if kem_length != _KEM_CIPHERTEXT_SIZE:
            raise ValueError("Invalid ML-KEM ciphertext length")
        ephemeral_start = _HEADER_SIZE
        kem_start = ephemeral_start + _EPHEMERAL_PUBLIC_KEY_SIZE
        return data[ephemeral_start:kem_start], data[kem_start : kem_start + kem_length]

    def encrypt(
        self, plaintext: str, kem_ciphertext: bytes, ephemeral_public_key: bytes
    ) -> bytes:
        if len(kem_ciphertext) != _KEM_CIPHERTEXT_SIZE:
            raise ValueError("Invalid ML-KEM ciphertext")
        if len(ephemeral_public_key) != _EPHEMERAL_PUBLIC_KEY_SIZE:
            raise ValueError("Invalid ephemeral X25519 public key")
        envelope = struct.pack(self._TIMESTAMP_FORMAT, time.time()) + plaintext.encode("utf-8")
        encrypted = self._box.encrypt(envelope, nonce=random(NONCE_SIZE))
        signed_data = (
            _MESSAGE_MAGIC
            + struct.pack(">H", len(kem_ciphertext))
            + ephemeral_public_key
            + kem_ciphertext
            + encrypted
        )
        return (
            signed_data
            + self._signing_key.sign(_MESSAGE_CONTEXT + signed_data).signature
            + self._pq_signing_key.sign(signed_data, _MESSAGE_CONTEXT)
        )

    def decrypt(
        self,
        data: bytes,
        sender_verify_key: VerifyKey,
        sender_pq_verify_key: MLDSA65PublicKey,
    ) -> tuple[str, float]:
        ephemeral_public_key, kem_ciphertext = self.extract_key_material(data)
        signature_start = len(data) - _ED_SIGNATURE_SIZE - _MLDSA65_SIGNATURE_SIZE
        signed_data = data[:signature_start]
        ed_signature = data[signature_start : signature_start + _ED_SIGNATURE_SIZE]
        pq_signature = data[signature_start + _ED_SIGNATURE_SIZE :]
        if len(signed_data) <= _HEADER_SIZE + len(ephemeral_public_key) + len(kem_ciphertext):
            raise ValueError("Message is too short")
        sender_verify_key.verify(_MESSAGE_CONTEXT + signed_data, ed_signature)
        sender_pq_verify_key.verify(pq_signature, signed_data, _MESSAGE_CONTEXT)
        encrypted = signed_data[_HEADER_SIZE + len(ephemeral_public_key) + len(kem_ciphertext) :]
        decrypted = self._box.decrypt(encrypted)
        if len(decrypted) < self._TIMESTAMP_SIZE:
            raise ValueError("Decrypted envelope too short")
        timestamp = struct.unpack(self._TIMESTAMP_FORMAT, decrypted[: self._TIMESTAMP_SIZE])[0]
        return decrypted[self._TIMESTAMP_SIZE :].decode("utf-8"), timestamp

    @staticmethod
    def pq_verify_key(value: str) -> MLDSA65PublicKey:
        import base64

        return MLDSA65PublicKey.from_public_bytes(base64.b64decode(value.encode("ascii"), validate=True))

    @staticmethod
    def is_valid_text(text: str) -> bool:
        """Allow text while excluding emoji and unsupported symbols."""
        for ch in text:
            cp = ord(ch)
            if cp in (0x09, 0x0A, 0x0D) or 0x20 <= cp <= 0x007E:
                continue
            if 0x00A0 <= cp <= 0x024F or 0x2000 <= cp <= 0x206F:
                continue
            return False
        return True
