"""Identity, key agreement, and post-quantum key management."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from nacl.encoding import HexEncoder, RawEncoder
from nacl.hash import blake2b
from nacl.public import Box, PrivateKey, PublicKey
from nacl.pwhash import argon2id
from nacl.secret import SecretBox
from nacl.signing import SigningKey, VerifyKey
from nacl.utils import random

from messenger.config import KEYS_DIR, KEY_SIZE

KEY_BUNDLE_VERSION = 3
_BUNDLE_CONTEXT = b"PhantomMessenger-KeyBundle-v3"
_MESSAGE_KEY_CONTEXT = b"PhantomMessenger-HybridMessageKey-v3"
_RECEIPT_CONTEXT = b"PhantomMessenger-DeliveryReceipt-v3"
_RECEIPT_MAGIC = b"PMA3"
_BROADCAST_CONTEXT = b"PhantomMessenger-Broadcast-v1"
_BROADCAST_MAGIC = b"PMB1"
_ED_SIGNATURE_SIZE = 64
_MLDSA65_SIGNATURE_SIZE = 3309
_MLKEM_PUBLIC_KEY_SIZE = 1184
_MLKEM_CIPHERTEXT_SIZE = 1088
_MLDSA_PUBLIC_KEY_SIZE = 1952


class KeyManager:
    """Manage the authenticated hybrid identity used by Phantom Messenger."""

    def __init__(self, keys_dir: Path = KEYS_DIR) -> None:
        self._keys_dir = keys_dir
        self._keys_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._restrict_permissions(self._keys_dir, 0o700)
        self._signing_key: SigningKey | None = None
        self._private_key: PrivateKey | None = None
        self._mlkem_private_key: MLKEM768PrivateKey | None = None
        self._mldsa_private_key: MLDSA65PrivateKey | None = None
        self._needs_security_upgrade = False

    @property
    def signing_key(self) -> SigningKey:
        if self._signing_key is None:
            raise RuntimeError("Keys not loaded. Call generate() or load() first.")
        return self._signing_key

    @property
    def verify_key(self) -> VerifyKey:
        return self.signing_key.verify_key

    @property
    def private_key(self) -> PrivateKey:
        if self._private_key is None:
            raise RuntimeError("Keys not loaded. Call generate() or load() first.")
        return self._private_key

    @property
    def public_key(self) -> PublicKey:
        return self.private_key.public_key

    @property
    def mlkem_private_key(self) -> MLKEM768PrivateKey:
        if self._mlkem_private_key is None:
            raise RuntimeError("Post-quantum keys not loaded. Call generate() or load() first.")
        return self._mlkem_private_key

    @property
    def mldsa_private_key(self) -> MLDSA65PrivateKey:
        if self._mldsa_private_key is None:
            raise RuntimeError("Post-quantum keys not loaded. Call generate() or load() first.")
        return self._mldsa_private_key

    @property
    def identity_hex(self) -> str:
        return self.verify_key.encode(encoder=HexEncoder).decode("ascii")

    @property
    def public_key_hex(self) -> str:
        return self.public_key.encode(encoder=HexEncoder).decode("ascii")

    @property
    def kem_public_key(self) -> str:
        return self._encode_base64(self.mlkem_private_key.public_key().public_bytes_raw())

    @property
    def pq_verify_key(self) -> str:
        return self._encode_base64(self.mldsa_private_key.public_key().public_bytes_raw())

    def generate(self) -> None:
        self._signing_key = SigningKey.generate()
        self._private_key = PrivateKey.generate()
        self._mlkem_private_key = MLKEM768PrivateKey.generate()
        self._mldsa_private_key = MLDSA65PrivateKey.generate()
        self._needs_security_upgrade = False

    def has_keys(self) -> bool:
        return (self._keys_dir / "identity.key").exists()

    def reset(self) -> None:
        self._clear_loaded_keys()
        self.reset_files()

    def save(self, passphrase: str) -> None:
        if self.has_keys():
            raise FileExistsError("An identity already exists; refusing to overwrite it.")
        self._write_identity(passphrase)

    def upgrade_security_material(self, passphrase: str) -> bool:
        if not self._needs_security_upgrade:
            return False
        self._write_identity(passphrase)
        return True

    def load(self, passphrase: str) -> bool:
        key_path = self._keys_dir / "identity.key"
        if not key_path.exists():
            return False
        try:
            encrypted = key_path.read_bytes()
            # PMK3 = Argon2id INTERACTIVE (fast unlock); PMK2/legacy = MODERATE.
            header = encrypted[:4]
            if header in (b"PMK2", b"PMK3"):
                interactive = header == b"PMK3"
                salt = encrypted[4 : 4 + argon2id.SALTBYTES]
                ciphertext = encrypted[4 + argon2id.SALTBYTES :]
                if len(salt) != argon2id.SALTBYTES:
                    return False
            else:
                interactive = False
                salt = self._legacy_salt()
                ciphertext = encrypted
            bundle = json.loads(
                SecretBox(self._derive_key(passphrase, salt, interactive)).decrypt(ciphertext)
            )
            self._load_private_bundle(bundle)
            self._needs_security_upgrade = not interactive or not self._bundle_has_pq_keys(bundle)
            return True
        except Exception:
            self._clear_loaded_keys()
            return False

    def export_private_bundle(self) -> dict[str, str]:
        return {
            "signing_key": self.signing_key.encode(encoder=HexEncoder).decode(),
            "private_key": self.private_key.encode(encoder=HexEncoder).decode(),
            "mlkem_seed": self._encode_base64(self.mlkem_private_key.private_bytes_raw()),
            "mldsa_seed": self._encode_base64(self.mldsa_private_key.private_bytes_raw()),
        }

    def restore_private_bundle(self, bundle: dict[str, str], passphrase: str) -> None:
        self._load_private_bundle(bundle)
        self.reset_files()
        self._needs_security_upgrade = False
        self._write_identity(passphrase)

    def reset_files(self) -> None:
        if self._keys_dir.exists():
            shutil.rmtree(self._keys_dir)
        self._keys_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._restrict_permissions(self._keys_dir, 0o700)

    def get_public_bundle(self) -> dict[str, str | int]:
        bundle: dict[str, str | int] = {
            "version": KEY_BUNDLE_VERSION,
            "verify_key": self.identity_hex,
            "public_key": self.public_key_hex,
            "kem_key": self.kem_public_key,
            "pq_verify_key": self.pq_verify_key,
        }
        payload = self._bundle_payload(bundle)
        bundle["signature"] = self.signing_key.sign(_BUNDLE_CONTEXT + payload).signature.hex()
        bundle["pq_signature"] = self._encode_base64(
            self.mldsa_private_key.sign(payload, _BUNDLE_CONTEXT)
        )
        return bundle

    @classmethod
    def verify_peer_bundle(cls, bundle: object) -> bool:
        if not isinstance(bundle, dict):
            return False
        try:
            if bundle.get("version") != KEY_BUNDLE_VERSION:
                return False
            verify_key = bundle["verify_key"]
            public_key = bundle["public_key"]
            signature = bundle["signature"]
            if not all(isinstance(value, str) for value in (verify_key, public_key, signature)):
                return False
            if len(bytes.fromhex(verify_key)) != 32 or len(bytes.fromhex(public_key)) != 32:
                return False
            ed_signature = bytes.fromhex(signature)
            if len(ed_signature) != _ED_SIGNATURE_SIZE:
                return False
            kem_key = cls._decode_base64(bundle["kem_key"], _MLKEM_PUBLIC_KEY_SIZE)
            pq_verify_key = cls._decode_base64(bundle["pq_verify_key"], _MLDSA_PUBLIC_KEY_SIZE)
            pq_signature = cls._decode_base64(bundle["pq_signature"], _MLDSA65_SIGNATURE_SIZE)
            payload = cls._bundle_payload(bundle)
            VerifyKey(verify_key.encode("ascii"), encoder=HexEncoder).verify(
                _BUNDLE_CONTEXT + payload, ed_signature
            )
            MLDSA65PublicKey.from_public_bytes(pq_verify_key).verify(
                pq_signature, payload, _BUNDLE_CONTEXT
            )
            MLKEM768PublicKey.from_public_bytes(kem_key)
            return True
        except Exception:
            return False

    @classmethod
    def bundle_fingerprint(cls, first: dict[str, Any], second: dict[str, Any]) -> str:
        payloads = sorted((cls._bundle_payload(first), cls._bundle_payload(second)))
        digest = hashlib.sha256(b"PhantomMessenger-ContactCheck-v3" + b"".join(payloads)).hexdigest()
        return " ".join(digest[index : index + 4].upper() for index in range(0, 32, 4))

    def encapsulate_message_key(
        self, peer_public_key_hex: str, peer_kem_key: str
    ) -> tuple[bytes, bytes, str]:
        # ponytail: static recipient KEM keys support offline mesh delivery; signed
        # one-time prekeys and a double ratchet remain the full forward-secrecy upgrade.
        ephemeral_private = PrivateKey.generate()
        ephemeral_public = ephemeral_private.public_key.encode()
        peer_public = PublicKey(peer_public_key_hex.encode("ascii"), encoder=HexEncoder)
        raw_shared = Box(ephemeral_private, peer_public).shared_key()
        pq_shared, kem_ciphertext = MLKEM768PublicKey.from_public_bytes(
            self._decode_base64(peer_kem_key, _MLKEM_PUBLIC_KEY_SIZE)
        ).encapsulate()
        return (
            self._derive_hybrid_message_key(
                peer_public_key_hex, peer_kem_key, pq_shared, ephemeral_public, raw_shared
            ),
            kem_ciphertext,
            ephemeral_public.hex(),
        )

    def decapsulate_message_key(
        self,
        peer_public_key_hex: str,
        peer_kem_key: str,
        kem_ciphertext: bytes,
        ephemeral_public_key_hex: str,
    ) -> bytes:
        if len(kem_ciphertext) != _MLKEM_CIPHERTEXT_SIZE:
            raise ValueError("Invalid ML-KEM ciphertext")
        try:
            ephemeral_public = bytes.fromhex(ephemeral_public_key_hex)
        except ValueError as exc:
            raise ValueError("Invalid ephemeral X25519 public key") from exc
        if len(ephemeral_public) != 32:
            raise ValueError("Invalid ephemeral X25519 public key")
        raw_shared = Box(
            self.private_key,
            PublicKey(ephemeral_public_key_hex.encode("ascii"), encoder=HexEncoder),
        ).shared_key()
        return self._derive_hybrid_message_key(
            peer_public_key_hex,
            peer_kem_key,
            self.mlkem_private_key.decapsulate(kem_ciphertext),
            ephemeral_public,
            raw_shared,
        )

    def sign_receipt(self, delivery_id: bytes) -> bytes:
        if len(delivery_id) != 32:
            raise ValueError("Invalid delivery identifier")
        signed = _RECEIPT_CONTEXT + delivery_id
        return (
            _RECEIPT_MAGIC
            + delivery_id
            + self.signing_key.sign(signed).signature
            + self.mldsa_private_key.sign(signed, _RECEIPT_CONTEXT)
        )

    @classmethod
    def verify_receipt(cls, payload: bytes, verify_key_hex: str, pq_verify_key: str) -> bytes:
        expected = len(_RECEIPT_MAGIC) + 32 + _ED_SIGNATURE_SIZE + _MLDSA65_SIGNATURE_SIZE
        if len(payload) != expected or not payload.startswith(_RECEIPT_MAGIC):
            raise ValueError("Invalid delivery receipt")
        start = len(_RECEIPT_MAGIC)
        delivery_id = payload[start : start + 32]
        ed_signature = payload[start + 32 : start + 32 + _ED_SIGNATURE_SIZE]
        pq_signature = payload[start + 32 + _ED_SIGNATURE_SIZE :]
        signed = _RECEIPT_CONTEXT + delivery_id
        VerifyKey(verify_key_hex.encode("ascii"), encoder=HexEncoder).verify(signed, ed_signature)
        MLDSA65PublicKey.from_public_bytes(
            cls._decode_base64(pq_verify_key, _MLDSA_PUBLIC_KEY_SIZE)
        ).verify(pq_signature, signed, _RECEIPT_CONTEXT)
        return delivery_id

    def sign_broadcast(self, payload: bytes) -> bytes:
        """Sign a shelter/disaster broadcast payload (Ed25519 only).

        Broadcasts are small and numerous; a 3.3KB ML-DSA signature on each
        would make SOS messages 20x larger. Authenticity is by key
        continuity (the sender key is inside the signed payload); private
        messages keep the full dual PQ signatures.
        """
        signed = _BROADCAST_MAGIC + payload
        return signed + self.signing_key.sign(_BROADCAST_CONTEXT + signed).signature

    @classmethod
    def verify_broadcast(cls, blob: bytes) -> dict:
        """Verify a broadcast blob; return its JSON payload (incl. sender)."""
        if len(blob) < len(_BROADCAST_MAGIC) + _ED_SIGNATURE_SIZE or not blob.startswith(
            _BROADCAST_MAGIC
        ):
            raise ValueError("Invalid broadcast")
        signed, signature = blob[:-_ED_SIGNATURE_SIZE], blob[-_ED_SIGNATURE_SIZE:]
        try:
            payload = json.loads(signed[len(_BROADCAST_MAGIC) :].decode("utf-8"))
            sender = payload["sender"]
            if not isinstance(sender, str) or len(bytes.fromhex(sender)) != 32:
                raise ValueError("Invalid broadcast sender")
            VerifyKey(sender.encode("ascii"), encoder=HexEncoder).verify(
                _BROADCAST_CONTEXT + signed, signature
            )
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError("Invalid broadcast signature") from exc
        if not isinstance(payload, dict):
            raise ValueError("Invalid broadcast payload")
        return payload

    def _derive_hybrid_message_key(
        self,
        peer_public_key_hex: str,
        peer_kem_key: str,
        pq_shared: bytes,
        ephemeral_public: bytes,
        raw_shared: bytes,
    ) -> bytes:
        peer_public = bytes.fromhex(peer_public_key_hex)
        peer_kem = self._decode_base64(peer_kem_key, _MLKEM_PUBLIC_KEY_SIZE)
        info = (
            _MESSAGE_KEY_CONTEXT
            + b"".join(sorted((self.public_key.encode(), peer_public)))
            + b"".join(sorted((self.mlkem_private_key.public_key().public_bytes_raw(), peer_kem)))
            + ephemeral_public
        )
        return HKDF(algorithm=hashes.SHA256(), length=KEY_SIZE, salt=None, info=info).derive(
            raw_shared + pq_shared
        )

    def _write_identity(self, passphrase: str) -> None:
        if self._signing_key is None or self._private_key is None:
            raise RuntimeError("No identity to save.")
        salt = random(argon2id.SALTBYTES)
        encrypted = b"PMK3" + salt + SecretBox(
            self._derive_key(passphrase, salt, interactive=True)
        ).encrypt(json.dumps(self.export_private_bundle(), separators=(",", ":")).encode("utf-8"))
        key_path = self._keys_dir / "identity.key"
        temporary_path = key_path.with_suffix(".tmp")
        temporary_path.write_bytes(encrypted)
        self._restrict_permissions(temporary_path, 0o600)
        os.replace(temporary_path, key_path)
        self._restrict_permissions(key_path, 0o600)
        public_path = self._keys_dir / "public.json"
        public_path.write_text(
            json.dumps(self.get_public_bundle(), separators=(",", ":")), encoding="utf-8"
        )
        self._restrict_permissions(public_path, 0o600)
        self._needs_security_upgrade = False

    def _load_private_bundle(self, bundle: dict[str, str]) -> None:
        self._signing_key = SigningKey(bundle["signing_key"], encoder=HexEncoder)
        self._private_key = PrivateKey(bundle["private_key"], encoder=HexEncoder)
        if self._bundle_has_pq_keys(bundle):
            self._mlkem_private_key = MLKEM768PrivateKey.from_seed_bytes(
                self._decode_base64(bundle["mlkem_seed"], 64)
            )
            self._mldsa_private_key = MLDSA65PrivateKey.from_seed_bytes(
                self._decode_base64(bundle["mldsa_seed"], 32)
            )
        else:
            self._mlkem_private_key = MLKEM768PrivateKey.generate()
            self._mldsa_private_key = MLDSA65PrivateKey.generate()

    @staticmethod
    def _bundle_has_pq_keys(bundle: dict[str, object]) -> bool:
        return all(isinstance(bundle.get(key), str) for key in ("mlkem_seed", "mldsa_seed"))

    @staticmethod
    def _bundle_payload(bundle: dict[str, Any]) -> bytes:
        fields = {
            "version": bundle.get("version"),
            "verify_key": bundle.get("verify_key"),
            "public_key": bundle.get("public_key"),
            "kem_key": bundle.get("kem_key"),
            "pq_verify_key": bundle.get("pq_verify_key"),
        }
        return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @staticmethod
    def _encode_base64(value: bytes) -> str:
        return base64.b64encode(value).decode("ascii")

    @staticmethod
    def _decode_base64(value: object, expected_length: int) -> bytes:
        if not isinstance(value, str):
            raise ValueError("Expected base64 text")
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
        if len(decoded) != expected_length:
            raise ValueError("Unexpected key length")
        return decoded

    @staticmethod
    def _derive_key(
        passphrase: str, salt: bytes | None = None, interactive: bool = False
    ) -> bytes:
        salt = salt or KeyManager._legacy_salt()
        # INTERACTIVE (64MB, ops=2) for PMK3 identity files: ~0.4s unlock vs
        # MODERATE (256MB, ops=3) ~2.3s. Still above OWASP minimums.
        opslimit = argon2id.OPSLIMIT_INTERACTIVE if interactive else argon2id.OPSLIMIT_MODERATE
        memlimit = argon2id.MEMLIMIT_INTERACTIVE if interactive else argon2id.MEMLIMIT_MODERATE
        return argon2id.kdf(
            KEY_SIZE,
            passphrase.encode("utf-8"),
            salt,
            opslimit=opslimit,
            memlimit=memlimit,
        )

    @staticmethod
    def _legacy_salt() -> bytes:
        return blake2b(
            b"PhantomMessenger-KeyDerivation-Salt",
            digest_size=argon2id.SALTBYTES,
            encoder=RawEncoder,
        )

    def _clear_loaded_keys(self) -> None:
        self._signing_key = None
        self._private_key = None
        self._mlkem_private_key = None
        self._mldsa_private_key = None
        self._needs_security_upgrade = False

    @staticmethod
    def _restrict_permissions(path: Path, mode: int) -> None:
        if os.name != "nt":
            path.chmod(mode)
