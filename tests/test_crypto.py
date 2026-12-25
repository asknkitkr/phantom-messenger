"""Unit tests for the cryptographic module."""

import json

import pytest
from messenger.crypto.keys import KeyManager
from messenger.crypto.encryption import MessageEncryptor

from nacl.secret import SecretBox
from nacl.signing import VerifyKey
from nacl.encoding import HexEncoder


class TestKeyManager:
    """Tests for key generation, storage, and exchange."""

    def test_generate_creates_keys(self, tmp_path):
        km = KeyManager(keys_dir=tmp_path / "keys")
        km.generate()

        assert km.signing_key is not None
        assert km.verify_key is not None
        assert km.private_key is not None
        assert km.public_key is not None

    def test_identity_hex_is_64_chars(self, tmp_path):
        km = KeyManager(keys_dir=tmp_path / "keys")
        km.generate()
        assert len(km.identity_hex) == 64
        assert len(km.public_key_hex) == 64

    def test_save_and_load(self, tmp_path):
        km = KeyManager(keys_dir=tmp_path / "keys")
        km.generate()
        original_identity = km.identity_hex
        original_pubkey = km.public_key_hex
        km.save("test_passphrase_123")

        # Load in a new instance
        km2 = KeyManager(keys_dir=tmp_path / "keys")
        assert km2.load("test_passphrase_123") is True
        assert km2.identity_hex == original_identity
        assert km2.public_key_hex == original_pubkey
        assert km2.kem_public_key == km.kem_public_key
        assert km2.pq_verify_key == km.pq_verify_key

    def test_legacy_profile_is_upgraded_after_unlock(self, tmp_path):
        keys_dir = tmp_path / "keys"
        original = KeyManager(keys_dir=keys_dir)
        original.generate()
        legacy_bundle = {
            "signing_key": original.signing_key.encode(encoder=HexEncoder).decode(),
            "private_key": original.private_key.encode(encoder=HexEncoder).decode(),
        }
        legacy_ciphertext = SecretBox(
            original._derive_key("legacy-passphrase", original._legacy_salt())
        ).encrypt(json.dumps(legacy_bundle).encode("utf-8"))
        (keys_dir / "identity.key").write_bytes(legacy_ciphertext)

        loaded = KeyManager(keys_dir=keys_dir)
        assert loaded.load("legacy-passphrase") is True
        old_identity = loaded.identity_hex

        assert loaded.upgrade_security_material("legacy-passphrase") is True
        assert loaded.upgrade_security_material("legacy-passphrase") is False

        reloaded = KeyManager(keys_dir=keys_dir)
        assert reloaded.load("legacy-passphrase") is True
        assert reloaded.identity_hex == old_identity
        assert (keys_dir / "identity.key").read_bytes().startswith(b"PMK3")

    def test_bundle_fingerprint_is_symmetric_and_binds_all_keys(self, tmp_path):
        alice = KeyManager(keys_dir=tmp_path / "alice")
        bob = KeyManager(keys_dir=tmp_path / "bob")
        alice.generate()
        bob.generate()
        alice_bundle = alice.get_public_bundle()
        bob_bundle = bob.get_public_bundle()

        assert KeyManager.bundle_fingerprint(alice_bundle, bob_bundle) == KeyManager.bundle_fingerprint(
            bob_bundle, alice_bundle
        )
        changed = dict(bob_bundle)
        changed["kem_key"] = alice_bundle["kem_key"]
        assert KeyManager.bundle_fingerprint(alice_bundle, changed) != KeyManager.bundle_fingerprint(
            alice_bundle, bob_bundle
        )

    def test_load_wrong_passphrase(self, tmp_path):
        km = KeyManager(keys_dir=tmp_path / "keys")
        km.generate()
        km.save("correct_passphrase")

        km2 = KeyManager(keys_dir=tmp_path / "keys")
        assert km2.load("wrong_passphrase") is False

    def test_load_no_keys(self, tmp_path):
        km = KeyManager(keys_dir=tmp_path / "keys")
        assert km.load("anything") is False

    def test_has_keys(self, tmp_path):
        km = KeyManager(keys_dir=tmp_path / "keys")
        assert km.has_keys() is False
        km.generate()
        km.save("pass")
        assert km.has_keys() is True

    def test_public_bundle_format(self, tmp_path):
        km = KeyManager(keys_dir=tmp_path / "keys")
        km.generate()
        bundle = km.get_public_bundle()
        assert bundle["version"] == 3
        assert {"verify_key", "public_key", "kem_key", "pq_verify_key", "signature", "pq_signature"} <= bundle.keys()
        assert len(bundle["verify_key"]) == 64
        assert len(bundle["public_key"]) == 64
        assert KeyManager.verify_peer_bundle(bundle) is True

    def test_verify_peer_bundle_rejects_key_substitution(self, tmp_path):
        km = KeyManager(keys_dir=tmp_path / "keys")
        km.generate()
        bundle = km.get_public_bundle()
        bundle["public_key"] = "a" * 64

        assert KeyManager.verify_peer_bundle(bundle) is False

    def test_verify_peer_bundle_invalid(self):
        assert KeyManager.verify_peer_bundle({"verify_key": "short"}) is False
        assert KeyManager.verify_peer_bundle({}) is False
        assert KeyManager.verify_peer_bundle("not a dict") is False

    def test_hybrid_key_agreement_and_receipt(self, tmp_path):
        alice = KeyManager(keys_dir=tmp_path / "alice")
        bob = KeyManager(keys_dir=tmp_path / "bob")
        alice.generate()
        bob.generate()

        secret_a, ciphertext, ephemeral_public_key = alice.encapsulate_message_key(
            bob.public_key_hex, bob.kem_public_key
        )
        secret_b = bob.decapsulate_message_key(
            alice.public_key_hex, alice.kem_public_key, ciphertext, ephemeral_public_key
        )
        assert secret_a == secret_b
        receipt = alice.sign_receipt(b"x" * 32)
        assert KeyManager.verify_receipt(receipt, alice.identity_hex, alice.pq_verify_key) == b"x" * 32


class TestMessageEncryptor:
    """Tests for message encryption and decryption."""

    @pytest.fixture
    def alice_bob(self, tmp_path):
        """Create two key managers and their encryptors."""
        alice_km = KeyManager(keys_dir=tmp_path / "alice")
        bob_km = KeyManager(keys_dir=tmp_path / "bob")
        alice_km.generate()
        bob_km.generate()

        shared_a, kem_ciphertext, ephemeral_public_key = alice_km.encapsulate_message_key(
            bob_km.public_key_hex, bob_km.kem_public_key
        )
        shared_b = bob_km.decapsulate_message_key(
            alice_km.public_key_hex,
            alice_km.kem_public_key,
            kem_ciphertext,
            ephemeral_public_key,
        )

        enc_a = MessageEncryptor(shared_a, alice_km.signing_key, alice_km.mldsa_private_key)
        enc_b = MessageEncryptor(shared_b, bob_km.signing_key, bob_km.mldsa_private_key)

        return alice_km, bob_km, enc_a, enc_b, kem_ciphertext, bytes.fromhex(ephemeral_public_key)

    def test_encrypt_decrypt_roundtrip(self, alice_bob):
        alice_km, bob_km, enc_a, enc_b, kem_ciphertext, ephemeral_public_key = alice_bob

        original = "Hello, Bob! This is a secret message."
        encrypted = enc_a.encrypt(original, kem_ciphertext, ephemeral_public_key)

        # Bob decrypts using Alice's verify key
        alice_vk = VerifyKey(alice_km.identity_hex.encode(), encoder=HexEncoder)
        plaintext, timestamp = enc_b.decrypt(
            encrypted, alice_vk, MessageEncryptor.pq_verify_key(alice_km.pq_verify_key)
        )

        assert plaintext == original
        assert timestamp > 0

    def test_different_messages_different_ciphertext(self, alice_bob):
        _, _, enc_a, _, kem_ciphertext, ephemeral_public_key = alice_bob
        ct1 = enc_a.encrypt("message one", kem_ciphertext, ephemeral_public_key)
        ct2 = enc_a.encrypt("message two", kem_ciphertext, ephemeral_public_key)
        assert ct1 != ct2

    def test_same_message_different_nonce(self, alice_bob):
        _, _, enc_a, _, kem_ciphertext, ephemeral_public_key = alice_bob
        ct1 = enc_a.encrypt("same message", kem_ciphertext, ephemeral_public_key)
        ct2 = enc_a.encrypt("same message", kem_ciphertext, ephemeral_public_key)
        # Different nonces means different ciphertext
        assert ct1 != ct2

    def test_tampered_message_fails(self, alice_bob):
        alice_km, _, enc_a, enc_b, kem_ciphertext, ephemeral_public_key = alice_bob
        encrypted = enc_a.encrypt("sensitive data", kem_ciphertext, ephemeral_public_key)

        # Tamper with a byte in the middle
        tampered = bytearray(encrypted)
        tampered[len(tampered) // 2] ^= 0xFF
        tampered = bytes(tampered)

        alice_vk = VerifyKey(alice_km.identity_hex.encode(), encoder=HexEncoder)
        with pytest.raises(Exception):
            enc_b.decrypt(tampered, alice_vk, MessageEncryptor.pq_verify_key(alice_km.pq_verify_key))

    def test_wrong_sender_key_fails(self, alice_bob, tmp_path):
        alice_km, bob_km, enc_a, enc_b, kem_ciphertext, ephemeral_public_key = alice_bob

        encrypted = enc_a.encrypt("from alice", kem_ciphertext, ephemeral_public_key)

        # Try to verify with a random key (not Alice's)
        fake_km = KeyManager(keys_dir=tmp_path / "fake")
        fake_km.generate()
        fake_vk = VerifyKey(fake_km.identity_hex.encode(), encoder=HexEncoder)

        with pytest.raises(Exception):
            enc_b.decrypt(encrypted, fake_vk, MessageEncryptor.pq_verify_key(alice_km.pq_verify_key))

    def test_too_short_message_raises(self, alice_bob):
        alice_km, _, _, enc_b, _, _ = alice_bob
        alice_vk = VerifyKey(alice_km.identity_hex.encode(), encoder=HexEncoder)
        with pytest.raises(ValueError, match="too short"):
            enc_b.decrypt(b"short", alice_vk, MessageEncryptor.pq_verify_key(alice_km.pq_verify_key))

    def test_is_valid_text_allows_ascii(self):
        assert MessageEncryptor.is_valid_text("Hello, World!") is True
        assert MessageEncryptor.is_valid_text("123 + 456 = 579") is True
        assert MessageEncryptor.is_valid_text("line1\nline2\ttab") is True

    def test_is_valid_text_blocks_emoji(self):
        assert MessageEncryptor.is_valid_text("Hello 😀") is False
        assert MessageEncryptor.is_valid_text("🔥") is False

    def test_is_valid_text_empty(self):
        assert MessageEncryptor.is_valid_text("") is True


def test_pmk2_identity_loads_and_upgrades_to_pmk3(tmp_path):
    """MODERATE-era PMK2 files still load, then upgrade to fast PMK3."""
    from nacl.secret import SecretBox as _SB
    from nacl.utils import random as _random
    from nacl.pwhash import argon2id as _argon2id

    keys_dir = tmp_path / "keys"
    original = KeyManager(keys_dir=keys_dir)
    original.generate()
    salt = _random(_argon2id.SALTBYTES)
    encrypted = b"PMK2" + salt + _SB(original._derive_key("pmk2-passphrase", salt)).encrypt(
        json.dumps(original.export_private_bundle()).encode("utf-8")
    )
    (keys_dir / "identity.key").write_bytes(encrypted)
    identity = original.identity_hex

    loaded = KeyManager(keys_dir=keys_dir)
    assert loaded.load("pmk2-passphrase") is True
    assert loaded.identity_hex == identity
    assert loaded.upgrade_security_material("pmk2-passphrase") is True
    assert (keys_dir / "identity.key").read_bytes().startswith(b"PMK3")

    reloaded = KeyManager(keys_dir=keys_dir)
    assert reloaded.load("pmk2-passphrase") is True
    assert reloaded.identity_hex == identity
    assert reloaded.upgrade_security_material("pmk2-passphrase") is False


def test_new_identity_is_pmk3(tmp_path):
    km = KeyManager(keys_dir=tmp_path / "keys")
    km.generate()
    km.save("fresh-passphrase")
    assert (tmp_path / "keys" / "identity.key").read_bytes().startswith(b"PMK3")


def test_broadcast_sign_verify_roundtrip(tmp_path):
    km = KeyManager(keys_dir=tmp_path / "keys")
    km.generate()
    payload = {"sender": km.identity_hex, "kind": "sos", "text": "SOS — need help"}
    blob = km.sign_broadcast(json.dumps(payload).encode("utf-8"))
    assert KeyManager.verify_broadcast(blob) == payload


def test_broadcast_tampered_payload_rejected(tmp_path):
    km = KeyManager(keys_dir=tmp_path / "keys")
    km.generate()
    payload = {"sender": km.identity_hex, "kind": "status", "text": "I'm OK"}
    blob = bytearray(km.sign_broadcast(json.dumps(payload).encode("utf-8")))
    blob[10] ^= 0x01
    with pytest.raises(ValueError):
        KeyManager.verify_broadcast(bytes(blob))
