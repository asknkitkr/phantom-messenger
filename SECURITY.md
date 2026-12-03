# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 2.0.x   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in Phantom Messenger, please report it responsibly:

1. **Do NOT** open a public GitHub issue
2. Email the maintainer directly with:
   - A description of the vulnerability
   - Steps to reproduce
   - Potential impact assessment
3. Allow up to 72 hours for an initial response

## Security Architecture

Phantom Messenger uses the following cryptographic primitives:

| Component | Algorithm | Library |
|-----------|-----------|---------|
| Key Exchange | X25519 + ML-KEM-768 | PyNaCl + cryptography |
| Message Encryption | XSalsa20-Poly1305 | PyNaCl (libsodium) |
| Message Signing | Ed25519 + ML-DSA-65 | PyNaCl + cryptography |
| Key Derivation | Argon2id | PyNaCl (libsodium) |
| Database Encryption | AES-256-CBC | SQLCipher |

Public key bundles are versioned and signed with both identity algorithms. They bind the
X25519, ML-KEM, Ed25519, and ML-DSA public keys together before a contact can be trusted.
Each new message generates an ephemeral X25519 key, encapsulates a fresh ML-KEM secret, and combines
both with HKDF-SHA-256;
messages and delivery receipts require both Ed25519 and ML-DSA signatures.

Private key files are protected with Argon2id using a unique random salt per profile, and POSIX file permissions are restricted for the key directory and key files. An existing profile is upgraded with fresh salt and post-quantum keys after its next successful unlock.

## Security Limits

No software can be guaranteed unbreakable. The hybrid design protects new messages against either a classical X25519 break or an ML-KEM break alone, and a fresh sender X25519 key limits exposure if only the sender's long-term X25519 key is later compromised. Offline mesh delivery still uses static recipient keys, so compromise of a recipient's long-term private keys can expose captured traffic; signed one-time prekeys and a double ratchet are still required for full bidirectional forward secrecy. Initial peer keys must be compared through a trusted channel before trusting a contact. Use a unique passphrase with at least 12 characters and keep the device itself protected. No fingerprint or biometric is required.

Mesh relays store and forward encrypted payloads for up to seven days. Relays cannot decrypt message contents, but routing metadata (source and destination identity keys, packet size, and timing) is visible to them. Relaying is limited to previously trusted BLE peers and has a finite hop count.
