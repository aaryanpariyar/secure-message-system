"""
crypto_utils.py
---------------
Cryptographic helper functions for the Secure Messaging Application.
Provides:
  - RSA-2048 key pair generation & serialisation
  - AES-256-GCM symmetric encryption / decryption
  - Hybrid encrypt/decrypt  (RSA wraps the AES session key)
  - Nonce + timestamp validation to prevent replay attacks
"""

import os
import time
import json
import base64
import hashlib
import hmac

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_seen_nonces: dict[str, float] = {}   # nonce -> arrival timestamp
NONCE_TTL_SECONDS = 30                # messages older than this are rejected


def generate_nonce() -> str:
    return os.urandom(32).hex()


def make_timestamp() -> float:
    return time.time()


def validate_nonce_and_timestamp(nonce: str, timestamp: float) -> bool:

    now = time.time()
    # Purge expired nonces to prevent unbounded memory growth
    expired = [n for n, t in _seen_nonces.items() if now - t > NONCE_TTL_SECONDS]
    for n in expired:
        del _seen_nonces[n]

    # Reject stale messages
    if abs(now - timestamp) > NONCE_TTL_SECONDS:
        return False

    # Reject replayed nonces
    if nonce in _seen_nonces:
        return False

    _seen_nonces[nonce] = now
    return True


# ---------------------------------------------------------------------------
# Password hashing (PBKDF2-HMAC-SHA256)
# ---------------------------------------------------------------------------

def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    
    if salt is None:
        salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations=260_000)
    return dk.hex(), salt.hex()


def verify_password(password: str, stored_hash: str, stored_salt: str) -> bool:
    """Return True if *password* matches the stored hash + salt."""
    salt = bytes.fromhex(stored_salt)
    candidate_hash, _ = hash_password(password, salt)
    return hmac.compare_digest(candidate_hash, stored_hash)


# ---------------------------------------------------------------------------
# RSA key generation & serialisation
# ---------------------------------------------------------------------------

def generate_rsa_key_pair():
    """Generate a 2048-bit RSA key pair."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    return private_key, private_key.public_key()


def serialize_public_key(public_key) -> bytes:
    """PEM-encode a public key for transmission."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_public_key(pem_bytes: bytes):
    """Deserialise a PEM public key."""
    return serialization.load_pem_public_key(pem_bytes)


# ---------------------------------------------------------------------------
# AES-256-GCM symmetric encryption
# ---------------------------------------------------------------------------

def aes_encrypt(key: bytes, plaintext: bytes) -> dict:
    """
    Encrypt *plaintext* with AES-256-GCM.
    Returns a dict with base64-encoded 'nonce' and 'ciphertext'.
    The GCM tag is appended to the ciphertext by the library.
    """
    assert len(key) == 32, "AES-256 requires a 32-byte key"
    nonce = os.urandom(12)          # 96-bit nonce recommended for GCM
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, plaintext, None)
    return {
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ct).decode(),
    }


def aes_decrypt(key: bytes, package: dict) -> bytes:
    """Decrypt a package produced by *aes_encrypt*."""
    nonce = base64.b64decode(package["nonce"])
    ct    = base64.b64decode(package["ciphertext"])
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ct, None)


# ---------------------------------------------------------------------------
# Hybrid RSA+AES encrypt / decrypt
# ---------------------------------------------------------------------------

def hybrid_encrypt(recipient_public_key, plaintext: bytes) -> dict:
    """
    1. Generate a random 32-byte AES session key.
    2. Encrypt the plaintext with AES-256-GCM.
    3. Encrypt the session key with the recipient's RSA-2048 public key
       (OAEP/SHA-256 padding).
    Returns a JSON-serialisable dict.
    """
    session_key = os.urandom(32)
    encrypted_body  = aes_encrypt(session_key, plaintext)
    encrypted_key   = recipient_public_key.encrypt(
        session_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return {
        "encrypted_key": base64.b64encode(encrypted_key).decode(),
        **encrypted_body,
    }


def hybrid_decrypt(private_key, package: dict) -> bytes:
    """Reverse of *hybrid_encrypt*."""
    encrypted_key = base64.b64decode(package["encrypted_key"])
    session_key = private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return aes_decrypt(session_key, package)


# ---------------------------------------------------------------------------
# Message envelope helpers
# ---------------------------------------------------------------------------

def wrap_message(sender: str, plaintext: str,
                 recipient_public_key,
                 sender_private_key) -> str:
    """
    Build a signed + encrypted message envelope as a JSON string.

    Fields (after decryption):
      sender, text, nonce, timestamp
    The entire ciphertext package is also signed with the sender's
    RSA private key (PSS/SHA-256) to prevent spoofing.
    """
    nonce     = generate_nonce()
    timestamp = make_timestamp()
    payload   = json.dumps({
        "sender":    sender,
        "text":      plaintext,
        "nonce":     nonce,
        "timestamp": timestamp,
    }).encode()

    package = hybrid_encrypt(recipient_public_key, payload)
    # Sign the serialised package bytes for authenticity
    pkg_bytes = json.dumps(package, sort_keys=True).encode()
    signature = sender_private_key.sign(
        pkg_bytes,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    envelope = {
        "package":   package,
        "signature": base64.b64encode(signature).decode(),
        "sender":    sender,
    }
    return json.dumps(envelope)


def unwrap_message(envelope_json: str,
                   recipient_private_key,
                   sender_public_key) -> dict | None:
    """
    Verify signature, decrypt, and validate replay fields.
    Returns the inner payload dict on success, None on any failure.
    """
    try:
        envelope  = json.loads(envelope_json)
        package   = envelope["package"]
        signature = base64.b64decode(envelope["signature"])

        # 1. Verify signature
        pkg_bytes = json.dumps(package, sort_keys=True).encode()
        sender_public_key.verify(
            signature,
            pkg_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )

        # 2. Decrypt
        payload = json.loads(hybrid_decrypt(recipient_private_key, package))

        # 3. Replay check
        if not validate_nonce_and_timestamp(payload["nonce"], payload["timestamp"]):
            return None

        return payload
    except Exception:
        return None
