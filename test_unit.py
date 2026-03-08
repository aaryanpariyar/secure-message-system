"""
tests/test_unit.py
------------------
Unit tests for the Secure Messaging Application.

Covers:
  - AES-256-GCM encrypt / decrypt
  - Hybrid RSA+AES encrypt / decrypt
  - Password hashing & verification
  - Nonce + timestamp replay prevention
  - Token-bucket rate limiter
  - Message wrap / unwrap (sign + encrypt + verify + decrypt)
"""

import sys
import os
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from crypto_utils import (
    aes_encrypt, aes_decrypt,
    hybrid_encrypt, hybrid_decrypt,
    hash_password, verify_password,
    generate_nonce, make_timestamp, validate_nonce_and_timestamp,
    generate_rsa_key_pair,
    wrap_message, unwrap_message,
    _seen_nonces,
)
from rate_limiter import TokenBucket, RateLimiter


# ===========================================================================
# AES-256-GCM
# ===========================================================================

class TestAES(unittest.TestCase):

    def setUp(self):
        self.key = os.urandom(32)

    def test_encrypt_decrypt_roundtrip(self):
        plaintext = b"Hello, secure world!"
        pkg = aes_encrypt(self.key, plaintext)
        self.assertEqual(aes_decrypt(self.key, pkg), plaintext)

    def test_ciphertext_differs_from_plaintext(self):
        plaintext = b"Secret"
        pkg = aes_encrypt(self.key, plaintext)
        self.assertNotIn(plaintext, pkg["ciphertext"].encode())

    def test_two_encryptions_produce_different_nonces(self):
        plaintext = b"Same message"
        pkg1 = aes_encrypt(self.key, plaintext)
        pkg2 = aes_encrypt(self.key, plaintext)
        self.assertNotEqual(pkg1["nonce"], pkg2["nonce"])

    def test_tampered_ciphertext_raises(self):
        import base64
        pkg = aes_encrypt(self.key, b"data")
        # Flip a bit in the ciphertext
        ct = bytearray(base64.b64decode(pkg["ciphertext"]))
        ct[0] ^= 0xFF
        pkg["ciphertext"] = base64.b64encode(bytes(ct)).decode()
        with self.assertRaises(Exception):
            aes_decrypt(self.key, pkg)

    def test_wrong_key_raises(self):
        pkg = aes_encrypt(self.key, b"secret")
        with self.assertRaises(Exception):
            aes_decrypt(os.urandom(32), pkg)


# ===========================================================================
# Hybrid RSA + AES
# ===========================================================================

class TestHybrid(unittest.TestCase):

    def setUp(self):
        self.priv, self.pub = generate_rsa_key_pair()

    def test_roundtrip(self):
        plaintext = b"Hybrid encryption test"
        pkg = hybrid_encrypt(self.pub, plaintext)
        self.assertEqual(hybrid_decrypt(self.priv, pkg), plaintext)

    def test_wrong_private_key_raises(self):
        other_priv, _ = generate_rsa_key_pair()
        pkg = hybrid_encrypt(self.pub, b"secret")
        with self.assertRaises(Exception):
            hybrid_decrypt(other_priv, pkg)

    def test_large_payload(self):
        data = os.urandom(64_000)
        pkg  = hybrid_encrypt(self.pub, data)
        self.assertEqual(hybrid_decrypt(self.priv, pkg), data)


# ===========================================================================
# Password hashing
# ===========================================================================

class TestPasswordHashing(unittest.TestCase):

    def test_correct_password_verifies(self):
        pw_hash, salt = hash_password("hunter2")
        self.assertTrue(verify_password("hunter2", pw_hash, salt))

    def test_wrong_password_rejected(self):
        pw_hash, salt = hash_password("hunter2")
        self.assertFalse(verify_password("wrong", pw_hash, salt))

    def test_same_password_different_salts(self):
        h1, s1 = hash_password("pass")
        h2, s2 = hash_password("pass")
        self.assertNotEqual(h1, h2)
        self.assertNotEqual(s1, s2)

    def test_empty_password(self):
        pw_hash, salt = hash_password("")
        self.assertTrue(verify_password("", pw_hash, salt))
        self.assertFalse(verify_password("notempty", pw_hash, salt))


# ===========================================================================
# Replay prevention
# ===========================================================================

class TestReplayPrevention(unittest.TestCase):

    def setUp(self):
        _seen_nonces.clear()

    def test_fresh_nonce_accepted(self):
        nonce = generate_nonce()
        ts    = make_timestamp()
        self.assertTrue(validate_nonce_and_timestamp(nonce, ts))

    def test_replayed_nonce_rejected(self):
        nonce = generate_nonce()
        ts    = make_timestamp()
        validate_nonce_and_timestamp(nonce, ts)          # first use
        self.assertFalse(validate_nonce_and_timestamp(nonce, ts))  # replay

    def test_stale_timestamp_rejected(self):
        nonce = generate_nonce()
        ts    = make_timestamp() - 60   # 60 seconds old
        self.assertFalse(validate_nonce_and_timestamp(nonce, ts))

    def test_future_timestamp_rejected(self):
        nonce = generate_nonce()
        ts    = make_timestamp() + 60
        self.assertFalse(validate_nonce_and_timestamp(nonce, ts))


# ===========================================================================
# Rate limiter
# ===========================================================================

class TestRateLimiter(unittest.TestCase):

    def test_burst_allowed(self):
        bucket = TokenBucket(capacity=5, refill_rate=1)
        for _ in range(5):
            self.assertTrue(bucket.consume())

    def test_over_burst_rejected(self):
        bucket = TokenBucket(capacity=5, refill_rate=1)
        for _ in range(5):
            bucket.consume()
        self.assertFalse(bucket.consume())

    def test_refill_allows_later_request(self):
        bucket = TokenBucket(capacity=1, refill_rate=100)  # fast refill
        bucket.consume()
        time.sleep(0.02)   # 100 tokens/s → ~2 tokens after 20 ms
        self.assertTrue(bucket.consume())

    def test_rate_limiter_per_key(self):
        limiter = RateLimiter(capacity=2, refill_rate=1)
        self.assertTrue(limiter.is_allowed("alice"))
        self.assertTrue(limiter.is_allowed("alice"))
        self.assertFalse(limiter.is_allowed("alice"))
        # bob is independent
        self.assertTrue(limiter.is_allowed("bob"))


# ===========================================================================
# End-to-end message wrap / unwrap
# ===========================================================================

class TestMessageWrapUnwrap(unittest.TestCase):

    def setUp(self):
        _seen_nonces.clear()
        self.alice_priv, self.alice_pub = generate_rsa_key_pair()
        self.bob_priv,   self.bob_pub   = generate_rsa_key_pair()

    def test_valid_message_decrypted_correctly(self):
        envelope = wrap_message("alice", "Hi Bob!", self.bob_pub, self.alice_priv)
        payload  = unwrap_message(envelope, self.bob_priv, self.alice_pub)
        self.assertIsNotNone(payload)
        self.assertEqual(payload["text"], "Hi Bob!")
        self.assertEqual(payload["sender"], "alice")

    def test_replay_rejected(self):
        envelope = wrap_message("alice", "Hi Bob!", self.bob_pub, self.alice_priv)
        unwrap_message(envelope, self.bob_priv, self.alice_pub)    # first
        result = unwrap_message(envelope, self.bob_priv, self.alice_pub)  # replay
        self.assertIsNone(result)

    def test_wrong_recipient_key_fails(self):
        other_priv, _ = generate_rsa_key_pair()
        envelope = wrap_message("alice", "Hi Bob!", self.bob_pub, self.alice_priv)
        result = unwrap_message(envelope, other_priv, self.alice_pub)
        self.assertIsNone(result)

    def test_tampered_envelope_fails(self):
        envelope = wrap_message("alice", "Hi", self.bob_pub, self.alice_priv)
        tampered = envelope[:-5] + "XXXXX"
        result   = unwrap_message(tampered, self.bob_priv, self.alice_pub)
        self.assertIsNone(result)

    def test_wrong_sender_key_fails(self):
        _, eve_pub = generate_rsa_key_pair()
        envelope = wrap_message("alice", "Hi", self.bob_pub, self.alice_priv)
        # Use Eve's public key to verify — signature check should fail
        result = unwrap_message(envelope, self.bob_priv, eve_pub)
        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main(verbosity=2)
