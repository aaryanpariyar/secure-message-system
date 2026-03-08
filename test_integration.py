"""
tests/test_integration.py
--------------------------
Integration tests for the Auth Server.

Starts a real auth-server instance in a background thread, then exercises
the full register → login → token-verify → key-upload → key-fetch flow
over real TCP sockets.
"""

import sys
import os
import json
import socket
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import auth_server
from crypto_utils import generate_rsa_key_pair, serialize_public_key

# Use a different port to avoid conflicts with a live server
TEST_AUTH_PORT = 19001
auth_server.PORT = TEST_AUTH_PORT


def start_test_auth_server():
    t = threading.Thread(target=auth_server.run_auth_server, daemon=True)
    t.start()
    time.sleep(0.3)   # Give the server a moment to bind


def send_request(payload: dict) -> dict:
    sock = socket.create_connection(("127.0.0.1", TEST_AUTH_PORT), timeout=5)
    with sock:
        sock.sendall((json.dumps(payload) + "\n").encode())
        return json.loads(sock.makefile("r").readline())


class TestAuthServerIntegration(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        # Clear any state from previous runs
        auth_server._users.clear()
        auth_server._public_keys.clear()
        start_test_auth_server()

    def setUp(self):
        # Reset rate limiter before each test to avoid interference
        auth_server._limiter.reset("127.0.0.1")

    # ------------------------------------------------------------------

    def test_01_register_success(self):
        resp = send_request({"action": "register", "username": "testuser", "password": "secret"})
        self.assertEqual(resp["status"], "ok")

    def test_02_register_duplicate_rejected(self):
        resp = send_request({"action": "register", "username": "testuser", "password": "other"})
        self.assertEqual(resp["status"], "error")

    def test_03_login_success(self):
        resp = send_request({"action": "login", "username": "testuser", "password": "secret"})
        self.assertEqual(resp["status"], "ok")
        self.assertIn("token", resp)

    def test_04_login_wrong_password(self):
        resp = send_request({"action": "login", "username": "testuser", "password": "wrong"})
        self.assertEqual(resp["status"], "error")

    def test_05_login_nonexistent_user(self):
        resp = send_request({"action": "login", "username": "ghost", "password": "x"})
        self.assertEqual(resp["status"], "error")

    def test_06_token_verify_valid(self):
        login_resp = send_request({"action": "login", "username": "testuser", "password": "secret"})
        token = login_resp["token"]
        verify_resp = send_request({"action": "verify", "token": token})
        self.assertEqual(verify_resp["status"], "ok")
        self.assertEqual(verify_resp["username"], "testuser")

    def test_07_token_verify_invalid(self):
        resp = send_request({"action": "verify", "token": "not.a.real.token"})
        self.assertEqual(resp["status"], "error")

    def test_08_register_key_and_fetch(self):
        # Login to get a valid token
        login_resp = send_request({"action": "login", "username": "testuser", "password": "secret"})
        token = login_resp["token"]

        # Generate a key pair
        _, pub = generate_rsa_key_pair()
        pub_pem = serialize_public_key(pub).decode()

        # Upload public key
        reg_resp = send_request({
            "action":     "register_key",
            "token":      token,
            "public_key": pub_pem,
        })
        self.assertEqual(reg_resp["status"], "ok")

        # Fetch it back
        get_resp = send_request({"action": "get_key", "username": "testuser"})
        self.assertEqual(get_resp["status"], "ok")
        self.assertEqual(get_resp["public_key"], pub_pem)

    def test_09_register_key_invalid_token(self):
        resp = send_request({
            "action":     "register_key",
            "token":      "invalid",
            "public_key": "fake_key",
        })
        self.assertEqual(resp["status"], "error")

    def test_10_get_key_missing_user(self):
        resp = send_request({"action": "get_key", "username": "nobody"})
        self.assertEqual(resp["status"], "error")

    def test_11_unknown_action(self):
        resp = send_request({"action": "fly_to_the_moon"})
        self.assertEqual(resp["status"], "error")

    def test_12_register_empty_username(self):
        resp = send_request({"action": "register", "username": "", "password": "pass"})
        self.assertEqual(resp["status"], "error")


if __name__ == "__main__":
    unittest.main(verbosity=2)
