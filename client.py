"""
client.py
---------
Interactive CLI client for the Secure Messaging Application.

Features:
  - Register / Login via the Auth Server
  - Upload RSA public key after login
  - Fetch recipient's public key on demand
  - Send end-to-end encrypted messages (hybrid RSA+AES)
  - Receive and decrypt messages in a background thread
  - All traffic to the Message Server is TLS-encrypted
  - Replay / signature validation on every received message

Usage:
    python client.py
"""

import ssl
import socket
import threading
import json
import sys
import os

from cryptography.hazmat.primitives import serialization

from crypto_utils import (
    generate_rsa_key_pair,
    serialize_public_key,
    load_public_key,
    wrap_message,
    unwrap_message,
)

# ---------------------------------------------------------------------------
# Server addresses
# ---------------------------------------------------------------------------
AUTH_HOST    = "127.0.0.1"
AUTH_PORT    = 9000
SERVER_HOST  = "127.0.0.1"
SERVER_PORT  = 9001
CERT_FILE    = "certs/server.crt"   # pinned self-signed cert for MITM prevention


# ---------------------------------------------------------------------------
# Auth-server communication
# ---------------------------------------------------------------------------

def auth_request(payload: dict) -> dict:
    """Send one JSON request to the auth server and return the response."""
    try:
        sock = socket.create_connection((AUTH_HOST, AUTH_PORT), timeout=10)
        with sock:
            sock.sendall((json.dumps(payload) + "\n").encode())
            return json.loads(sock.makefile("r").readline())
    except Exception as e:
        return {"status": "error", "message": str(e)}


def register_user(username: str, password: str) -> bool:
    resp = auth_request({"action": "register", "username": username, "password": password})
    if resp.get("status") == "ok":
        print("[+] Registration successful.")
        return True
    print(f"[-] Registration failed: {resp.get('message')}")
    return False


def login_user(username: str, password: str) -> str | None:
    resp = auth_request({"action": "login", "username": username, "password": password})
    if resp.get("status") == "ok":
        print("[+] Login successful.")
        return resp["token"]
    print(f"[-] Login failed: {resp.get('message')}")
    return None


def upload_public_key(token: str, public_key_pem: bytes) -> bool:
    resp = auth_request({
        "action":     "register_key",
        "token":      token,
        "public_key": public_key_pem.decode(),
    })
    return resp.get("status") == "ok"


def fetch_public_key(username: str):
    resp = auth_request({"action": "get_key", "username": username})
    if resp.get("status") == "ok":
        return load_public_key(resp["public_key"].encode())
    return None


# ---------------------------------------------------------------------------
# TLS connection to message server
# ---------------------------------------------------------------------------

def build_client_tls_context() -> ssl.SSLContext:
    """
    Certificate-pinning: only accept the server's known self-signed cert.
    This prevents MITM attacks where an attacker substitutes a different cert.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(CERT_FILE)   # pin the server cert
    ctx.check_hostname = False             # self-signed has no hostname
    ctx.verify_mode    = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


# ---------------------------------------------------------------------------
# Background receiver thread
# ---------------------------------------------------------------------------

class MessageReceiver(threading.Thread):
    """Listens on the TLS socket and handles incoming server frames."""

    def __init__(self, tls_conn: ssl.SSLSocket,
                 my_private_key, public_key_cache: dict,
                 fetch_key_fn):
        super().__init__(daemon=True)
        self._conn            = tls_conn
        self._private_key     = my_private_key
        self._pub_key_cache   = public_key_cache   # shared with main thread
        self._fetch_key       = fetch_key_fn
        self.online_users: list[str] = []

    def run(self):
        try:
            stream = self._conn.makefile("r")
            for raw_line in stream:
                raw_line = raw_line.strip()
                if not raw_line:
                    continue
                try:
                    msg = json.loads(raw_line)
                except json.JSONDecodeError:
                    continue

                mtype = msg.get("type")

                if mtype == "message":
                    sender   = msg.get("from", "???")
                    envelope = msg.get("envelope", "")

                    # Ensure we have the sender's public key for signature check
                    if sender not in self._pub_key_cache:
                        pub = self._fetch_key(sender)
                        if pub:
                            self._pub_key_cache[sender] = pub

                    sender_pub = self._pub_key_cache.get(sender)
                    if sender_pub is None:
                        print(f"\n[!] Message from {sender}: cannot verify (no public key)")
                        continue

                    payload = unwrap_message(envelope, self._private_key, sender_pub)
                    if payload is None:
                        print(f"\n[!] SECURITY: message from {sender} "
                              "failed verification (replay/tamper?).")
                    else:
                        print(f"\n[{sender}]: {payload['text']}")
                        print("Enter choice: ", end="", flush=True)

                elif mtype == "user_list":
                    self.online_users = msg.get("users", [])
                    # Silently update; main menu can print on request

                elif mtype == "info":
                    print(f"\n[Server]: {msg.get('message')}")
                    print("Enter choice: ", end="", flush=True)

                elif mtype == "error":
                    print(f"\n[Server error]: {msg.get('message')}")

        except (ConnectionResetError, BrokenPipeError, ssl.SSLError):
            print("\n[!] Connection to server lost.")


# ---------------------------------------------------------------------------
# Menu helpers
# ---------------------------------------------------------------------------

def clear():
    os.system("cls" if os.name == "nt" else "clear")


def print_banner():
    print("=" * 52)
    print("   Secure Messaging App  |  E2E Encrypted Chat   ")
    print("=" * 52)


def get_input(prompt: str) -> str:
    return input(prompt).strip()


# ---------------------------------------------------------------------------
# Main CLI
# ---------------------------------------------------------------------------

class SecureMessengerClient:

    def __init__(self):
        self._username:    str | None      = None
        self._token:       str | None      = None
        self._private_key                  = None
        self._public_key                   = None
        self._tls_conn: ssl.SSLSocket | None = None
        self._receiver: MessageReceiver | None = None
        self._pub_key_cache: dict          = {}

    # ------------------------------------------------------------------ auth

    def _menu_register(self):
        print("\n--- Register ---")
        username = get_input("Username: ")
        password = get_input("Password: ")
        register_user(username, password)

    def _menu_login(self):
        print("\n--- Login ---")
        username = get_input("Username: ")
        password = get_input("Password: ")
        token = login_user(username, password)
        if token is None:
            return

        self._username = username
        self._token    = token

        # Generate RSA key pair
        self._private_key, self._public_key = generate_rsa_key_pair()
        pub_pem = serialize_public_key(self._public_key)
        if upload_public_key(token, pub_pem):
            print("[+] Public key uploaded to auth server.")
        else:
            print("[-] Warning: could not upload public key.")

        # Connect to message server
        self._connect_to_server()

    def _connect_to_server(self):
        try:
            ctx      = build_client_tls_context()
            raw_sock = socket.create_connection((SERVER_HOST, SERVER_PORT), timeout=10)
            self._tls_conn = ctx.wrap_socket(raw_sock)

            # Authenticate
            self._tls_conn.sendall(
                (json.dumps({"type": "auth", "token": self._token}) + "\n").encode()
            )
            resp_line = self._tls_conn.makefile("r").readline()
            resp      = json.loads(resp_line)

            if resp.get("type") != "auth_ok":
                print(f"[-] Server rejected auth: {resp.get('message')}")
                self._tls_conn.close()
                self._tls_conn = None
                self._username = None
                return

            print(f"[+] Connected to message server as {self._username}.")

            # Start background receiver
            self._receiver = MessageReceiver(
                self._tls_conn,
                self._private_key,
                self._pub_key_cache,
                fetch_public_key,
            )
            self._receiver.start()

        except ssl.SSLError as e:
            print(f"[-] TLS error (possible MITM?): {e}")
        except Exception as e:
            print(f"[-] Connection failed: {e}")

    # --------------------------------------------------------------- messaging

    def _menu_send(self):
        if self._tls_conn is None:
            print("[-] Not connected.")
            return

        recipient = get_input("Recipient username: ")
        text      = get_input("Message: ")

        # Fetch recipient's public key (cache it)
        if recipient not in self._pub_key_cache:
            pub = fetch_public_key(recipient)
            if pub is None:
                print(f"[-] Cannot find public key for {recipient}.")
                return
            self._pub_key_cache[recipient] = pub

        recipient_pub = self._pub_key_cache[recipient]

        envelope = wrap_message(
            self._username, text,
            recipient_pub, self._private_key
        )

        msg = json.dumps({
            "type":     "send",
            "to":       recipient,
            "envelope": envelope,
        }) + "\n"

        try:
            self._tls_conn.sendall(msg.encode())
            print("[+] Message sent (E2E encrypted).")
        except OSError as e:
            print(f"[-] Send failed: {e}")

    def _menu_online_users(self):
        if self._receiver is None:
            print("[-] Not connected.")
            return
        # Request refresh
        try:
            self._tls_conn.sendall(
                (json.dumps({"type": "list_users"}) + "\n").encode()
            )
            import time; time.sleep(0.3)
        except OSError:
            pass
        users = self._receiver.online_users or []
        print("\nOnline users:", ", ".join(users) if users else "(none)")

    def _menu_logout(self):
        if self._tls_conn:
            try:
                self._tls_conn.close()
            except OSError:
                pass
            self._tls_conn = None
        self._username    = None
        self._token       = None
        self._private_key = None
        self._public_key  = None
        self._receiver    = None
        self._pub_key_cache.clear()
        print("[+] Logged out.")

    # --------------------------------------------------------------- main loop

    def run(self):
        while True:
            clear()
            print_banner()
            if self._username:
                print(f"  Logged in as: {self._username}")
                print()
                print("  1. Send a message")
                print("  2. Show online users")
                print("  3. Logout")
                print("  4. Exit")
                print()
                choice = get_input("Enter choice: ")
                if choice == "1":
                    self._menu_send()
                    input("\nPress Enter to continue...")
                elif choice == "2":
                    self._menu_online_users()
                    input("\nPress Enter to continue...")
                elif choice == "3":
                    self._menu_logout()
                    input("\nPress Enter to continue...")
                elif choice == "4":
                    self._menu_logout()
                    sys.exit(0)
            else:
                print()
                print("  1. Register")
                print("  2. Login")
                print("  3. Exit")
                print()
                choice = get_input("Enter choice: ")
                if choice == "1":
                    self._menu_register()
                    input("\nPress Enter to continue...")
                elif choice == "2":
                    self._menu_login()
                    input("\nPress Enter to continue...")
                elif choice == "3":
                    sys.exit(0)


if __name__ == "__main__":
    if not os.path.exists(CERT_FILE):
        print(f"[!] TLS certificate not found at {CERT_FILE}.")
        print("    Run  python generate_certs.py  first.")
        sys.exit(1)
    SecureMessengerClient().run()
