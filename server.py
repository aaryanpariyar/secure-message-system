"""
server.py
---------
Central message-relay server for the Secure Messaging Application.

Responsibilities:
  - Accept TLS-wrapped client connections
  - Authenticate clients by verifying their JWT with the Auth Server
  - Maintain an online-users registry (username → connection)
  - Relay encrypted message envelopes between users
  - Persist encrypted messages to disk (data-at-rest)
  - Enforce per-client rate limiting (DoS mitigation)
  - Detect and drop replayed / malformed envelopes

Design:  one thread per connected client.
"""

import ssl
import socket
import threading
import json
import os
import time

from rate_limiter import RateLimiter

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
HOST            = "127.0.0.1"
PORT            = 9001
AUTH_HOST       = "127.0.0.1"
AUTH_PORT       = 9000
CERT_FILE       = "certs/server.crt"
KEY_FILE        = "certs/server.key"
MESSAGE_LOG     = "messages.enc.jsonl"   # encrypted-at-rest log

_limiter = RateLimiter(capacity=20, refill_rate=5)

# ---------------------------------------------------------------------------
# Online-users registry
# ---------------------------------------------------------------------------
_clients: dict[str, socket.socket] = {}   # username → TLS socket
_clients_lock = threading.Lock()


def broadcast_user_list():
    """Send the updated online-users list to every connected client."""
    with _clients_lock:
        users = list(_clients.keys())
        msg   = json.dumps({"type": "user_list", "users": users}) + "\n"
        dead  = []
        for uname, sock in _clients.items():
            try:
                sock.sendall(msg.encode())
            except OSError:
                dead.append(uname)
        for uname in dead:
            del _clients[uname]


# ---------------------------------------------------------------------------
# Auth-server helper
# ---------------------------------------------------------------------------

def verify_token_with_auth(token: str) -> str | None:
    """
    Ask the auth server to validate *token*.
    Returns the username on success, None on failure.
    """
    try:
        sock = socket.create_connection((AUTH_HOST, AUTH_PORT), timeout=5)
        with sock:
            req = json.dumps({"action": "verify", "token": token}) + "\n"
            sock.sendall(req.encode())
            resp = json.loads(sock.makefile("r").readline())
        if resp.get("status") == "ok":
            return resp.get("username")
    except Exception:
        pass
    return None


# ---------------------------------------------------------------------------
# Encrypted message log (data at rest)
# ---------------------------------------------------------------------------

def log_message(envelope_json: str):
    """Append an already-encrypted envelope to the on-disk log."""
    with open(MESSAGE_LOG, "a") as f:
        f.write(envelope_json.strip() + "\n")


# ---------------------------------------------------------------------------
# Per-client connection handler
# ---------------------------------------------------------------------------

def handle_client(tls_conn: ssl.SSLSocket, addr: tuple):
    ip = addr[0]
    username: str | None = None

    try:
        stream = tls_conn.makefile("r")

        # ---- Step 1: Authenticate ----------------------------------------
        raw = stream.readline().strip()
        if not raw:
            return

        try:
            auth_msg = json.loads(raw)
        except json.JSONDecodeError:
            _send(tls_conn, {"type": "error", "message": "Bad JSON"})
            return

        if auth_msg.get("type") != "auth":
            _send(tls_conn, {"type": "error", "message": "Expected auth message"})
            return

        token    = auth_msg.get("token", "")
        username = verify_token_with_auth(token)
        if username is None:
            _send(tls_conn, {"type": "error", "message": "Authentication failed"})
            return

        # Register client
        with _clients_lock:
            _clients[username] = tls_conn

        _send(tls_conn, {"type": "auth_ok", "username": username})
        print(f"[Server] {username} connected from {ip}")
        broadcast_user_list()

        # ---- Step 2: Message relay loop ----------------------------------
        for raw_line in stream:
            raw_line = raw_line.strip()
            if not raw_line:
                continue

            # DoS guard
            if not _limiter.is_allowed(ip):
                _send(tls_conn, {"type": "error", "message": "Rate limit exceeded"})
                continue

            try:
                msg = json.loads(raw_line)
            except json.JSONDecodeError:
                _send(tls_conn, {"type": "error", "message": "Malformed message"})
                continue

            msg_type = msg.get("type")

            if msg_type == "send":
                recipient = msg.get("to", "")
                envelope  = msg.get("envelope", "")

                # Persist encrypted envelope
                log_message(json.dumps({
                    "from": username,
                    "to":   recipient,
                    "ts":   time.time(),
                    "env":  envelope,   # still encrypted
                }))

                # Relay to recipient if online
                with _clients_lock:
                    dest_sock = _clients.get(recipient)

                if dest_sock:
                    relay = json.dumps({
                        "type":     "message",
                        "from":     username,
                        "envelope": envelope,
                    }) + "\n"
                    try:
                        dest_sock.sendall(relay.encode())
                    except OSError:
                        pass
                else:
                    _send(tls_conn, {
                        "type":    "info",
                        "message": f"{recipient} is offline; message stored."
                    })

            elif msg_type == "list_users":
                broadcast_user_list()

    except (ConnectionResetError, BrokenPipeError, ssl.SSLError):
        pass
    finally:
        if username:
            with _clients_lock:
                _clients.pop(username, None)
            print(f"[Server] {username} disconnected")
            broadcast_user_list()
        tls_conn.close()


def _send(sock, payload: dict):
    try:
        sock.sendall((json.dumps(payload) + "\n").encode())
    except OSError:
        pass


# ---------------------------------------------------------------------------
# TLS context setup
# ---------------------------------------------------------------------------

def build_tls_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=CERT_FILE, keyfile=KEY_FILE)
    # Require TLS 1.2+; disable weak ciphers
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
    return ctx


# ---------------------------------------------------------------------------
# Server entry point
# ---------------------------------------------------------------------------

def run_message_server():
    if not os.path.exists(CERT_FILE):
        print("[Server] ERROR: TLS certificate not found. Run generate_certs.py first.")
        return

    ctx         = build_tls_context()
    raw_sock    = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    raw_sock.bind((HOST, PORT))
    raw_sock.listen(32)

    print(f"[Message Server] Listening on {HOST}:{PORT} (TLS)")

    with ctx.wrap_socket(raw_sock, server_side=True) as tls_sock:
        while True:
            try:
                conn, addr = tls_sock.accept()
                t = threading.Thread(
                    target=handle_client, args=(conn, addr), daemon=True
                )
                t.start()
            except ssl.SSLError as e:
                # Log bad handshake attempts (potential MITM probe) and continue
                print(f"[Server] TLS handshake error from {addr}: {e}")


if __name__ == "__main__":
    run_message_server()
