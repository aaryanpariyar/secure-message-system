"""
auth_server.py
--------------
Lightweight authentication server for the Secure Messaging Application.

Responsibilities:
  - User registration  (store PBKDF2-hashed credentials)
  - User login         (verify credentials → issue short-lived JWT)
  - Token verification endpoint (used by the message server)
  - Public-key registration   (clients upload their RSA public key after login)

Transport: plain TCP + JSON messages (in production this would also be TLS;
           here TLS wrapping is applied by the caller / OS-level proxy).

Protocol messages (newline-delimited JSON):
  Client → Server:
    {"action": "register", "username": "...", "password": "..."}
    {"action": "login",    "username": "...", "password": "..."}
    {"action": "verify",   "token": "..."}
    {"action": "register_key", "username": "...", "token": "...", "public_key": "..."}
    {"action": "get_key",  "username": "..."}

  Server → Client:
    {"status": "ok",    ...}
    {"status": "error", "message": "..."}
"""

import socket
import threading
import json
import os
import time
import jwt  # PyJWT

from crypto_utils import hash_password, verify_password
from rate_limiter  import RateLimiter

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
HOST          = "127.0.0.1"
PORT          = 9000
JWT_SECRET    = os.urandom(32).hex()   # regenerated each run (demo only)
JWT_ALGORITHM = "HS256"
TOKEN_TTL     = 3600                   # 1 hour

# ---------------------------------------------------------------------------
# In-memory stores (replace with a DB in production)
# ---------------------------------------------------------------------------
_users: dict[str, dict]      = {}   # username → {hash, salt}
_public_keys: dict[str, str] = {}   # username → PEM string
_store_lock = threading.Lock()
_limiter    = RateLimiter(capacity=5, refill_rate=1)   # 5 req burst, 1/s refill


# ---------------------------------------------------------------------------
# JWT helpers
# ---------------------------------------------------------------------------

def issue_token(username: str) -> str:
    payload = {
        "sub": username,
        "iat": int(time.time()),
        "exp": int(time.time()) + TOKEN_TTL,
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.PyJWTError:
        return None


# ---------------------------------------------------------------------------
# Request handlers
# ---------------------------------------------------------------------------

def handle_register(data: dict) -> dict:
    username = data.get("username", "").strip()
    password = data.get("password", "")

    if not username or not password:
        return {"status": "error", "message": "Username and password required"}

    with _store_lock:
        if username in _users:
            return {"status": "error", "message": "Username already exists"}
        pw_hash, salt = hash_password(password)
        _users[username] = {"hash": pw_hash, "salt": salt}

    return {"status": "ok", "message": "Registered successfully"}


def handle_login(data: dict) -> dict:
    username = data.get("username", "").strip()
    password = data.get("password", "")

    with _store_lock:
        record = _users.get(username)

    if record is None or not verify_password(password, record["hash"], record["salt"]):
        return {"status": "error", "message": "Invalid credentials"}

    token = issue_token(username)
    return {"status": "ok", "token": token}


def handle_verify(data: dict) -> dict:
    payload = decode_token(data.get("token", ""))
    if payload is None:
        return {"status": "error", "message": "Invalid or expired token"}
    return {"status": "ok", "username": payload["sub"]}


def handle_register_key(data: dict) -> dict:
    payload = decode_token(data.get("token", ""))
    if payload is None:
        return {"status": "error", "message": "Unauthorised"}

    username   = payload["sub"]
    public_key = data.get("public_key", "")
    if not public_key:
        return {"status": "error", "message": "No public key provided"}

    with _store_lock:
        _public_keys[username] = public_key

    return {"status": "ok", "message": "Public key registered"}


def handle_get_key(data: dict) -> dict:
    username = data.get("username", "").strip()
    with _store_lock:
        key = _public_keys.get(username)
    if key is None:
        return {"status": "error", "message": "No key found for user"}
    return {"status": "ok", "public_key": key}
HANDLERS = {
    "register":     handle_register,
    "login":        handle_login,
    "verify":       handle_verify,
    "register_key": handle_register_key,
    "get_key":      handle_get_key,
}
def handle_client(conn: socket.socket, addr: tuple) -> None:
    ip = addr[0]
    try:
        with conn.makefile("r") as rfile:
            for raw_line in rfile:
                raw_line = raw_line.strip()
                if not raw_line:
                    continue
                if not _limiter.is_allowed(ip):
                    resp = {"status": "error", "message": "Rate limit exceeded"}
                    conn.sendall((json.dumps(resp) + "\n").encode())
                    continue

                try:
                    data = json.loads(raw_line)
                except json.JSONDecodeError:
                    resp = {"status": "error", "message": "Invalid JSON"}
                    conn.sendall((json.dumps(resp) + "\n").encode())
                    continue

                action  = data.get("action", "")
                handler = HANDLERS.get(action)
                if handler is None:
                    resp = {"status": "error", "message": f"Unknown action: {action}"}
                else:
                    resp = handler(data)

                conn.sendall((json.dumps(resp) + "\n").encode())
    except (ConnectionResetError, BrokenPipeError):
        pass
    finally:
        conn.close()
def run_auth_server():
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind((HOST, PORT))
    server_sock.listen(16)
    print(f"[Auth Server] Listening on {HOST}:{PORT}")

    while True:
        conn, addr = server_sock.accept()
        t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
        t.start()


if __name__ == "__main__":
    run_auth_server()
