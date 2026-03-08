"""
generate_certs.py
-----------------
Generates a self-signed RSA-2048 TLS certificate and private key for the
message server.  Run this ONCE before starting the server.

Output:
    certs/server.key  – PEM-encoded RSA private key
    certs/server.crt  – PEM-encoded self-signed X.509 certificate
"""

import os
import datetime

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

CERT_DIR  = "certs"
KEY_FILE  = os.path.join(CERT_DIR, "server.key")
CERT_FILE = os.path.join(CERT_DIR, "server.crt")


def generate():
    os.makedirs(CERT_DIR, exist_ok=True)

    # 1. Generate private key
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    # 2. Build certificate
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME,             "US"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME,   "State"),
        x509.NameAttribute(NameOID.LOCALITY_NAME,            "City"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME,        "SecureChat"),
        x509.NameAttribute(NameOID.COMMON_NAME,              "127.0.0.1"),
    ])

    now = datetime.datetime.utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(__import__("ipaddress").IPv4Address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    # 3. Write to disk
    with open(KEY_FILE, "wb") as f:
        f.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ))

    with open(CERT_FILE, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

    print(f"[+] Certificate : {CERT_FILE}")
    print(f"[+] Private key : {KEY_FILE}")
    print("[+] Done. Certificate valid for 365 days.")


if __name__ == "__main__":
    generate()
