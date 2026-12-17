"""Lab TLS for MCP upstreams (mcp-server :19001, mcp-ops :19002).

Self-signed localhost/127.0.0.1 cert per service under lab/.certs/.
Vauban pins the SPKI (`SHA256:<b64>` of SubjectPublicKeyInfo DER) in
connection_config.mcp_upstream_tls_spki.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import os
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

# MCP_LAB_CERT_DIR reuses another tree (lab/.certs) so the pinned keys stay the same.
CERT_DIR = Path(os.environ.get("MCP_LAB_CERT_DIR") or Path(__file__).resolve().parent / ".certs")


def tls_enabled() -> bool:
    return os.environ.get("MCP_LAB_TLS", "1") != "0"


def ensure_cert(name: str) -> tuple[Path, Path]:
    CERT_DIR.mkdir(parents=True, exist_ok=True)
    crt = CERT_DIR / f"{name}.crt"
    key = CERT_DIR / f"{name}.key"
    if crt.exists() and key.exists():
        return crt, key
    pk = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(pk.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(pk, hashes.SHA256())
    )
    key.write_bytes(
        pk.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    os.chmod(key, 0o600)
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return crt, key


def spki_pin(name: str) -> str:
    crt, _ = ensure_cert(name)
    cert = x509.load_pem_x509_certificate(crt.read_bytes())
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return "SHA256:" + base64.b64encode(hashlib.sha256(spki).digest()).decode()


def server_ssl_context(name: str) -> ssl.SSLContext | None:
    if not tls_enabled():
        return None
    crt, key = ensure_cert(name)
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(str(crt), str(key))
    return ctx


def scheme() -> str:
    return "https" if tls_enabled() else "http"


if __name__ == "__main__":
    import sys

    for n in sys.argv[1:] or ["mcp-ops", "mcp-server"]:
        print(n, spki_pin(n))
