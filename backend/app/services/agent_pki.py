"""One-time agent mTLS bundle issuance for enrolled agents."""
from __future__ import annotations

import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


class AgentPKIError(RuntimeError):
    pass


def pki_root() -> Path:
    return Path(os.getenv("AGENT_PKI_ROOT", "/var/lib/matekk/pki"))


def bundle_marker(agent_id: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", agent_id):
        raise AgentPKIError("invalid agent_id")
    marker_root = pki_root() / ".downloaded"
    marker_root.mkdir(parents=True, exist_ok=True)
    return marker_root / agent_id


def bundle_already_downloaded(agent_id: str) -> bool:
    return bundle_marker(agent_id).is_file()


def mark_bundle_downloaded(agent_id: str) -> None:
    marker = bundle_marker(agent_id)
    marker.write_text("downloaded\n", encoding="ascii")


def issue_agent_material(agent_id: str) -> dict[str, bytes]:
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", agent_id):
        raise AgentPKIError("invalid agent_id")

    root = pki_root()
    ca_key_path = root / "matekk-agent-ca.key"
    ca_cert_path = root / "matekk-agent-ca.crt"
    server_cert_path = root / "siem-server.crt"
    if not ca_key_path.is_file() or not ca_cert_path.is_file():
        raise AgentPKIError("central agent CA files are not configured")

    ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
    ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    agent_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, agent_id)]))
        .issuer_name(ca_cert.subject)
        .public_key(agent_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    result = {
        f"{agent_id}.crt": cert.public_bytes(serialization.Encoding.PEM),
        f"{agent_id}.key": agent_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        "matekk-agent-ca.crt": ca_cert_path.read_bytes(),
    }
    if server_cert_path.is_file():
        result["siem-server.crt"] = server_cert_path.read_bytes()
    return result
