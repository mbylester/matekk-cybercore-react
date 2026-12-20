"""Issue one short-lived mTLS client certificate from the local MATEKK CA."""
from __future__ import annotations

import argparse
import getpass
import os
import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent_id", help="The agent_id returned by agent enrollment")
    parser.add_argument("--output", type=Path, help="Private output directory (default: Documents/Matekk-PKI/agents/<agent_id>)")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", args.agent_id):
        parser.error("agent_id must contain only letters, digits, dot, underscore, or hyphen (max 64).")

    pki_root = Path.home() / "Documents" / "Matekk-PKI"
    ca_key_path = pki_root / "matekk-agent-ca.key"
    ca_cert_path = pki_root / "matekk-agent-ca.crt"
    output = args.output or pki_root / "agents" / args.agent_id
    cert_path = output / f"{args.agent_id}.crt"
    key_path = output / f"{args.agent_id}.key"
    if not ca_key_path.is_file() or not ca_cert_path.is_file():
        parser.error(f"CA files not found under {pki_root}; create the central CA first.")
    if cert_path.exists() or key_path.exists():
        parser.error(f"Refusing to overwrite existing agent certificate files in {output}.")

    ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
    ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    agent_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, args.agent_id)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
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
                key_encipherment=True,
                content_commitment=False,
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
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    key_path.write_bytes(
        agent_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    if os.name == "nt":
        subprocess.run(
            [
                "icacls.exe",
                str(output),
                "/inheritance:r",
                "/grant:r",
                f"{getpass.getuser()}:(OI)(CI)F",
                "SYSTEM:(OI)(CI)F",
                "Administrators:(OI)(CI)F",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
    else:
        os.chmod(output, 0o700)
        os.chmod(key_path, 0o600)
    print(f"Agent certificate: {cert_path}")
    print(f"Agent private key: {key_path}")
    print(f"CA certificate: {ca_cert_path} (copy this public certificate to the agent)")
    print("Keep the private key readable only by the agent service account.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
