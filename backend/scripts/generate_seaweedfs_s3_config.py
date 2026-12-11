import json
import os
from pathlib import Path


def generate_config(
    output_path: Path,
    *,
    bucket: str,
    app_access_key: str,
    app_secret_key: str,
    bootstrap_access_key: str,
    bootstrap_secret_key: str,
) -> None:
    credentials = (
        bucket,
        app_access_key,
        app_secret_key,
        bootstrap_access_key,
        bootstrap_secret_key,
    )
    if any(not value or not value.strip() for value in credentials):
        raise ValueError("Required evidence-store configuration is missing.")

    payload = {
        "identities": [
            {
                "name": "matekk-evidence-bootstrap",
                "credentials": [{
                    "accessKey": bootstrap_access_key,
                    "secretKey": bootstrap_secret_key,
                }],
                "actions": [f"Admin:{bucket}"],
            },
            {
                "name": "matekk-evidence-api",
                "credentials": [{
                    "accessKey": app_access_key,
                    "secretKey": app_secret_key,
                }],
                "actions": [
                    f"Read:{bucket}",
                    f"Write:{bucket}",
                    f"List:{bucket}",
                ],
            },
        ],
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = output_path.with_name(f".{output_path.name}.tmp")
    descriptor = os.open(
        temporary_path,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
        0o600,
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            json.dump(payload, output, separators=(",", ":"))
        os.chmod(temporary_path, 0o600)
        os.replace(temporary_path, output_path)
        os.chmod(output_path, 0o600)
    finally:
        if temporary_path.exists():
            temporary_path.unlink()


def main() -> None:
    try:
        generate_config(
            Path(os.environ.get("SEAWEEDFS_S3_CONFIG_PATH", "/config/s3.json")),
            bucket=os.environ["EVIDENCE_S3_BUCKET"],
            app_access_key=os.environ["EVIDENCE_S3_ACCESS_KEY"],
            app_secret_key=os.environ["EVIDENCE_S3_SECRET_KEY"],
            bootstrap_access_key=os.environ["EVIDENCE_S3_BOOTSTRAP_ACCESS_KEY"],
            bootstrap_secret_key=os.environ["EVIDENCE_S3_BOOTSTRAP_SECRET_KEY"],
        )
    except (KeyError, OSError, ValueError):
        raise SystemExit(
            "Evidence-store configuration could not be generated; check required variables and volume permissions."
        ) from None


if __name__ == "__main__":
    main()
