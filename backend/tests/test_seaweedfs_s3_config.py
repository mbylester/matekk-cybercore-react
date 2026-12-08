import json
import os
import stat

import pytest

from scripts.generate_seaweedfs_s3_config import generate_config


def test_generated_s3_config_uses_runtime_credentials_and_separate_privileges(tmp_path):
    output = tmp_path / "seaweedfs" / "s3.json"
    generate_config(
        output,
        bucket="evidence",
        app_access_key="api-access",
        app_secret_key="api-secret",
        bootstrap_access_key="bootstrap-access",
        bootstrap_secret_key="bootstrap-secret",
    )

    config = json.loads(output.read_text(encoding="utf-8"))
    assert config["identities"][0]["credentials"] == [{
        "accessKey": "bootstrap-access",
        "secretKey": "bootstrap-secret",
    }]
    assert config["identities"][0]["actions"] == ["Admin:evidence"]
    assert config["identities"][1]["credentials"] == [{
        "accessKey": "api-access",
        "secretKey": "api-secret",
    }]
    assert config["identities"][1]["actions"] == [
        "Read:evidence",
        "Write:evidence",
        "List:evidence",
    ]
    if os.name != "nt":
        assert stat.S_IMODE(output.stat().st_mode) == 0o600


def test_generated_s3_config_requires_each_credential(tmp_path):
    with pytest.raises(ValueError, match="configuration is missing"):
        generate_config(
            tmp_path / "s3.json",
            bucket="evidence",
            app_access_key="api-access",
            app_secret_key="api-secret",
            bootstrap_access_key="bootstrap-access",
            bootstrap_secret_key="",
        )

    assert not (tmp_path / "s3.json").exists()
