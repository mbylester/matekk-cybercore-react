"""Persisted connector configuration, encrypted secrets, and action dispatch."""
from __future__ import annotations

import json
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException

from ..connectors import get_connector, list_connectors
from ..core.config import SOAR_ENCRYPTION_KEY
from ..repositories import database


def _fernet() -> Fernet:
    if not SOAR_ENCRYPTION_KEY:
        raise HTTPException(status_code=503, detail="SOAR_ENCRYPTION_KEY is not configured")
    try:
        return Fernet(SOAR_ENCRYPTION_KEY.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise HTTPException(status_code=503, detail=(
            "SOAR_ENCRYPTION_KEY must be a URL-safe base64 Fernet key. "
            "Generate one with cryptography.fernet.Fernet.generate_key(), set it in the backend environment, and restart the API."
        )) from exc


def _encrypt(credentials: dict[str, str]) -> str:
    return _fernet().encrypt(json.dumps(credentials, separators=(",", ":")).encode()).decode("ascii")


def _decrypt(ciphertext: str | None) -> dict[str, str]:
    if not ciphertext:
        return {}
    try:
        value = json.loads(_fernet().decrypt(ciphertext.encode("ascii")))
    except (InvalidToken, ValueError, UnicodeEncodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=503, detail="Connector credentials cannot be decrypted") from exc
    if not isinstance(value, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
        raise HTTPException(status_code=503, detail="Stored connector credentials are invalid")
    return value


def catalog() -> list[dict]:
    return list_connectors()


def list_configs() -> list[dict]:
    saved = {row["name"]: row for row in database.list_soar_connectors()}
    return [{**spec, "instances": [saved[name] for name in saved if saved[name]["connector_type"] == spec["name"]]}
            for spec in list_connectors()]


def save_config(name: str, connector_type: str, config: dict[str, Any], enabled: bool,
                credentials: dict[str, str] | None, actor: dict) -> dict:
    try:
        plugin = get_connector(connector_type)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not name or len(name) > 64 or any(not (ch.isalnum() or ch in "-_ ") for ch in name):
        raise HTTPException(status_code=422, detail="connector name contains invalid characters")
    if not isinstance(config, dict):
        raise HTTPException(status_code=422, detail="connector config must be an object")
    try:
        config = plugin.validate_config(config)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    existing = database.get_soar_connector(name)
    ciphertext = None
    if credentials is not None:
        if not isinstance(credentials, dict) or set(credentials) - set(plugin.credential_fields):
            raise HTTPException(status_code=422, detail="connector credential fields are invalid")
        clean_credentials = {key: value for key, value in credentials.items() if isinstance(value, str) and value}
        if set(clean_credentials) != set(plugin.credential_fields):
            raise HTTPException(status_code=422, detail="all required connector credentials must be provided")
        ciphertext = _encrypt(clean_credentials)
    if existing and existing["connector_type"] != connector_type:
        raise HTTPException(status_code=409, detail="connector instance type cannot be changed")
    if enabled and ciphertext is None and not (existing and existing.get("secret_ciphertext")):
        raise HTTPException(status_code=422, detail="enabled connectors must have credentials configured")
    return database.upsert_soar_connector(name, connector_type, config, enabled, ciphertext,
        "fernet-v1" if ciphertext is not None else None, actor)


def _instance(name: str, require_enabled: bool = True) -> tuple[Any, dict[str, Any], dict[str, str]]:
    saved = database.get_soar_connector(name)
    if saved is None or (require_enabled and not saved.get("enabled")):
        raise HTTPException(status_code=404, detail="connector instance not found or disabled")
    plugin = get_connector(saved["connector_type"])
    credentials = _decrypt(saved.get("secret_ciphertext"))
    if any(not credentials.get(field) for field in plugin.credential_fields):
        raise HTTPException(status_code=503, detail="connector credentials are not configured")
    return plugin, saved.get("config") or {}, credentials


async def test_config(name: str) -> dict:
    plugin, config, credentials = _instance(name, require_enabled=False)
    try:
        result = await plugin.test_connection(config, credentials)
    except ValueError as exc:
        message = str(exc)
        database.update_soar_connector_test(name, "failed", message)
        raise HTTPException(status_code=502, detail=message) from exc
    except Exception as exc:
        message = "connector connection test failed"
        database.update_soar_connector_test(name, "failed", message)
        raise HTTPException(status_code=502, detail=message) from exc
    database.update_soar_connector_test(name, "success")
    return result


async def execute_action(name: str, action: str, params: dict[str, Any]) -> dict:
    plugin, config, credentials = _instance(name)
    try:
        return await plugin.execute(action, params, config, credentials)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        # Never include provider request data or credential-bearing exceptions.
        raise HTTPException(status_code=502, detail="connector action failed") from exc
