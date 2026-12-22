from __future__ import annotations

import ipaddress
from typing import Any

import httpx

from .base import Connector


class AbuseIPDBConnector(Connector):
    name = "abuseipdb"
    title = "AbuseIPDB"
    credential_fields = ("api_key",)
    actions = {"lookup_ip": {"description": "Check a public IP address reputation",
        "parameters": {"ip": {"type": "string", "required": True}}}}
    endpoint = "https://api.abuseipdb.com/api/v2"

    @staticmethod
    def _rate_limit_message(response: httpx.Response) -> str:
        retry_after = response.headers.get("Retry-After")
        if retry_after:
            return f"AbuseIPDB rate limit reached; retry after {retry_after}"
        return "AbuseIPDB rate limit reached; retry later"

    @staticmethod
    def _public_ip(value: str) -> str:
        try:
            parsed = ipaddress.ip_address(value.strip())
        except ValueError as exc:
            raise ValueError("a valid public IP address is required") from exc
        if not parsed.is_global:
            raise ValueError("private, reserved, loopback, and non-public IPs are not sent to external providers")
        return str(parsed)

    async def test_connection(self, config: dict[str, Any], credentials: dict[str, str]) -> dict[str, Any]:
        key = credentials.get("api_key", "")
        if not key:
            raise ValueError("AbuseIPDB API key is required")
        try:
            async with httpx.AsyncClient(timeout=8, follow_redirects=False) as client:
                response = await client.get(f"{self.endpoint}/blacklist",
                    params={"confidenceMinimum": 100, "limit": 1},
                    headers={"Key": key, "Accept": "application/json"})
            if response.status_code == 429:
                raise ValueError(self._rate_limit_message(response))
            if response.status_code != 200:
                raise ValueError(f"AbuseIPDB connection check failed (HTTP {response.status_code})")
            return {"ok": True, "message": "AbuseIPDB credential accepted"}
        except httpx.TimeoutException as exc:
            raise ValueError("AbuseIPDB connection check timed out") from exc
        except httpx.RequestError as exc:
            raise ValueError("AbuseIPDB connection check could not reach the service") from exc

    async def execute(self, action: str, params: dict[str, Any], config: dict[str, Any],
                      credentials: dict[str, str]) -> dict[str, Any]:
        self.validate_action(action, params)
        ip = self._public_ip(params["ip"])
        try:
            async with httpx.AsyncClient(timeout=8, follow_redirects=False) as client:
                response = await client.get(f"{self.endpoint}/check",
                    params={"ipAddress": ip, "maxAgeInDays": 90},
                    headers={"Key": credentials["api_key"], "Accept": "application/json"})
        except httpx.TimeoutException as exc:
            raise ValueError("AbuseIPDB lookup timed out") from exc
        except httpx.RequestError as exc:
            raise ValueError("AbuseIPDB lookup could not reach the service") from exc
        if response.status_code == 429:
            raise ValueError(self._rate_limit_message(response))
        if response.status_code != 200:
            raise ValueError(f"AbuseIPDB lookup failed (HTTP {response.status_code})")
        try:
            data = response.json()["data"]
            score = int(data["abuseConfidenceScore"])
        except (ValueError, TypeError, KeyError) as exc:
            raise ValueError("AbuseIPDB returned an invalid response") from exc
        allowed = ("ipAddress", "isPublic", "ipVersion", "countryCode", "usageType", "isp", "domain", "totalReports", "lastReportedAt")
        evidence = {field: data[field] for field in allowed if field in data}
        return {"status": "completed", "ip": ip, "confidence": score, "evidence": evidence}
