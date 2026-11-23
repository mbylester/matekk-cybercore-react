from __future__ import annotations

import ipaddress
from typing import Any

import httpx

from .base import Connector


class CloudflareFirewallConnector(Connector):
    name = "cloudflare_firewall"
    title = "Cloudflare IP list"
    credential_fields = ("api_token",)
    allowed_config_fields = ("account_id", "list_id")
    actions = {
        "block_ip": {"description": "Add a public IP to the configured Cloudflare IP list",
            "destructive": True, "parameters": {"ip": {"type": "string", "required": True},
                "reason": {"type": "string", "required": True}}},
        "unblock_ip": {"description": "Remove an IP previously added to the configured Cloudflare IP list",
            "destructive": True, "parameters": {"ip": {"type": "string", "required": True}}},
        "verify_ip": {"description": "Check whether an IP is present in the configured Cloudflare IP list",
            "parameters": {"ip": {"type": "string", "required": True}}},
    }
    endpoint = "https://api.cloudflare.com/client/v4"

    @staticmethod
    def _ip(value: str) -> str:
        try:
            parsed = ipaddress.ip_address(value.strip())
        except ValueError as exc:
            raise ValueError("a valid IP address is required") from exc
        if not parsed.is_global:
            raise ValueError("private, reserved, loopback, and non-public IPs cannot be sent to the firewall connector")
        return str(parsed)

    def _list_url(self, config: dict[str, Any]) -> str:
        account_id, list_id = config.get("account_id"), config.get("list_id")
        if not isinstance(account_id, str) or not account_id or not isinstance(list_id, str) or not list_id:
            raise ValueError("Cloudflare account_id and list_id are required")
        if not all(c.isalnum() for c in account_id + list_id):
            raise ValueError("Cloudflare account_id and list_id must be alphanumeric")
        return f"{self.endpoint}/accounts/{account_id}/rules/lists/{list_id}"

    async def test_connection(self, config: dict[str, Any], credentials: dict[str, str]) -> dict[str, Any]:
        token = credentials.get("api_token", "")
        if not token:
            raise ValueError("Cloudflare API token is required")
        list_url = self._list_url(config)
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        try:
            async with httpx.AsyncClient(timeout=8, follow_redirects=False) as client:
                verified = await client.get(f"{self.endpoint}/user/tokens/verify", headers=headers)
                list_response = await client.get(list_url, headers=headers)
            verify_data = verified.json()
            list_data = list_response.json()
            if verified.status_code != 200 or verify_data.get("success") is not True:
                raise ValueError("Cloudflare rejected the API token")
            if list_response.status_code != 200 or list_data.get("success") is not True:
                raise ValueError("Cloudflare list is unavailable; verify token permissions and list_id")
            return {"ok": True, "message": "Cloudflare token and IP list are accessible",
                    "list_name": (list_data.get("result") or {}).get("name")}
        except httpx.TimeoutException as exc:
            raise ValueError("Cloudflare connection check timed out") from exc
        except httpx.RequestError as exc:
            raise ValueError("Cloudflare connection check could not reach the service") from exc

    async def execute(self, action: str, params: dict[str, Any], config: dict[str, Any],
                      credentials: dict[str, str]) -> dict[str, Any]:
        self.validate_action(action, params)
        ip = self._ip(params["ip"])
        list_url = self._list_url(config)
        headers = {"Authorization": f"Bearer {credentials['api_token']}", "Accept": "application/json"}
        try:
            async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
                if action == "block_ip":
                    reason = params["reason"].strip()
                    if len(reason) < 10:
                        raise ValueError("reason must be at least 10 characters")
                    response = await client.post(f"{list_url}/items", headers=headers,
                        json=[{"ip": ip, "comment": reason[:500]}])
                    body = response.json()
                    if response.status_code not in {200, 201} or body.get("success") is not True:
                        raise ValueError("Cloudflare rejected the block request")
                    return {"status": "accepted", "provider": self.name,
                            "operation_id": (body.get("result") or {}).get("operation_id"), "ip": ip}

                response = await client.get(f"{list_url}/items", headers=headers,
                                            params={"search": ip, "per_page": 100})
                body = response.json()
                if response.status_code != 200 or body.get("success") is not True:
                    raise ValueError("Cloudflare list lookup failed")
                matches = [item for item in (body.get("result") or []) if item.get("ip") == ip]
                if action == "verify_ip":
                    return {"status": "completed", "ip": ip, "present": bool(matches)}
                if not matches:
                    return {"status": "completed", "ip": ip, "removed": False}
                deletion = await client.request("DELETE", f"{list_url}/items", headers=headers,
                                                json={"items": [{"id": item["id"]} for item in matches]})
                deletion_body = deletion.json()
                if deletion.status_code not in {200, 201} or deletion_body.get("success") is not True:
                    raise ValueError("Cloudflare rejected the unblock request")
                return {"status": "accepted", "provider": self.name,
                        "operation_id": (deletion_body.get("result") or {}).get("operation_id"),
                        "ip": ip, "removed": True}
        except httpx.TimeoutException as exc:
            raise ValueError("Cloudflare request timed out") from exc
        except httpx.RequestError as exc:
            raise ValueError("Cloudflare request could not reach the service") from exc
