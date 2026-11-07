from __future__ import annotations

from typing import Any

import httpx

from .base import Connector


class SlackConnector(Connector):
    name = "slack"
    title = "Slack"
    credential_fields = ("bot_token",)
    allowed_config_fields = ("channel",)
    actions = {"send_message": {"description": "Send a message to a configured Slack channel",
        "parameters": {"text": {"type": "string", "required": True},
                       "channel": {"type": "string", "required": False}}}}
    endpoint = "https://slack.com/api"

    async def test_connection(self, config: dict[str, Any], credentials: dict[str, str]) -> dict[str, Any]:
        token = credentials.get("bot_token", "")
        if not token:
            raise ValueError("Slack bot token is required")
        try:
            async with httpx.AsyncClient(timeout=8, follow_redirects=False) as client:
                response = await client.post(f"{self.endpoint}/auth.test", headers={"Authorization": f"Bearer {token}"})
            body = response.json()
            if response.status_code != 200 or body.get("ok") is not True:
                raise ValueError("Slack connection check failed; check token and app permissions")
            return {"ok": True, "message": "Slack credential accepted", "team": body.get("team")}
        except httpx.TimeoutException as exc:
            raise ValueError("Slack connection check timed out") from exc
        except httpx.RequestError as exc:
            raise ValueError("Slack connection check could not reach the service") from exc

    async def execute(self, action: str, params: dict[str, Any], config: dict[str, Any],
                      credentials: dict[str, str]) -> dict[str, Any]:
        self.validate_action(action, params)
        channel = params.get("channel") or config.get("channel")
        if not channel:
            raise ValueError("Slack channel must be configured")
        text = params["text"].strip()
        if not text or len(text) > 40000:
            raise ValueError("Slack message must contain 1 to 40000 characters")
        try:
            async with httpx.AsyncClient(timeout=8, follow_redirects=False) as client:
                response = await client.post(f"{self.endpoint}/chat.postMessage",
                    headers={"Authorization": f"Bearer {credentials['bot_token']}"},
                    json={"channel": channel, "text": text})
            body = response.json()
        except httpx.TimeoutException as exc:
            raise ValueError("Slack message request timed out") from exc
        except httpx.RequestError as exc:
            raise ValueError("Slack message request could not reach the service") from exc
        if response.status_code != 200 or body.get("ok") is not True:
            raise ValueError("Slack rejected the message; check channel and app permissions")
        return {"status": "completed", "channel": channel, "message_ts": body.get("ts")}
