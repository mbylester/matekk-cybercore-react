from .abuseipdb import AbuseIPDBConnector
from .base import Connector
from .cloudflare_firewall import CloudflareFirewallConnector
from .slack import SlackConnector

_CONNECTORS: dict[str, Connector] = {
    connector.name: connector for connector in (
        AbuseIPDBConnector(), SlackConnector(), CloudflareFirewallConnector(),
    )
}


def get_connector(name: str) -> Connector:
    try:
        return _CONNECTORS[name]
    except KeyError as exc:
        raise ValueError("unsupported connector type") from exc


def list_connectors() -> list[dict]:
    return [connector.describe() for connector in _CONNECTORS.values()]
