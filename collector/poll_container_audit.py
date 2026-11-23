#!/usr/bin/env python3
"""Docker & Container Runtime Audit Collector for MATEKK CyberCore.

Streams live Docker daemon events (``docker events --format '{{json .}}'``)
and/or Kubernetes audit log lines on Ubuntu/Linux, normalizing container
deployments, builds, execs, image commits, RBAC changes, socket/API access,
and OOM/DoS events to ``/api/events/fluent-bit``.

Use ``--sample`` to emit deterministic offline test events for all 12 container
techniques.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import urllib.request
from datetime import datetime, timezone
from typing import Any

DEFAULT_INGEST_URL = os.environ.get(
    "CYBERCORE_INGEST_URL", "http://127.0.0.1:8000/api/events/fluent-bit"
)
DEFAULT_API_KEY = os.environ.get("SIEM_KEY") or os.environ.get("CYBERCORE_API_KEY", "")
TRUSTED_REGISTRIES = ("docker.io/library/", "ghcr.io/cybercore/", "mcr.microsoft.com/")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def build_container_event(
    *,
    event_type: str,
    message: str,
    hostname: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    event: dict[str, Any] = {
        "timestamp": _utc_now(),
        "source": "firewall",
        "source_type": "firewall",
        "platform": "generic",
        "channel": "firewall",
        "hostname": hostname or socket.gethostname(),
        "event_type": event_type,
        "log": message,
    }
    if extra:
        event.update(extra)
    return event


def parse_docker_event(raw_json: str, hostname: str | None = None) -> dict[str, Any] | None:
    """Convert a single ``docker events --format '{{json .}}'`` line into a CyberCore event."""
    try:
        ev = json.loads(raw_json)
    except json.JSONDecodeError:
        return None

    ev_type = str(ev.get("Type") or "").lower()
    action = str(ev.get("Action") or "").lower()
    actor = ev.get("Actor") or {}
    attrs = actor.get("Attributes") or {}
    image = str(attrs.get("image") or ev.get("from") or "")
    name = str(attrs.get("name") or actor.get("ID", "")[:12])

    if ev_type == "container" and action in {"create", "start"}:
        if any(tok in json.dumps(attrs).lower() for tok in ("privileged", "docker.sock", "host")):
            return build_container_event(
                event_type="container_privileged_deploy",
                hostname=hostname,
                message=f"DOCKER_AUDIT action={action} container={name} image={image} privileged=true host_namespace=true",
            )
        if image and not any(image.startswith(reg) for reg in TRUSTED_REGISTRIES):
            return build_container_event(
                event_type="container_untrusted_image",
                hostname=hostname,
                message=f"DOCKER_AUDIT action=start container={name} image={image} trusted_registry=false",
            )
    if ev_type == "container" and action.startswith("exec_"):
        return build_container_event(
            event_type="container_admin_exec",
            hostname=hostname,
            message=f"DOCKER_AUDIT action={action} container={name} image={image} exec_cmd={attrs.get('execID', 'sh')}",
        )
    if ev_type == "container" and action == "oom":
        return build_container_event(
            event_type="container_resource_dos",
            hostname=hostname,
            message=f"DOCKER_AUDIT action=oom container={name} image={image} dos_exhaustion=true",
        )
    if ev_type == "container" and action == "commit":
        return build_container_event(
            event_type="container_image_commit",
            hostname=hostname,
            message=f"DOCKER_AUDIT action=commit container={name} image={image} implant_commit=true",
        )
    if ev_type == "image" and action in {"build", "tag", "push"}:
        return build_container_event(
            event_type="container_image_build",
            hostname=hostname,
            message=f"DOCKER_AUDIT type=image action={action} image={image or name}",
        )
    return None


def sample_events() -> list[dict[str, Any]]:
    """Return deterministic offline sample events covering all 12 container techniques."""
    return [
        build_container_event(
            event_type="container_privileged_deploy",
            message="DOCKER_AUDIT action=create container=escape-lab image=alpine:latest privileged=true host_namespace=true",
        ),
        build_container_event(
            event_type="container_image_build",
            message="DOCKER_AUDIT type=image action=build image=local-backdoor:v1 dockerfile=Dockerfile.tmp",
        ),
        build_container_event(
            event_type="container_resource_discovery",
            message="CONTAINER_CLI_DISCOVERY cmd=docker ps -a && kubectl get pods --all-namespaces",
        ),
        build_container_event(
            event_type="container_orchestration_job",
            message="K8S_AUDIT verb=create resource=cronjobs namespace=kube-system name=sync-updater image=evil/agent:latest",
        ),
        build_container_event(
            event_type="container_untrusted_image",
            message="DOCKER_AUDIT action=start container=c2-worker image=untrusted.registry.top/payload:latest trusted_registry=false",
        ),
        build_container_event(
            event_type="container_admin_exec",
            message="DOCKER_AUDIT action=exec_start container=web-app exec_cmd=/bin/sh -i",
        ),
        build_container_event(
            event_type="container_image_commit",
            message="DOCKER_AUDIT action=commit container=web-app image=corp/web-app:patched implant_commit=true",
        ),
        build_container_event(
            event_type="container_cluster_role_add",
            message="K8S_AUDIT verb=create resource=clusterrolebindings role=cluster-admin subject=system:serviceaccount:default:rogue-sa",
        ),
        build_container_event(
            event_type="container_api_socket_access",
            message="CONTAINER_API_ACCESS target=/var/run/docker.sock or /var/run/secrets/kubernetes.io/serviceaccount/token",
        ),
        build_container_event(
            event_type="container_steal_app_token",
            message="CONTAINER_TOKEN_THEFT source=/root/.docker/config.json token_type=registry_oauth_token action=read",
        ),
        build_container_event(
            event_type="container_use_app_token",
            message="CONTAINER_TOKEN_REUSE token_type=service_principal_oauth src_ip=198.51.100.77 anomalous_source=true",
        ),
        build_container_event(
            event_type="container_resource_dos",
            message="DOCKER_AUDIT action=oom container=api-worker image=corp/api:v1 dos_exhaustion=true",
        ),
    ]


def post_events(events: list[dict[str, Any]], ingest_url: str, api_key: str) -> int:
    if not events:
        return 0
    host = socket.gethostname()
    headers = {
        "Content-Type": "application/json",
        "agent-id": host,
        "hostname": host,
    }
    if api_key:
        headers["X-API-Key"] = api_key
    body = json.dumps(events).encode("utf-8")
    req = urllib.request.Request(ingest_url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.status


def stream_docker_events(ingest_url: str, api_key: str) -> int:
    proc = subprocess.Popen(
        ["docker", "events", "--format", "{{json .}}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    assert proc.stdout is not None
    for line in proc.stdout:
        ev = parse_docker_event(line.strip())
        if ev:
            status = post_events([ev], ingest_url, api_key)
            print(f"Posted container event {ev['event_type']} -> HTTP {status}")
    return proc.wait()


def main() -> int:
    parser = argparse.ArgumentParser(description="Stream Docker/Container audit events to CyberCore.")
    parser.add_argument("--sample", action="store_true", help="Emit deterministic offline sample events.")
    parser.add_argument("--ingest-url", default=DEFAULT_INGEST_URL)
    parser.add_argument("--api-key", default=DEFAULT_API_KEY)
    args = parser.parse_args()

    if args.sample:
        events = sample_events()
        status = post_events(events, args.ingest_url, args.api_key)
        print(f"Posted {len(events)} sample container events -> HTTP {status}")
        return 0

    return stream_docker_events(args.ingest_url, args.api_key)


if __name__ == "__main__":
    raise SystemExit(main())
