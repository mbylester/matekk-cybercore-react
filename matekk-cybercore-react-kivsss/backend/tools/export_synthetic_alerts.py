"""Export synthetic alerts from the explicitly enabled disposable lab database."""
import argparse
import json
import os


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent-id", required=True)
    parser.add_argument("--limit", type=int, default=1000)
    args = parser.parse_args()
    if os.environ.get("CYBERCORE_LAB_MODE") != "true":
        raise SystemExit("refusing export: CYBERCORE_LAB_MODE=true is required")
    if not 1 <= args.limit <= 1000:
        raise SystemExit("--limit must be in the range 1..1000")

    from app.repositories.database import get_alerts

    alerts = get_alerts(
        min_level=0,
        agent_id=args.agent_id,
        limit=args.limit,
        synthetic=True,
    )
    print(json.dumps(alerts, default=str, separators=(",", ":")))


if __name__ == "__main__":
    main()
