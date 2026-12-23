"""Atomic, expiring Redis state for event correlation."""

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Callable

from redis.exceptions import WatchError

from ..queue.redis_stream import STREAM_PREFIX, get_redis_client

_MAX_TRANSACTION_RETRIES = 32


@dataclass(frozen=True)
class WindowResult:
    triggered: bool
    entries: tuple[tuple[float, dict[str, Any]], ...] = ()
    late: bool = False
    count: int = 0


class RedisCorrelationState:
    def __init__(self, client: Any = None, *, prefix: str = STREAM_PREFIX) -> None:
        self._client = client
        self.prefix = prefix

    @property
    def client(self):
        return self._client if self._client is not None else get_redis_client()

    def _bucket(self, kind: str, identity: Any) -> tuple[str, str]:
        encoded = json.dumps(identity, default=str, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
        base = f"{self.prefix}:correlation:{kind}:{{{digest}}}"
        return digest, base

    def _window_keys(
        self,
        kind: str,
        identity: Any,
        idempotency_token: str,
    ) -> tuple[str, str, str, str]:
        digest, base = self._bucket(kind, identity)
        token = hashlib.sha256(idempotency_token.encode("utf-8")).hexdigest()
        return (
            f"{base}:state",
            f"{base}:seen:{token}",
            f"{base}:result:{token}",
            f"{base}:order",
        )

    @staticmethod
    def _decode_entries(raw_entries) -> tuple[tuple[float, dict[str, Any]], ...]:
        return tuple(
            (float(score), json.loads(member)["item"])
            for member, score in raw_entries
        )

    @staticmethod
    def _decode_result(raw: str | bytes | None) -> WindowResult | None:
        if raw is None:
            return None
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        data = json.loads(raw)
        return WindowResult(
            triggered=bool(data["triggered"]),
            entries=tuple(
                (float(entry["score"]), entry["item"])
                for entry in data["entries"]
            ),
            late=bool(data.get("late", False)),
            count=int(data.get("count", len(data["entries"]))),
        )

    @staticmethod
    def _encode_result(result: WindowResult) -> str:
        return json.dumps(
            {
                "triggered": result.triggered,
                "late": result.late,
                "count": result.count,
                "entries": [
                    {"score": score, "item": item}
                    for score, item in result.entries
                ],
            },
            default=str,
            separators=(",", ":"),
        )

    def update_window(
        self,
        kind: str,
        identity: Any,
        timestamp: float,
        window_seconds: int,
        idempotency_token: str,
        item: dict[str, Any],
        *,
        threshold: int = 0,
        distinct_field: str | None = None,
        max_items: int = 100,
        max_lateness_seconds: int = 120,
        include_future: bool = False,
        assign_order: bool = False,
        count_items: Callable[[list[dict[str, Any]]], int] | None = None,
    ) -> WindowResult:
        """Add an item to a window and report whether it reached ``threshold``.

        A triggered window is cleared. With ``count_items``, which replaces the
        plain count, its items are kept and marked ``alerted`` instead, so later
        items about the same activity can be recognised.
        """
        if window_seconds < 1 or threshold < 0 or max_items < 1:
            raise ValueError("Invalid Redis correlation window parameters")
        ttl = max(1, window_seconds + max_lateness_seconds)
        state_key, seen_key, result_key, order_key = self._window_keys(
            kind, identity, idempotency_token
        )

        with self.client.pipeline() as pipe:
            for _ in range(_MAX_TRANSACTION_RETRIES):
                try:
                    pipe.watch(state_key, seen_key, result_key, order_key)
                    cached = self._decode_result(pipe.get(result_key))
                    if cached is not None:
                        return cached

                    raw_entries = pipe.zrange(state_key, 0, -1, withscores=True)
                    entries = list(self._decode_entries(raw_entries))
                    watermark = max(
                        (score for score, _ in entries), default=float(timestamp)
                    )
                    if timestamp < watermark - max_lateness_seconds:
                        return WindowResult(triggered=False, late=True)

                    already_seen = bool(pipe.exists(seen_key))
                    new_member = None
                    if not already_seen:
                        current_item = dict(item)
                        if assign_order:
                            current_item["order"] = int(pipe.get(order_key) or 0) + 1
                        new_member = json.dumps(
                            {
                                "token": hashlib.sha256(
                                    idempotency_token.encode("utf-8")
                                ).hexdigest(),
                                "item": current_item,
                            },
                            default=str,
                            sort_keys=True,
                            separators=(",", ":"),
                        )
                        entries.append((float(timestamp), current_item))
                    else:
                        current_item = None

                    new_watermark = max(
                        watermark,
                        float(timestamp) if not already_seen else watermark,
                    )
                    cutoff = (
                        new_watermark - window_seconds - max_lateness_seconds
                    )
                    retained = [
                        (float(score), json.loads(member)["item"], member)
                        for member, score in raw_entries
                        if float(score) >= cutoff
                    ]
                    if new_member is not None:
                        retained.append(
                            (float(timestamp), current_item, new_member)
                        )
                    retained.sort(
                        key=lambda entry: (entry[0], entry[1].get("order", 0))
                    )
                    trim_count = max(0, len(retained) - max_items)
                    dropped_members = [
                        entry[2] for entry in retained[:trim_count]
                    ]
                    if trim_count:
                        retained = retained[trim_count:]
                    entries = [(score, value) for score, value, _ in retained]

                    if include_future:
                        recent = entries
                    else:
                        lower = float(timestamp) - window_seconds
                        recent = [
                            entry for entry in entries
                            if lower <= entry[0] <= float(timestamp)
                        ]

                    distinct_count = None
                    if distinct_field is not None:
                        distinct_count = len(
                            {
                                entry[1].get(distinct_field)
                                for entry in recent
                                if entry[1].get(distinct_field) not in (None, "")
                            }
                        )
                    if count_items is not None:
                        count = count_items([item for _, item in recent])
                    else:
                        count = (
                            distinct_count if distinct_count is not None else len(recent)
                        )
                    triggered = threshold > 0 and count >= threshold
                    output_entries = tuple(recent if triggered or not threshold else ())
                    result = WindowResult(
                        triggered=triggered,
                        entries=output_entries,
                        count=count,
                    )

                    pipe.multi()
                    if not already_seen:
                        pipe.set(seen_key, "1", ex=ttl)
                        if new_member is not None:
                            pipe.zadd(
                                state_key, {new_member: float(timestamp)}, nx=True
                            )
                        if assign_order:
                            pipe.set(order_key, str(current_item["order"]), ex=ttl)
                    pipe.zremrangebyscore(state_key, "-inf", cutoff)
                    if dropped_members:
                        pipe.zrem(state_key, *dropped_members)
                    pipe.expire(state_key, ttl)
                    if triggered:
                        pipe.zremrangebyscore(
                            state_key,
                            float(timestamp) - window_seconds,
                            float(timestamp),
                        )
                        if count_items is not None:
                            for score, _, member in retained:
                                if timestamp - window_seconds <= score <= timestamp:
                                    alerted = json.loads(member)
                                    alerted["item"]["alerted"] = True
                                    pipe.zadd(
                                        state_key,
                                        {
                                            json.dumps(
                                                alerted,
                                                default=str,
                                                sort_keys=True,
                                                separators=(",", ":"),
                                            ): score
                                        },
                                    )
                            pipe.expire(state_key, ttl)
                        pipe.set(result_key, self._encode_result(result), ex=ttl)
                    pipe.execute()
                    return result
                except WatchError:
                    continue
        raise RuntimeError("Redis correlation window update exceeded retry limit")

    def take_window(
        self,
        kind: str,
        identity: Any,
        timestamp: float,
        window_seconds: int,
        threshold: int,
        idempotency_token: str,
        *,
        max_lateness_seconds: int = 120,
    ) -> WindowResult:
        if window_seconds < 1 or threshold < 1:
            raise ValueError("Invalid Redis correlation threshold parameters")
        ttl = max(1, window_seconds + max_lateness_seconds)
        state_key, seen_key, result_key, _ = self._window_keys(
            kind, identity, idempotency_token
        )

        with self.client.pipeline() as pipe:
            for _ in range(_MAX_TRANSACTION_RETRIES):
                try:
                    pipe.watch(state_key, seen_key, result_key)
                    cached = self._decode_result(pipe.get(result_key))
                    if cached is not None:
                        return cached
                    if pipe.exists(seen_key):
                        return WindowResult(triggered=False)

                    raw_entries = pipe.zrange(state_key, 0, -1, withscores=True)
                    entries = list(self._decode_entries(raw_entries))
                    watermark = max(
                        (score for score, _ in entries), default=float(timestamp)
                    )
                    if timestamp < watermark - max_lateness_seconds:
                        result = WindowResult(triggered=False, late=True)
                    else:
                        lower = float(timestamp) - window_seconds
                        recent = tuple(
                            entry for entry in entries
                            if lower <= entry[0] <= float(timestamp)
                        )
                        triggered = len(recent) >= threshold
                        result = WindowResult(
                            triggered=triggered,
                            entries=recent if triggered else (),
                        )

                    pipe.multi()
                    pipe.set(seen_key, "1", ex=ttl)
                    pipe.set(result_key, self._encode_result(result), ex=ttl)
                    if result.triggered:
                        pipe.zremrangebyscore(
                            state_key,
                            float(timestamp) - window_seconds,
                            float(timestamp),
                        )
                    pipe.expire(state_key, ttl)
                    pipe.execute()
                    return result
                except WatchError:
                    continue
        raise RuntimeError("Redis correlation threshold exceeded retry limit")

    def first_seen(
        self,
        identity: Any,
        timestamp: float,
        idempotency_token: str,
        *,
        ttl_seconds: int,
    ) -> bool:
        state_key, seen_key, result_key, _ = self._window_keys(
            "first_seen", identity, idempotency_token
        )
        with self.client.pipeline() as pipe:
            for _ in range(_MAX_TRANSACTION_RETRIES):
                try:
                    pipe.watch(state_key, seen_key, result_key)
                    cached = pipe.get(result_key)
                    if cached is not None:
                        return cached == "1"
                    if pipe.exists(seen_key):
                        return False
                    previous = pipe.get(state_key)
                    is_first = previous is None or timestamp < float(previous)
                    pipe.multi()
                    pipe.set(seen_key, "1", ex=ttl_seconds)
                    if is_first:
                        pipe.set(state_key, str(timestamp), ex=ttl_seconds)
                    pipe.set(result_key, "1" if is_first else "0", ex=ttl_seconds)
                    pipe.execute()
                    return is_first
                except WatchError:
                    continue
        raise RuntimeError("Redis first-seen update exceeded retry limit")

    def claim_sequence_signal(
        self,
        signature: Any,
        idempotency_token: str,
        *,
        ttl_seconds: int,
    ) -> bool:
        signature_digest, base = self._bucket("sequence-emitted", signature)
        token = hashlib.sha256(idempotency_token.encode("utf-8")).hexdigest()
        claimed_key = f"{base}:claimed"
        result_key = f"{base}:result:{token}"
        with self.client.pipeline() as pipe:
            for _ in range(_MAX_TRANSACTION_RETRIES):
                try:
                    pipe.watch(claimed_key, result_key)
                    if pipe.exists(result_key):
                        return True
                    if pipe.exists(claimed_key):
                        return False
                    pipe.multi()
                    pipe.set(claimed_key, "1", ex=ttl_seconds)
                    pipe.set(result_key, "1", ex=ttl_seconds)
                    pipe.execute()
                    return True
                except WatchError:
                    continue
        raise RuntimeError("Redis sequence signal claim exceeded retry limit")

    def record_telemetry(
        self, hostname: str, timestamp: float, *, ttl_seconds: int
    ) -> None:
        _, base = self._bucket("heartbeat", hostname.casefold())
        telemetry_key = f"{base}:telemetry"
        silence_key = f"{base}:silence-alerted"
        with self.client.pipeline() as pipe:
            for _ in range(_MAX_TRANSACTION_RETRIES):
                try:
                    pipe.watch(telemetry_key, silence_key)
                    pipe.multi()
                    pipe.set(telemetry_key, str(timestamp), ex=ttl_seconds)
                    pipe.delete(silence_key)
                    pipe.execute()
                    return
                except WatchError:
                    continue
        raise RuntimeError("Redis telemetry update exceeded retry limit")

    def check_heartbeat(
        self,
        hostname: str,
        now_ts: float,
        *,
        silence_threshold: float,
        heartbeat_max_age: float,
    ) -> tuple[float | None, float | None, bool]:
        _, base = self._bucket("heartbeat", hostname.casefold())
        telemetry_key = f"{base}:telemetry"
        heartbeat_key = f"{base}:heartbeat"
        silence_key = f"{base}:silence-alerted"
        ttl = max(1, int(silence_threshold + heartbeat_max_age))
        with self.client.pipeline() as pipe:
            for _ in range(_MAX_TRANSACTION_RETRIES):
                try:
                    pipe.watch(telemetry_key, heartbeat_key, silence_key)
                    last_telemetry = pipe.get(telemetry_key)
                    previous_heartbeat = pipe.get(heartbeat_key)
                    last_telemetry_ts = (
                        float(last_telemetry) if last_telemetry is not None else None
                    )
                    previous_heartbeat_ts = (
                        float(previous_heartbeat)
                        if previous_heartbeat is not None
                        else None
                    )
                    already_alerted = bool(pipe.exists(silence_key))
                    should_alert = (
                        last_telemetry_ts is not None
                        and previous_heartbeat_ts is not None
                        and now_ts - previous_heartbeat_ts <= heartbeat_max_age
                        and now_ts - last_telemetry_ts >= silence_threshold
                        and not already_alerted
                    )
                    pipe.multi()
                    pipe.set(heartbeat_key, str(now_ts), ex=ttl)
                    if should_alert:
                        pipe.set(silence_key, "1", ex=ttl)
                    pipe.execute()
                    return last_telemetry_ts, previous_heartbeat_ts, should_alert
                except WatchError:
                    continue
        raise RuntimeError("Redis heartbeat update exceeded retry limit")

    def entries(self, kind: str, identity: Any) -> tuple[tuple[float, dict], ...]:
        state_key, _, _, _ = self._window_keys(kind, identity, "inspection")
        return self._decode_entries(
            self.client.zrange(state_key, 0, -1, withscores=True)
        )

    def reset(self) -> None:
        self._delete_matching(f"{self.prefix}:correlation:*")

    def reset_sequences(self) -> None:
        self._delete_matching(f"{self.prefix}:correlation:sequence*")

    def state_usage(self) -> dict[str, int]:
        sequence_keys = list(
            self.client.scan_iter(match=f"{self.prefix}:correlation:sequence:*:state")
        )
        first_seen_keys = list(
            self.client.scan_iter(match=f"{self.prefix}:correlation:first_seen:*:state")
        )
        window_keys = list(
            self.client.scan_iter(match=f"{self.prefix}:correlation:window:*:state")
        )
        observations = sum(self.client.zcard(key) for key in sequence_keys)
        window_hits = sum(self.client.zcard(key) for key in window_keys)
        return {
            "host_states": len(sequence_keys),
            "observations": observations,
            "first_seen_keys": len(first_seen_keys),
            "emitted_sequences": int(
                sum(
                    1
                    for _ in self.client.scan_iter(
                        match=f"{self.prefix}:correlation:sequence-emitted:*:claimed"
                    )
                )
            ),
            "window_keys": len(window_keys),
            "window_hits": window_hits,
            "shallow_estimate_bytes": 0,
        }

    def _delete_matching(self, pattern: str) -> None:
        keys = list(self.client.scan_iter(match=pattern, count=500))
        if keys:
            self.client.delete(*keys)
