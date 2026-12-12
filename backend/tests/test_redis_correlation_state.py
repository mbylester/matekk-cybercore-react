import time

from app.services.redis_correlation_state import RedisCorrelationState


def test_window_counts_each_message_once_when_redelivered(correlation_redis):
    state = RedisCorrelationState(client=correlation_redis)
    identity = ("host-1", "source-ip")

    def record(token, timestamp):
        return state.update_window(
            "window",
            identity,
            timestamp,
            60,
            token,
            {"event_id": token},
            threshold=3,
            max_lateness_seconds=0,
        )

    assert record("message-1:0", 100).triggered is False
    assert record("message-2:0", 101).triggered is False
    assert record("message-1:0", 100).triggered is False
    result = record("message-3:0", 102)

    assert result.triggered is True
    assert len(result.entries) == 3
    replayed_trigger = record("message-3:0", 102)
    assert replayed_trigger.triggered is True
    assert len(replayed_trigger.entries) == 3


def test_window_state_expires_after_its_configured_ttl(correlation_redis):
    state = RedisCorrelationState(client=correlation_redis)
    identity = ("host-expiring",)
    state.update_window(
        "window",
        identity,
        100,
        5,
        "message-1:0",
        {"event_id": "1"},
        max_lateness_seconds=0,
    )
    state_key, _, _, _ = state._window_keys("window", identity, "inspection")

    assert 1 <= correlation_redis.ttl(state_key) <= 5
    correlation_redis.expire(state_key, 1)
    time.sleep(1.05)

    assert state.entries("window", identity) == ()
