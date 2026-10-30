import os
from app.core.config import EVENT_RETENTION_DAYS
from app.queue.redis_stream import get_event_queue, ping_redis

q = get_event_queue()
print("redis available:", ping_redis(q.client))
print("stream length:", q.length())
print("dlq length:", q.dlq_length())
try:
    print("pending:", q.stream.pending(q.group))
except Exception as e:
    print("pending error:", repr(e))
try:
    print("pending_range:", q.stream.pending_range(q.group, count=10))
except Exception as e:
    print("pending_range error:", repr(e))
try:
    groups = q.client.xinfo_groups(q.name)
    print("groups:", groups)
except Exception as e:
    print("groups error:", repr(e))
