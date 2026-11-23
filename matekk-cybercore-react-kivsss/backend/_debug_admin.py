from app.ingestion.normalization import normalize_event
from app.models.detection import Batch
from app.services.detection_engine import analyze

record = {
    "EventID": 4732,
    "Channel": "Security",
    "timestamp": 1800000000,
    "EventData": {
        "TargetUserName": "LAB\\new.user",
        "TargetGroupSID": "S-1-5-32-544",
        "SubjectUserName": "LAB\\administrator",
    },
    "Message": "A member was added to a security-enabled local group.",
}
event = normalize_event(record)
batch = Batch(agent_id="a1", hostname="host-1", events=[event])
print("count", analyze(batch, batch.events[0]))
