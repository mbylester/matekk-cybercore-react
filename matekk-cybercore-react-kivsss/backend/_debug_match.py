from app.ingestion.normalization import normalize_event
from app.models.detection import Batch
from app.rules.sigma_loader import load_sigma_rules
rules = [r for r in load_sigma_rules() if r['id']==5302][0]
record = {
    "synthetic": True,
    "timestamp": 1800000000,
    "Channel": "Security",
    "EventID": "4688",
    "EventData": {
        "NewProcessName": r"C:\Users\alice\AppData\Local\Temp\payload.exe",
        "CommandLine": r"C:\Users\alice\AppData\Local\Temp\payload.exe",
        "SubjectUserName": r"LAB\analyst",
    },
}
normalized = normalize_event(record)
batch = Batch(agent_id="phase3-fixture", hostname="phase3-lab", events=[normalized])
ev = batch.events[0]
print("process_name", ev.process_name)
print("match", rules["matcher"](ev))
