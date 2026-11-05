from app.ingestion.normalization import normalize_event, _canonicalize_event_fields, _event_data_fields
record = {
    "synthetic": True,
    "timestamp": 1800000000,
    "source": "process",
    "source_type": "process",
    "Channel": "Security",
    "EventID": "4688",
    "EventData": {
        "NewProcessName": r"C:\Users\alice\AppData\Local\Temp\payload.exe",
        "CommandLine": r"C:\Users\alice\AppData\Local\Temp\payload.exe",
        "SubjectUserName": r"LAB\analyst",
    },
}
ed = _event_data_fields(record.get("EventData"))
print("event_data", ed)
cf = _canonicalize_event_fields(ed)
print("canonical", cf)
e = normalize_event(record)
print("process_name", e.get("process_name"))
print("fields image", e.get("fields", {}).get("Image"))
