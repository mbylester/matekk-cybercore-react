from app.ingestion.normalization import normalize_event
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
e = normalize_event(record)
print("source", e.get("source"))
print("process_name", e.get("process_name"))
