from app.ingestion.normalization import normalize_event
e = normalize_event({"EventID":4688,"Channel":"Security","timestamp":1800000000,"EventData":{"NewProcessName":r"C:\Windows\System32\cmd.exe","CommandLine":"cmd.exe /c dir","SubjectUserName":"LAB\\analyst"}})
import pprint; pprint.pprint({k:e.get(k) for k in ("source","process_name","command_line","image")})
