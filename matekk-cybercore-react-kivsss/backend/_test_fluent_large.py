import os
os.environ["SIEM_KEY"]="test-api-key"
from app.core import security
security.API_KEY="test-api-key"
from fastapi.testclient import TestClient
from app.main import app
client = TestClient(app)
resp = client.post("/api/events/fluent-bit", headers={"X-API-Key":"test-api-key","agent-id":"fluent-agent","hostname":"fluent-host"}, json=[{"timestamp":1800000000+index,"message":"ordinary event"} for index in range(501)])
print(resp.status_code)
print(resp.json())
