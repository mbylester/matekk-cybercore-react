-- Drop repeated Windows Event Log records within a Fluent Bit process.
-- Uses the per-channel RecordNumber/EventRecordID and the creation time as the
-- identity key: record numbers restart when a Windows log is cleared.
-- Bounded cache avoids unbounded memory growth on long-running collectors.

local seen = {}
local seen_count = 0
local max_entries = 100000

function dedupe_windows_events(tag, timestamp, record)
  local channel = record["Channel"] or record["channel"] or ""
  local record_number = record["RecordNumber"]
    or record["EventRecordID"]
    or record["RecordId"]
    or record["record_number"]

  if record_number ~= nil then
    local created = record["TimeCreated"] or record["TimeGenerated"] or ""
    local key = tostring(channel) .. ":" .. tostring(record_number) .. ":" .. tostring(created)
    if seen[key] then
      return -1, timestamp, record
    end
    seen[key] = true
    seen_count = seen_count + 1
    if seen_count > max_entries then
      seen = {}
      seen_count = 0
    end
  end

  return 0, timestamp, record
end
