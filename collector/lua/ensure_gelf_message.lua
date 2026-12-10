-- Ensure a short message field exists for the GELF output.
-- GELF drops records when the configured short_message key is missing.
local function first_string(record, keys)
  for _, k in ipairs(keys) do
    local v = record[k]
    if v ~= nil then
      local s = tostring(v)
      if s ~= "" and s ~= "nil" then
        return s
      end
    end
  end
  return nil
end

function ensure_gelf_message(tag, timestamp, record)
  local msg = first_string(record, {
    "gelf_short_message",
    "message",
    "Message",
    "msg",
    "CommandLine",
    "command_line",
    "Description",
    "description",
    "event_type",
    "action",
    "Alert",
    "Image"
  })
  if not msg then
    local parts = { "tag=" .. tostring(tag) }
    local host = first_string(record, {"Hostname", "hostname", "Computer", "ComputerName", "host", "gelf_host"})
    if host then parts[#parts+1] = "host=" .. host end
    local eid = record["EventID"] or record["event_id"] or record["EventId"]
    if eid ~= nil then parts[#parts+1] = "event_id=" .. tostring(eid) end
    local ch = first_string(record, {"Channel", "channel"})
    if ch then parts[#parts+1] = "channel=" .. ch end
    msg = table.concat(parts, " ")
  end
  record["gelf_short_message"] = msg

  local host = first_string(record, {"gelf_host", "Hostname", "hostname", "Computer", "ComputerName", "host"})
  if not host then host = "windows-collector" end
  record["gelf_host"] = host
  return 2, timestamp, record
end
