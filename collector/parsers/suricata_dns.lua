local function query_name(dns)
    if type(dns.rrname) == "string" then
        return dns.rrname
    end

    if type(dns.queries) == "table" then
        for _, query in ipairs(dns.queries) do
            if type(query) == "table" then
                local name = query.rrname or query.name
                if type(name) == "string" then
                    return name
                end
            end
        end
    end

    return nil
end

local function as_string(value)
    if type(value) == "string" then
        return value
    end
    if type(value) == "number" then
        return tostring(value)
    end
    return nil
end

function normalize_dns(_tag, timestamp, record)
    local dns = record.dns
    local source_ip = as_string(record.src_ip)
    local event_type = as_string(record.event_type)

    if event_type == "dns" and type(dns) == "table" and source_ip then
        local name = query_name(dns)
        if name then
            record.EventData = {
                SourceIp = source_ip,
                DNSQuery = name,
            }
        end
        record.source_type = "dns"
        return 1, timestamp, record
    end

    if event_type == "alert" then
        local alert = record.alert
        if type(alert) ~= "table" then
            alert = {}
        end
        local src = as_string(record.src_ip) or as_string(record.src_ip_orig)
        local dst = as_string(record.dest_ip) or as_string(record.dest_ip_resp)
        local src_port = as_string(record.src_port)
        local dst_port = as_string(record.dest_port)
        local proto = as_string(record.proto)
        local signature = as_string(alert.signature)
        local category = as_string(alert.category)
        local severity = as_string(alert.severity)
        local action = as_string(alert.action)
        local signature_id = as_string(alert.signature_id)

        record.EventData = {
            SourceIp = src,
            DestinationIp = dst,
            SourcePort = src_port,
            DestinationPort = dst_port,
            Protocol = proto,
            AlertSignature = signature,
            AlertCategory = category,
            AlertSeverity = severity,
            AlertAction = action,
            AlertSignatureId = signature_id,
            EventType = event_type,
        }
        record.source_type = "suricata_alert"
        record.message = signature or record.message or "Suricata alert"
        return 1, timestamp, record
    end

    if event_type == "flow" then
        local src = as_string(record.src_ip)
        local dst = as_string(record.dest_ip)
        local src_port = as_string(record.src_port)
        local dst_port = as_string(record.dest_port)
        local proto = as_string(record.proto)
        local flow = record.flow
        if type(flow) ~= "table" then
            flow = {}
        end
        record.EventData = {
            SourceIp = src,
            DestinationIp = dst,
            SourcePort = src_port,
            DestinationPort = dst_port,
            Protocol = proto,
            FlowState = as_string(flow.state),
            FlowReason = as_string(flow.reason),
            EventType = event_type,
        }
        record.source_type = "suricata_flow"
        return 1, timestamp, record
    end

    return 1, timestamp, record
end
