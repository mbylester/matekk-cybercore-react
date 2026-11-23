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

function normalize_dns(_tag, timestamp, record)
    local dns = record.dns
    local source_ip = record.src_ip
    if type(dns) == "table" and type(source_ip) == "string" then
        local name = query_name(dns)
        if name then
            record.EventData = {
                SourceIp = source_ip,
                DNSQuery = name,
            }
        end
    end

    return 1, timestamp, record
end
