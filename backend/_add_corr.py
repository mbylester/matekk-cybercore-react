p = "app/rules/rule.py"
s = open(p).read()
old = '''    ),
}
'''
new = '''    ),
    "port_scan": dict(
        id=1300,
        level=8,
        count=20,
        window=60,
        desc="Possible port scan: many destination ports from one source",
        source="firewall", platform=None,
        logsource={"product": "generic", "service": "firewall", "category": "network_connection"},
        required_fields=["src_ip", "dst_port"],
        mitre={"id": "T1046", "name": "Network Service Discovery"},
    ),
}
'''
assert s.count(old) == 1, s.count(old)
s = s.replace(old, new, 1)
open(p, "w").write(s)
print("done")
