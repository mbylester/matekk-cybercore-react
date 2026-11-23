p = "app/rules/rule.py"
s = open(p).read()
idx = s.rfind("}")
assert idx != -1
entry = '''    "port_scan": dict(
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
'''
s = s[:idx] + entry + s[idx:]
open(p, "w").write(s)
print("done")
