// Mock data layer — stands in for the real stores until they're wired up:
//   alerts/cases      -> PostgreSQL (source of truth) + OpenSearch (search/correlation)
//   live feed          -> Redis pub/sub -> SSE/WebSocket fan-out to clients
//   attachments/exports -> S3 / MinIO
// Every function below is the seam where a real query would replace the array lookup.

export const stats = {
  casesOpen: 12,
  casesTotal: 48,
  alertsAssigned: 8,
  tasksOpen: 3,
  mttdMinutes: 14,
  mttrMinutes: 52,
  threatLevel: 64
};

export const alerts = [
  { id: "1159", title: "UNKNOWN: 172.16.22.8 -> N/A", classification: "Unknown", attacker: "172.16.22.8", target: "N/A", severity: "medium", status: "new", source: "Splunk", time: "2026-10-15T08:00:17Z" },
  { id: "1158", title: "WEB APPLICATION ATTACK: 172.16.22.8 -> 172.16.20.4", classification: "Web Application Attack", attacker: "172.16.22.8", target: "172.16.20.4", severity: "critical", status: "new", source: "Splunk", time: "2026-10-15T08:00:09Z" },
  { id: "1157", title: "UNKNOWN: 172.16.22.8 -> N/A", classification: "Unknown", attacker: "172.16.22.8", target: "N/A", severity: "medium", status: "new", source: "Splunk", time: "2026-10-15T07:55:16Z" },
  { id: "1143", title: "BRUTE FORCE: 185.234.219.47 -> SRVDC-01", classification: "Credential Access", attacker: "185.234.219.47", target: "SRVDC-01", severity: "critical", status: "investigating", source: "Splunk", time: "2026-10-14T02:14:03Z" },
  { id: "1140", title: "C2 BEACON: 10.0.1.45 -> 203.0.113.99", classification: "Command & Control", attacker: "10.0.1.45", target: "203.0.113.99:443", severity: "critical", status: "investigating", source: "Splunk", time: "2026-10-14T02:10:44Z" },
  { id: "1098", title: "SMB FAN-OUT: jsmith -> 8 hosts", classification: "Lateral Movement", attacker: "jsmith", target: "8 hosts", severity: "high", status: "closed", source: "Splunk", time: "2026-10-12T02:18:05Z" },
  { id: "1091", title: "SNMP ENUMERATION: 172.16.22.6", classification: "Reconnaissance", attacker: "172.16.22.6", target: "172.16.20.3", severity: "low", status: "closed", source: "Splunk", time: "2026-10-09T13:45:14Z" },
  { id: "1082", title: "WEB VULN SCAN: 172.16.22.10", classification: "Reconnaissance", attacker: "172.16.22.10", target: "172.16.20.3:8000", severity: "low", status: "closed", source: "Splunk", time: "2026-10-08T11:00:51Z" }
];

export const cases = [
  { id: "C-048", title: "Suspected credential compromise - jsmith", owner: "Tier 2 Analyst", status: "open", severity: "critical", opened: "2026-10-14" },
  { id: "C-047", title: "C2 beaconing to 203.0.113.99", owner: "Incident Responder", status: "open", severity: "critical", opened: "2026-10-14" },
  { id: "C-046", title: "Web application probing - 172.16.22.8", owner: "Tier 1 Analyst", status: "open", severity: "medium", opened: "2026-10-15" },
  { id: "C-045", title: "SNMP enumeration sweep", owner: "Threat Hunter", status: "closed", severity: "low", opened: "2026-10-09" }
];

export const weeklyVolume = [
  { day: "Fri", count: 18 },
  { day: "Sat", count: 9 },
  { day: "Sun", count: 6 },
  { day: "Mon", count: 24 },
  { day: "Tue", count: 31 },
  { day: "Wed", count: 15 },
  { day: "Thu", count: 22 }
];

export const csfFunctions = [
  { key: "govern", name: "Govern", color: "#A78BFA", desc: "Establish and monitor the organization's cybersecurity risk management strategy, expectations, and policy.", items: ["Risk management strategy", "Roles & responsibilities", "Policy", "Oversight"] },
  { key: "identify", name: "Identify", color: "#38D6E8", desc: "Understand the organization's assets, risks, and current security posture.", items: ["Asset inventory", "Risk assessment", "Improvement planning"] },
  { key: "protect", name: "Protect", color: "#818CF8", desc: "Implement safeguards to manage cybersecurity risk and limit or contain impact.", items: ["Access control", "Awareness & training", "Data security", "Platform hardening"] },
  { key: "detect", name: "Detect", color: "#3EE0A8", desc: "Find and analyze possible cybersecurity attacks and compromises — this is where SIEM lives.", items: ["Continuous monitoring", "Adverse event analysis", "SIEM correlation (Splunk)"] },
  { key: "respond", name: "Respond", color: "#FFB648", desc: "Take action on a detected incident — this is where SOAR lives.", items: ["Incident management", "Playbook automation (Shuffle)", "Communications", "Mitigation"] },
  { key: "recover", name: "Recover", color: "#FF5C7A", desc: "Restore assets and operations affected by an incident.", items: ["Recovery planning", "Case closure (IRIS)", "Lessons learned"] }
];

export const networkNodes = [
  { id: "n1", x: 18, y: 28, label: "External", kind: "hostile" },
  { id: "n2", x: 15, y: 70, label: "External", kind: "hostile" },
  { id: "n3", x: 50, y: 50, label: "MATEKK Gateway", kind: "core" },
  { id: "n4", x: 78, y: 22, label: "Splunk", kind: "safe" },
  { id: "n5", x: 82, y: 50, label: "SOAR", kind: "safe" },
  { id: "n6", x: 78, y: 78, label: "IRIS", kind: "safe" },
  { id: "n7", x: 50, y: 12, label: "Endpoint Fleet", kind: "safe" }
];

export const networkLinks = [
  ["n1", "n3"], ["n2", "n3"], ["n3", "n4"], ["n3", "n5"], ["n3", "n6"], ["n3", "n7"]
];

// Lines emitted over the SSE live-feed stream. In production this is what a
// Redis subscriber would receive from a `threat-feed` channel and relay to clients.
export const feedLines = [
  { tag: "splunk", text: "4625 EventCode x3 burst from 185.234.219.47 -> jsmith", level: "" },
  { tag: "soar", text: "Playbook 'Credential Compromise Response' triggered", level: "" },
  { tag: "siem", text: "SMB fan-out detected — src 10.0.1.12 -> 8 hosts on :445", level: "warn" },
  { tag: "iris", text: "Case C-047 updated by Incident Responder", level: "" },
  { tag: "net", text: "C2 beacon interval confirmed — 203.0.113.99:443 every ~30s", level: "crit" },
  { tag: "soar", text: "VirusTotal enrichment complete — 42/71 engines flagged", level: "crit" },
  { tag: "splunk", text: "Correlation search 'Attacks Against My Host' — 2,084 events scanned", level: "" },
  { tag: "iam", text: "Service account svc-backup used outside business hours", level: "warn" },
  { tag: "soar", text: "Auto-block pushed to firewall for 172.16.22.8", level: "" },
  { tag: "net", text: "DNS query to cdn-sync-update.example resolved — flagged domain", level: "warn" }
];

export function badgeColor(sev) {
  return { low: "default", medium: "warning", high: "error", critical: "error", new: "info", investigating: "warning", closed: "success", open: "info" }[sev] || "default";
}

// ---- v0.4 additions: MITRE ATT&CK, threat intel (IOCs), EDR assets, SOAR playbooks, analysts ----
const T = (id, name, count) => ({ id, name, count });
export const mitre = [
  { tactic: "Reconnaissance", techniques: [T("T1595", "Active Scanning", 9), T("T1590", "Gather Network Info", 3)] },
  { tactic: "Initial Access", techniques: [T("T1190", "Exploit Public-Facing App", 7), T("T1566", "Phishing", 4), T("T1078", "Valid Accounts", 5)] },
  { tactic: "Execution", techniques: [T("T1059", "Command & Scripting", 6), T("T1204", "User Execution", 2)] },
  { tactic: "Persistence", techniques: [T("T1053", "Scheduled Task", 3), T("T1136", "Create Account", 1)] },
  { tactic: "Privilege Esc.", techniques: [T("T1068", "Exploitation for PrivEsc", 2), T("T1548", "Abuse Elevation Ctrl", 1)] },
  { tactic: "Defense Evasion", techniques: [T("T1070", "Indicator Removal", 2), T("T1027", "Obfuscated Files", 4)] },
  { tactic: "Credential Access", techniques: [T("T1110", "Brute Force", 12), T("T1003", "OS Credential Dumping", 3)] },
  { tactic: "Discovery", techniques: [T("T1046", "Network Service Scan", 8), T("T1018", "Remote System Discovery", 2)] },
  { tactic: "Lateral Movement", techniques: [T("T1021", "Remote Services (SMB)", 6), T("T1550", "Use Alt. Auth Material", 1)] },
  { tactic: "Command & Control", techniques: [T("T1071", "Application Layer Proto", 7), T("T1573", "Encrypted Channel", 3)] },
  { tactic: "Exfiltration", techniques: [T("T1041", "Exfil Over C2", 2), T("T1567", "Exfil to Web Service", 1)] },
  { tactic: "Impact", techniques: [T("T1486", "Data Encrypted for Impact", 1), T("T1498", "Network DoS", 2)] }
];

export const iocs = [
  { id: 1, type: "IP", value: "185.234.219.47", score: 94, source: "AbuseIPDB", tags: ["brute-force", "ssh"], firstSeen: "2026-10-12", verdict: "malicious" },
  { id: 2, type: "IP", value: "203.0.113.99", score: 88, source: "VirusTotal", tags: ["c2", "cobalt-strike"], firstSeen: "2026-10-13", verdict: "malicious" },
  { id: 3, type: "Domain", value: "cdn-sync-update.example", score: 81, source: "OTX", tags: ["dga", "c2"], firstSeen: "2026-10-14", verdict: "malicious" },
  { id: 4, type: "Hash", value: "9f86d081884c7d659a2feaa0c55ad015", score: 97, source: "VirusTotal", tags: ["ransomware", "loader"], firstSeen: "2026-10-09", verdict: "malicious" },
  { id: 5, type: "URL", value: "hxxp://login-m1crosoft.example/auth", score: 76, source: "PhishTank", tags: ["phishing"], firstSeen: "2026-10-15", verdict: "suspicious" },
  { id: 6, type: "IP", value: "198.51.100.23", score: 52, source: "GreyNoise", tags: ["scanner"], firstSeen: "2026-10-11", verdict: "suspicious" },
  { id: 7, type: "Domain", value: "update-check.example", score: 34, source: "OTX", tags: ["newly-registered"], firstSeen: "2026-10-15", verdict: "suspicious" },
  { id: 8, type: "Hash", value: "e3b0c44298fc1c149afbf4c8996fb924", score: 12, source: "VirusTotal", tags: ["clean"], firstSeen: "2026-09-30", verdict: "benign" },
  { id: 9, type: "IP", value: "172.16.22.8", score: 28, source: "Internal", tags: ["internal-scanner"], firstSeen: "2026-10-15", verdict: "suspicious" },
  { id: 10, type: "URL", value: "hxxp://files-share.example/inv.zip", score: 91, source: "URLhaus", tags: ["malware-dropper"], firstSeen: "2026-10-14", verdict: "malicious" }
];

export const assets = [
  { id: "A-001", hostname: "SRVDC-01", ip: "172.16.20.3", os: "Windows Server 2022", owner: "IT Infra", agent: "CrowdStrike", status: "online", risk: 78, alerts: 3, lastSeen: "2026-10-16T09:12" },
  { id: "A-002", hostname: "WEB-APP-04", ip: "172.16.20.4", os: "Ubuntu 22.04", owner: "AppSec", agent: "Wazuh", status: "online", risk: 91, alerts: 4, lastSeen: "2026-10-16T09:14" },
  { id: "A-003", hostname: "WKS-JSMITH", ip: "10.0.1.45", os: "Windows 11", owner: "J. Smith", agent: "CrowdStrike", status: "isolated", risk: 96, alerts: 5, lastSeen: "2026-10-16T08:40" },
  { id: "A-004", hostname: "WKS-MCRUZ", ip: "10.0.1.12", os: "Windows 11", owner: "M. Cruz", agent: "CrowdStrike", status: "online", risk: 44, alerts: 1, lastSeen: "2026-10-16T09:10" },
  { id: "A-005", hostname: "DB-PROD-02", ip: "172.16.21.9", os: "RHEL 9", owner: "DBA", agent: "Wazuh", status: "online", risk: 35, alerts: 0, lastSeen: "2026-10-16T09:13" },
  { id: "A-006", hostname: "VPN-GW-01", ip: "172.16.19.1", os: "FortiOS 7.4", owner: "NetOps", agent: "Syslog", status: "online", risk: 58, alerts: 2, lastSeen: "2026-10-16T09:14" },
  { id: "A-007", hostname: "MAC-DESIGN-03", ip: "10.0.3.22", os: "macOS 14", owner: "Design", agent: "Wazuh", status: "offline", risk: 21, alerts: 0, lastSeen: "2026-10-15T17:02" },
  { id: "A-008", hostname: "FS-HR-01", ip: "172.16.21.15", os: "Windows Server 2019", owner: "HR IT", agent: "CrowdStrike", status: "online", risk: 63, alerts: 2, lastSeen: "2026-10-16T09:11" }
];

export const playbooks = [
  { id: "PB-01", name: "Credential Compromise Response", trigger: "Brute force + successful login", steps: ["Enrich IP (AbuseIPDB)", "Disable account", "Force MFA reset", "Open IRIS case"], runs: 41, successRate: 96, avgSeconds: 38, lastRun: "2026-10-16T08:55", enabled: true },
  { id: "PB-02", name: "C2 Beacon Containment", trigger: "Periodic outbound beacon", steps: ["VirusTotal lookup", "Isolate host (EDR)", "Block IP at firewall", "Notify IR on-call"], runs: 18, successRate: 89, avgSeconds: 64, lastRun: "2026-10-16T07:20", enabled: true },
  { id: "PB-03", name: "Phishing Triage", trigger: "User-reported email", steps: ["Detonate attachment", "Extract URLs/IOCs", "Purge from mailboxes", "Notify reporter"], runs: 77, successRate: 93, avgSeconds: 52, lastRun: "2026-10-16T09:01", enabled: true },
  { id: "PB-04", name: "Lateral Movement (SMB Fan-out)", trigger: "SMB to >5 hosts / 5 min", steps: ["Identify source host", "Snapshot memory", "Isolate host", "Escalate to Tier 2"], runs: 9, successRate: 100, avgSeconds: 47, lastRun: "2026-10-15T22:10", enabled: true },
  { id: "PB-05", name: "Vuln Scan Noise Suppression", trigger: "Known scanner IP", steps: ["Match scanner allow-list", "Auto-close alert", "Log suppression"], runs: 203, successRate: 99, avgSeconds: 4, lastRun: "2026-10-16T09:14", enabled: false }
];

export const analysts = [
  { name: "A. Reyes", role: "Tier 1", open: 6, resolved: 31, sla: 97 },
  { name: "K. Tan", role: "Tier 1", open: 4, resolved: 27, sla: 94 },
  { name: "L. Santos", role: "Tier 2", open: 5, resolved: 18, sla: 91 },
  { name: "D. Lim", role: "Incident Responder", open: 3, resolved: 9, sla: 88 }
];

// ---- v0.6: simulated geo-IP origins + integrations ----
export const geoTarget = { name: "Manila HQ", lat: 14.6, lon: 121.0 };
const G = (id, country, city, lat, lon, count, topIp, type, severity) => ({ id, country, city, lat, lon, count, topIp, type, severity });
export const geo = [
  G("g1", "Russia", "Moscow", 55.8, 37.6, 412, "185.234.219.47", "Brute Force", "critical"),
  G("g2", "China", "Shanghai", 31.2, 121.5, 368, "198.51.100.23", "Port Scan", "medium"),
  G("g3", "United States", "Ashburn", 39.0, -77.5, 244, "203.0.113.99", "C2 Beacon", "critical"),
  G("g4", "Brazil", "Sao Paulo", -23.5, -46.6, 131, "192.0.2.77", "Web Attack", "medium"),
  G("g5", "Germany", "Frankfurt", 50.1, 8.7, 118, "192.0.2.14", "Phishing Infra", "medium"),
  G("g6", "India", "Mumbai", 19.1, 72.9, 97, "198.51.100.81", "Credential Stuffing", "medium"),
  G("g7", "Nigeria", "Lagos", 6.5, 3.4, 64, "192.0.2.201", "Phishing Infra", "low"),
  G("g8", "Netherlands", "Amsterdam", 52.4, 4.9, 156, "203.0.113.45", "Malware Hosting", "critical"),
  G("g9", "Vietnam", "Hanoi", 21.0, 105.8, 73, "198.51.100.9", "Port Scan", "low"),
  G("g10", "South Africa", "Johannesburg", -26.2, 28.0, 41, "192.0.2.150", "Brute Force", "low"),
  G("g11", "Australia", "Sydney", -33.9, 151.2, 38, "203.0.113.200", "Web Attack", "low"),
  G("g12", "Ukraine", "Kyiv", 50.4, 30.5, 89, "192.0.2.66", "Botnet", "medium")
];

export const integrations = [
  { id: "splunk", name: "Splunk Enterprise", category: "SIEM", status: "connected", latencyMs: 42, lastSync: "2026-10-16T09:14:00Z", eventsPerDay: 184200, version: "9.3.1", enabled: true },
  { id: "iris", name: "DFIR-IRIS", category: "Case Management", status: "connected", latencyMs: 58, lastSync: "2026-10-16T09:13:20Z", eventsPerDay: 640, version: "2.4.7", enabled: true },
  { id: "shuffle", name: "Shuffle SOAR", category: "Automation", status: "connected", latencyMs: 71, lastSync: "2026-10-16T09:14:10Z", eventsPerDay: 2210, version: "1.4.0", enabled: true },
  { id: "crowdstrike", name: "CrowdStrike Falcon", category: "EDR", status: "connected", latencyMs: 96, lastSync: "2026-10-16T09:12:40Z", eventsPerDay: 52300, version: "7.18", enabled: true },
  { id: "wazuh", name: "Wazuh", category: "HIDS", status: "degraded", latencyMs: 410, lastSync: "2026-10-16T08:58:00Z", eventsPerDay: 31800, version: "4.9.0", enabled: true },
  { id: "virustotal", name: "VirusTotal", category: "Threat Intel", status: "connected", latencyMs: 180, lastSync: "2026-10-16T09:10:00Z", eventsPerDay: 930, version: "API v3", enabled: true },
  { id: "abuseipdb", name: "AbuseIPDB", category: "Threat Intel", status: "connected", latencyMs: 133, lastSync: "2026-10-16T09:11:00Z", eventsPerDay: 770, version: "API v2", enabled: true },
  { id: "otx", name: "AlienVault OTX", category: "Threat Intel", status: "disconnected", latencyMs: 0, lastSync: "2026-10-15T21:30:00Z", eventsPerDay: 0, version: "API v1", enabled: false }
];
