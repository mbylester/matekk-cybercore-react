import { useEffect, useMemo, useRef, useState } from "react";
import {
  Alert, Box, Button, Checkbox, Chip, Drawer, FormControl, FormControlLabel, Grid,
  IconButton, InputLabel, MenuItem, Paper, Select, Stack, TextField, Tooltip, Typography
} from "@mui/material";
import PlayArrowIcon from "@mui/icons-material/PlayArrowRounded";
import PauseIcon from "@mui/icons-material/PauseRounded";
import ExpandMoreIcon from "@mui/icons-material/ExpandMoreRounded";
import CloseIcon from "@mui/icons-material/CloseRounded";
import SecurityIcon from "@mui/icons-material/SecurityOutlined";
import RadarIcon from "@mui/icons-material/RadarOutlined";
import PublicIcon from "@mui/icons-material/PublicOutlined";
import SensorsIcon from "@mui/icons-material/SensorsOutlined";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import { api } from "../api/client.js";
import { colors } from "../theme.js";
import { useLiveConnection } from "../context/LiveContext.jsx";

const TECHNIQUES = [
  { id: "T1595", name: "Active Scanning", visibility: "OBSERVABLE", description: "Adversaries probe victim infrastructure to discover exposed services, vulnerabilities, and web content.", subs: [["T1595.001", "Scanning IP Blocks"], ["T1595.002", "Vulnerability Scanning"], ["T1595.003", "Wordlist Scanning"]], sources: ["Firewall", "Web server", "WAF"], mitigations: ["Rate-limit connection attempts and web requests.", "Use a WAF, IDS/IPS, and network segmentation.", "Expose only necessary services and monitor scan patterns."] },
  { id: "T1592", name: "Gather Victim Host Information", visibility: "PARTIAL", description: "Adversaries collect details about victim hosts, hardware, software, firmware, and client configurations.", subs: [["T1592.001", "Hardware"], ["T1592.002", "Software"], ["T1592.003", "Firmware"], ["T1592.004", "Client Configurations"]], sources: ["Web server", "Endpoint inventory", "Asset management"], mitigations: ["Minimize software and version banners.", "Limit public host metadata and keep asset inventories current.", "Review externally accessible diagnostic and status endpoints."] },
  { id: "T1589", name: "Gather Victim Identity Information", visibility: "PARTIAL", description: "Adversaries gather credentials, email addresses, and employee names to identify and target people in the organization.", subs: [["T1589.001", "Credentials"], ["T1589.002", "Email Addresses"], ["T1589.003", "Employee Names"]], sources: ["Email gateway", "Identity provider", "Web server"], mitigations: ["Use MFA and breached-credential monitoring.", "Reduce unnecessary publication of staff directories and email addresses.", "Apply strong authentication throttling and alert on suspicious failures."] },
  { id: "T1590", name: "Gather Victim Network Information", visibility: "PARTIAL", description: "Adversaries collect externally available information about victim domains, network topology, IP space, and security appliances.", subs: [["T1590.001", "Domain Properties"], ["T1590.002", "DNS"], ["T1590.003", "Network Trust Dependencies"], ["T1590.004", "Network Topology"], ["T1590.005", "IP Addresses"], ["T1590.006", "Network Security Appliances"]], subTechniqueDetails: { "T1590.002": { visibility: "NOT OBSERVABLE", description: "Pre-attack DNS research uses externally available or passive DNS information about the victim. Internal resolver query volume is not evidence that an adversary performed this research.", sources: ["Public DNS", "Passive DNS", "External exposure review"], reviewChecks: ["Review public DNS records for internal naming conventions and unintended disclosures.", "Assess passive-DNS exposure with an authorized external intelligence provider."], mitigations: ["Restrict zone transfers and remove stale or unnecessary public DNS records.", "Avoid publishing internal hostnames or infrastructure details."] } }, sources: ["Public DNS", "Firewall", "Network management"], mitigations: ["Restrict zone transfers and review public DNS records.", "Avoid publishing internal naming conventions or topology.", "Harden and patch internet-facing network appliances."] },
  { id: "T1591", name: "Gather Victim Org Information", visibility: "PARTIAL", description: "Adversaries research an organization's locations, business relationships, tempo, and personnel roles.", subs: [["T1591.001", "Determine Physical Locations"], ["T1591.002", "Business Relationships"], ["T1591.003", "Identify Business Tempo"], ["T1591.004", "Identify Roles"]], sources: ["Web server", "Email gateway", "Identity provider"], mitigations: ["Review public organization and staff information.", "Train employees to verify unusual requests and relationships.", "Use a consistent process for reporting targeted social engineering."] },
  { id: "T1598", name: "Phishing for Information", visibility: "OBSERVABLE", description: "Adversaries send phishing messages to elicit sensitive information, often through credential-harvesting links or attachments.", subs: [["T1598.001", "Spearphishing Service"], ["T1598.002", "Spearphishing Attachment"], ["T1598.003", "Spearphishing Link"], ["T1598.004", "Spearphishing Voice"]], sources: ["Email gateway", "DNS", "Web proxy"], mitigations: ["Filter and detonate suspicious messages and attachments.", "Block known credential-harvesting URLs and report suspected phishing.", "Use phishing-resistant MFA and security-awareness training."] },
  { id: "T1682", name: "Query Public AI Services", visibility: "NOT OBSERVABLE", description: "Adversaries query public AI services to collect information relevant to a victim.", subs: [], sources: [], reviewChecks: ["Review prompts and public AI outputs for exposed organization-specific information.", "Set policy for sensitive information submitted to public AI services."], mitigations: ["Review what sensitive information is publicly available.", "Establish policies for public disclosure of internal data.", "Monitor for exposure of proprietary material in public sources."] },
  { id: "T1597", name: "Search Closed Sources", visibility: "NOT OBSERVABLE", description: "Adversaries use paid or otherwise restricted information sources to collect victim data.", subs: [["T1597.001", "Threat Intel Vendors"], ["T1597.002", "Purchase Technical Data"]], sources: [], reviewChecks: ["Review authorized commercial threat-intelligence and breach-data exposure results.", "Track remediation for exposed credentials, assets, and technical data."], mitigations: ["Assess the organization's exposure in commercial data sources.", "Use threat-intelligence services to identify exposed credentials and assets.", "Prioritize remediation of data that could be purchased or accessed privately."] },
  { id: "T1596", name: "Search Open Technical Databases", visibility: "NOT OBSERVABLE", description: "Adversaries search technical databases such as DNS, WHOIS, certificate, CDN, or scan databases.", subs: [["T1596.001", "DNS / Passive DNS"], ["T1596.002", "WHOIS"], ["T1596.003", "Digital Certificates"], ["T1596.004", "CDNs"], ["T1596.005", "Scan Databases"]], sources: [], reviewChecks: ["Audit public DNS, passive-DNS, WHOIS, and certificate-transparency records.", "Review CDN and internet-scan database entries for stale or sensitive exposure."], mitigations: ["Audit public DNS, WHOIS, certificate transparency, and scan-database exposure.", "Remove stale records and avoid disclosing internal hostnames.", "Treat public database searches as external exposure, not victim-side detections."] },
  { id: "T1593", name: "Search Open Websites/Domains", visibility: "NOT OBSERVABLE", description: "Adversaries search public websites and domains, social media, search engines, and code repositories.", subs: [["T1593.001", "Social Media"], ["T1593.002", "Search Engines"], ["T1593.003", "Code Repositories"]], sources: [], reviewChecks: ["Scan organization-owned public repositories for secrets and internal references.", "Review public websites, search results, and social profiles for sensitive operational details."], mitigations: ["Review public repositories and remove secrets immediately.", "Use a recurring external exposure and brand review.", "Limit sensitive operational details in public profiles and pages."] },
  { id: "T1681", name: "Search Threat Vendor Data", visibility: "NOT OBSERVABLE", description: "Adversaries search data maintained by threat-intelligence vendors.", subs: [], sources: [], reviewChecks: ["Ask threat-intelligence providers to review organization-related exposure in vendor datasets.", "Track disclosed indicators and associated asset remediation."], mitigations: ["Review external threat-intelligence exposure with trusted providers.", "Track exposed indicators and prioritize associated asset remediation.", "Do not interpret the absence of victim logs as absence of reconnaissance."] },
  { id: "T1594", name: "Search Victim-Owned Websites", visibility: "OBSERVABLE", description: "Adversaries search victim-owned websites for useful information, often by crawling pages or enumerating paths.", subs: [], sources: ["Web server", "WAF", "CDN"], mitigations: ["Review robots.txt and public page content for sensitive disclosures.", "Rate-limit automated crawling and monitor unusual path enumeration.", "Remove exposed backups, source control directories, and administrative pages."] }
];

const INITIAL_THRESHOLDS = { distinctIps: 8, distinctPorts: 4, notFound: 8, crawlPaths: 7, phishingScore: 2, hostInfoPages: 3, identityPages: 3, orgInfoPages: 3 };
const MAX_EVENTS = 5000;
const MAX_EXTERNAL_OBSERVATIONS = 1000;
const SCANNER_UA = /nmap|masscan|nessus|acunetix|nikto|sqlmap|zgrab|openvas|burp/i;
const AUTOMATION_UA = /nmap|masscan|nessus|acunetix|nikto|sqlmap|zgrab|openvas|burp|gobuster|dirbuster|ffuf|feroxbuster|crawler|spider|bot/i;
const PROBE_PATH = /\/(robots\.txt|\.git|admin|wp-login\.php|\.env|server-status)(\/|$)/i;
const PATHS = ["/", "/about", "/contact", "/team", "/careers", "/products", "/support", "/login", "/api", "/robots.txt", "/.git/config", "/admin"];
const HOST_INFO_PATHS = ["/server-info", "/version", "/phpinfo.php", "/api/v1/info"];
const IDENTITY_PATHS = ["/team", "/staff", "/employees", "/contact"];
const ORG_INFO_PATHS = ["/locations", "/partners", "/about", "/leadership"];
const UA = ["Mozilla/5.0 (compatible; Nmap Scripting Engine)", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/123.0.0.0 Safari/537.36", "zgrab/0.x", "Nikto/2.5.0", "Mozilla/5.0 (compatible; AcmeBot/1.0)"];
const LIVE_SOURCE_LABELS = {
  firewall: "firewall",
  web_server: "webserver",
  dns: "dns",
  email: "email",
  suricata: "suricata",
  suricata_alert: "suricata",
  suricata_flow: "suricata",
  zeek: "zeek"
};

function normalizedPath(value) {
  if (typeof value !== "string" || !value) return "";
  try {
    return new URL(value, "http://localhost").pathname.toLowerCase();
  } catch {
    return value.split("?")[0].toLowerCase();
  }
}

function makeEvent(now, sourceIp, logSource, techniqueId, overrides = {}) {
  return {
    timestamp: new Date(now).toISOString(),
    source_ip: sourceIp,
    dest_ip: "203.0.113.10",
    dest_port: logSource === "dns" ? 53 : logSource === "email" ? 25 : 443,
    log_source: logSource,
    user_agent: "Mozilla/5.0",
    url_path: "/",
    status_code: 200,
    technique_id: techniqueId,
    confidence: 0.62,
    severity: "low",
    ...overrides
  };
}

function createSimulatorSource() {
  let step = 0;
  const badSources = ["198.51.100.24", "198.51.100.77", "192.0.2.45"];
  return {
    start(append, intervalMs) {
      const timer = window.setInterval(() => {
        const now = Date.now();
        const cycle = step++;
        const source = badSources[cycle % badSources.length];
        const batch = [];
        if (cycle % 12 === 0) {
          for (let i = 0; i < 3; i++) batch.push(makeEvent(now + i, source, "firewall", "T1595.001", {
            dest_ip: `198.51.100.${(cycle * 3 + i) % 240 + 1}`, dest_port: [22, 80, 443, 445, 3389][i], severity: "medium", confidence: 0.7
          }));
        } else if (cycle % 12 === 1 || cycle % 12 === 2) {
          for (let i = 0; i < 3; i++) batch.push(makeEvent(now + i, source, "webserver", "T1595.003", {
            url_path: PATHS[(cycle * 3 + i) % PATHS.length], status_code: 404, user_agent: "Mozilla/5.0 (compatible; DirBuster/1.0)", severity: "medium", confidence: 0.82
          }));
        } else if (cycle % 12 === 3) {
          batch.push(makeEvent(now, source, "webserver", "T1595.002", {
            url_path: "/.env", status_code: 403, user_agent: UA[cycle % UA.length], severity: "high", confidence: 0.91
          }));
        } else if (cycle % 12 === 5) {
          for (let i = 0; i < 3; i++) batch.push(makeEvent(now + i, source, "webserver", "T1594", {
            url_path: PATHS[(cycle + i) % PATHS.length], status_code: i === 1 ? 404 : 200, severity: "low", confidence: 0.66
          }));
        } else if (cycle % 12 === 6) {
          for (let i = 0; i < 2; i++) batch.push(makeEvent(now + i, "192.0.2.91", "email", "T1598.003", {
            source_ip: "192.0.2.91", dest_ip: "203.0.113.25", dest_port: 25, url_path: `https://login-example.invalid/verify?message=${i + 1}`, user_agent: "MailGateway/1.0",
            status_code: 0, severity: "high", confidence: 0.94
          }));
        } else if (cycle % 12 === 7) {
          HOST_INFO_PATHS.forEach((url_path, index) => batch.push(makeEvent(now + index, source, "webserver", "T1592.002", {
            url_path, status_code: 200, severity: "low", confidence: 0.48
          })));
        } else if (cycle % 12 === 8) {
          IDENTITY_PATHS.forEach((url_path, index) => batch.push(makeEvent(now + index, source, "webserver", index === 3 ? "T1589.002" : "T1589.003", {
            url_path, status_code: 200, severity: "low", confidence: 0.5
          })));
        } else if (cycle % 12 === 9) {
          ORG_INFO_PATHS.forEach((url_path, index) => batch.push(makeEvent(now + index, source, "webserver", index === 0 ? "T1591.001" : "T1591.002", {
            url_path, status_code: 200, severity: "low", confidence: 0.46
          })));
        } else {
          batch.push(makeEvent(now, `10.20.1.${cycle % 200 + 1}`, cycle % 2 ? "webserver" : "dns", "", {
            url_path: cycle % 2 ? "/" : "www.example.org", user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", severity: "low", confidence: 0.1
          }));
        }
        append(batch);
      }, intervalMs);
      return () => window.clearInterval(timer);
    }
  };
}

function createLiveTelemetryAdapter(cursorRef) {
  return {
    start(append, intervalMs, setStatus, setError) {
      let active = true;
      let polling = false;
      const poll = async () => {
        if (!active || polling) return;
        polling = true;
        try {
          const records = await api.reconTelemetry(cursorRef.current);
          if (!Array.isArray(records)) throw new Error("Reconnaissance telemetry response was not a list.");
          const batch = records.slice().sort((left, right) => Number(left.id) - Number(right.id)).map(record => {
            const timestampValue = typeof record.timestamp === "number" ? record.timestamp * 1000 : Date.parse(record.timestamp);
            const parsedPort = Number(record.dest_port);
            const port = Number.isInteger(parsedPort) && parsedPort > 0 && parsedPort <= 65535 ? parsedPort : null;
            const urlPath = [record.url, record.query, record.alert_signature]
              .find(value => typeof value === "string" && value.trim()) || "";
            if (!Number.isFinite(timestampValue) || !(record.source_ip || record.dest_ip || port || urlPath || record.action)) return null;
            const blocked = /block|drop|deny/i.test(record.action || "");
            const severityValue = String(record.severity || "").toLowerCase();
            const severity = ["critical", "high", "error", "fatal", "1"].includes(severityValue)
              ? "high"
              : ["warning", "medium", "2"].includes(severityValue)
                ? "medium"
                : severityValue === "3"
                  ? "low"
                  : blocked ? "medium" : "low";
            return {
              id: `${record.source_type || "telemetry"}-${record.id}`,
              timestamp: new Date(timestampValue).toISOString(),
              source_ip: record.source_ip || "",
              dest_ip: record.dest_ip || "",
              dest_port: port,
              log_source: LIVE_SOURCE_LABELS[record.source_type] || record.source_type || "unknown",
              direction: record.direction || "",
              user_agent: record.user_agent || "",
              url_path: urlPath,
              status_code: record.status_code !== null && record.status_code !== undefined && record.status_code !== "" &&
                Number.isInteger(Number(record.status_code)) ? Number(record.status_code) : null,
              technique_id: typeof record.technique_id === "string" ? record.technique_id : "",
              confidence: 0.6,
              severity,
              protocol: record.protocol || "",
              alert_signature: record.alert_signature || "",
              action: record.action || ""
            };
          }).filter(Boolean);
          if (records.length) {
            const ids = records.map(record => Number(record.id)).filter(Number.isFinite);
            if (ids.length) cursorRef.current = Math.max(cursorRef.current ?? 0, ...ids);
          }
          if (batch.length) append(batch);
          setStatus("connected");
          setError("");
        } catch (error) {
          if (active) {
            setStatus("error");
            setError(error instanceof Error ? error.message : String(error));
          }
        } finally {
          polling = false;
        }
      };
      setStatus("connecting");
      void poll();
      const timer = window.setInterval(poll, intervalMs);
      return () => {
        active = false;
        window.clearInterval(timer);
      };
    }
  };
}

function createExternalIntelAdapterStub() {
  return {
    start({ onStatus }) {
      // Replace with an authenticated backend feed; never put provider credentials in this browser client.
      onStatus("not-configured");
      return () => {};
    }
  };
}

function normalizeExternalIntelObservation(observation) {
  if (!observation || typeof observation !== "object" || Array.isArray(observation)) {
    throw new Error("External intelligence observation must be an object.");
  }
  const { id, provider, observed_at, technique_id, subject, summary, reference_url, confidence } = observation;
  if (typeof id !== "string" || !id.trim()) throw new Error("External intelligence observation is missing its id.");
  if (typeof provider !== "string" || !provider.trim()) throw new Error("External intelligence observation is missing its provider.");
  if (typeof observed_at !== "string" || !Number.isFinite(Date.parse(observed_at))) throw new Error("External intelligence observation has an invalid observed_at timestamp.");
  if (typeof technique_id !== "string") throw new Error("External intelligence observation is missing its technique_id.");
  const technique = TECHNIQUES.find(item => {
    const subTechnique = item.subs.find(([subId]) => subId === technique_id);
    const visibility = subTechnique
      ? item.subTechniqueDetails?.[technique_id]?.visibility || item.visibility
      : item.visibility;
    return visibility === "NOT OBSERVABLE" &&
      (item.id === technique_id || Boolean(subTechnique));
  });
  if (!technique) throw new Error("External intelligence observations must map to a NOT OBSERVABLE TA0043 technique.");
  if (typeof summary !== "string" || !summary.trim()) throw new Error("External intelligence observation is missing its summary.");
  if (subject !== undefined && typeof subject !== "string") throw new Error("External intelligence observation subject must be text.");
  if (reference_url !== undefined) {
    let parsedUrl;
    try {
      parsedUrl = new URL(reference_url);
    } catch {
      throw new Error("External intelligence observation reference_url must be a valid HTTP(S) URL.");
    }
    if (!["http:", "https:"].includes(parsedUrl.protocol)) throw new Error("External intelligence observation reference_url must use HTTP(S).");
  }
  if (confidence !== undefined && (!Number.isFinite(confidence) || confidence < 0 || confidence > 1)) {
    throw new Error("External intelligence observation confidence must be between 0 and 1.");
  }
  return {
    id: id.trim(),
    provider: provider.trim(),
    observed_at,
    technique_id,
    subject: subject?.trim() || "",
    summary: summary.trim(),
    reference_url: reference_url || "",
    confidence
  };
}

function detect(events, windowMs, thresholds) {
  const since = Date.now() - windowMs;
  const recent = events.filter(event => Date.parse(event.timestamp) >= since);
  const results = [];
  const bySource = new Map();
  for (const event of recent) {
    if (!event.source_ip) continue;
    if (!bySource.has(event.source_ip)) bySource.set(event.source_ip, []);
    bySource.get(event.source_ip).push(event);
  }
  const add = (techniqueId, sourceIp, evidence, name, confidence, severity) => {
    if (evidence.length) results.push({ technique_id: techniqueId, source_ip: sourceIp, evidence, name, confidence, severity, last_seen: evidence[evidence.length - 1].timestamp });
  };
  for (const [sourceIp, sourceEvents] of bySource) {
    // T1595.001: detect one source probing more than the configured number of distinct destination IPs.
    const scanEvents = sourceEvents.filter(event => event.technique_id === "T1595.001");
    if (new Set(scanEvents.map(event => event.dest_ip)).size > thresholds.distinctIps) add("T1595.001", sourceIp, scanEvents, "Distributed IP-block scan", 0.88, "high");
    const sensorScanEvents = sourceEvents.filter(event =>
      event.log_source === "suricata" && /scan|sweep/i.test(event.alert_signature || "")
    );
    if (sensorScanEvents.length) add("T1595.001", sourceIp, sensorScanEvents, "Sensor-reported network scan", 0.9, "high");

    // T1595.001: detect one source probing many distinct ports on a single destination.
    const portsByDestination = new Map();
    for (const event of sourceEvents.filter(item => item.log_source === "firewall" && item.direction === "RECEIVE" && item.dest_ip && Number.isInteger(item.dest_port))) {
      if (!portsByDestination.has(event.dest_ip)) portsByDestination.set(event.dest_ip, []);
      portsByDestination.get(event.dest_ip).push(event);
    }
    for (const [destination, portEvents] of portsByDestination) {
      if (new Set(portEvents.map(event => event.dest_port)).size > thresholds.distinctPorts) {
        add("T1595.001", sourceIp, portEvents, `Single-target port scan (${destination})`, 0.88, "high");
      }
    }

    // T1595.002: identify known scanner user agents and sensitive service/configuration probes.
    const scannerEvents = sourceEvents.filter(event =>
      (event.technique_id === "T1595.002" || event.log_source === "webserver") &&
      (SCANNER_UA.test(event.user_agent) || PROBE_PATH.test(normalizedPath(event.url_path)))
    );
    if (scannerEvents.length) add("T1595.002", sourceIp, scannerEvents, "Vulnerability scanner / probe", 0.91, "high");

    // T1595.003: detect a wordlist-style burst of missing paths from a single source.
    const notFound = sourceEvents.filter(event =>
      (event.technique_id === "T1595.003" || event.log_source === "webserver") && event.status_code === 404
    );
    if (new Set(notFound.map(event => normalizedPath(event.url_path)).filter(Boolean)).size > thresholds.notFound) {
      add("T1595.003", sourceIp, notFound, "Wordlist 404 burst", 0.84, "medium");
    }

    // T1598: flag inbound mail with credential-harvest URL or attachment indicators.
    const phishing = sourceEvents.filter(event =>
      event.log_source === "email" &&
      ((event.technique_id || "").startsWith("T1598") ||
        /login|verify|password|credential|secure/i.test(event.url_path) ||
        /attachment|macro/i.test(event.user_agent))
    );
    if (phishing.length >= thresholds.phishingScore) add("T1598", sourceIp, phishing, "Credential-harvest phishing indicator", 0.94, "high");

    // T1594: detect automated enumeration of distinct victim-owned website paths.
    const crawl = sourceEvents.filter(event =>
      event.technique_id === "T1594" ||
      (event.log_source === "webserver" && AUTOMATION_UA.test(event.user_agent))
    );
    if (new Set(crawl.map(event => normalizedPath(event.url_path)).filter(Boolean)).size > thresholds.crawlPaths) add("T1594", sourceIp, crawl, "Victim website path enumeration", 0.73, "medium");

    // T1592.002: repeated host software/version endpoint requests are only a partial collection signal.
    const hostInfo = sourceEvents.filter(event =>
      event.technique_id === "T1592.002" ||
      (event.log_source === "webserver" && HOST_INFO_PATHS.includes(normalizedPath(event.url_path)))
    );
    if (new Set(hostInfo.map(event => normalizedPath(event.url_path)).filter(Boolean)).size > thresholds.hostInfoPages) add("T1592.002", sourceIp, hostInfo, "Host software information requests (partial)", 0.56, "low");

    // T1589.002/.003: directory and contact-page requests expose identity-gathering intent only indirectly.
    const identityInfo = sourceEvents.filter(event =>
      (event.technique_id || "").startsWith("T1589.") ||
      (event.log_source === "webserver" && AUTOMATION_UA.test(event.user_agent) && IDENTITY_PATHS.includes(normalizedPath(event.url_path)))
    );
    if (new Set(identityInfo.map(event => normalizedPath(event.url_path)).filter(Boolean)).size > thresholds.identityPages) add("T1589.003", sourceIp, identityInfo, "Employee/contact directory requests (partial)", 0.58, "low");

    // T1591.001/.002: requests for locations and partner pages are indirect organizational research signals.
    const orgInfo = sourceEvents.filter(event =>
      (event.technique_id || "").startsWith("T1591.") ||
      (event.log_source === "webserver" && AUTOMATION_UA.test(event.user_agent) && ORG_INFO_PATHS.includes(normalizedPath(event.url_path)))
    );
    if (new Set(orgInfo.map(event => normalizedPath(event.url_path)).filter(Boolean)).size > thresholds.orgInfoPages) add("T1591.001", sourceIp, orgInfo, "Organization information requests (partial)", 0.52, "low");
  }
  return results;
}

function VisibilityBadge({ value }) {
  const style = value === "OBSERVABLE"
    ? { color: "#34D399", borderColor: "rgba(52,211,153,.35)", bgcolor: "rgba(52,211,153,.1)" }
    : value === "PARTIAL"
      ? { color: "#FBBF24", borderColor: "rgba(251,191,36,.35)", bgcolor: "rgba(251,191,36,.1)" }
      : { color: "#AAB5C4", borderColor: "rgba(170,181,196,.28)", bgcolor: "rgba(170,181,196,.08)" };
  return <Chip size="small" variant="outlined" label={value} sx={{ ...style, height: 22, fontSize: 9, letterSpacing: ".05em", fontWeight: 800 }} />;
}

function Kpi({ icon: Icon, label, value, hint, color }) {
  return <Paper sx={{ p: 2, height: "100%", borderRadius: 2, bgcolor: colors.panel }}>
    <Stack direction="row" justifyContent="space-between" alignItems="flex-start">
      <Box><Typography sx={{ fontSize: 11, letterSpacing: ".06em", color: colors.textFaint, textTransform: "uppercase", fontWeight: 700 }}>{label}</Typography>
        <Typography sx={{ fontSize: 26, lineHeight: 1.25, mt: .5, fontWeight: 800, color: colors.text }}>{value}</Typography>
        <Typography sx={{ fontSize: 11, color: colors.textFaint, mt: .25 }}>{hint}</Typography></Box>
      <Box sx={{ color, p: .8, borderRadius: 1.5, bgcolor: `color-mix(in srgb, ${color} 12%, transparent)` }}><Icon fontSize="small" /></Box>
    </Stack>
  </Paper>;
}

function timeLabel(value) {
  return new Date(value).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export default function Reconnaissance({ onOpenPalette }) {
  const { connected } = useLiveConnection();
  const [mode, setMode] = useState("simulator");
  const liveCursorRef = useRef(null);
  const [liveStatus, setLiveStatus] = useState("disconnected");
  const [liveError, setLiveError] = useState("");
  const [intervalMs, setIntervalMs] = useState(1500);
  const [windowMinutes, setWindowMinutes] = useState(5);
  const [thresholds, setThresholds] = useState(INITIAL_THRESHOLDS);
  const [events, setEvents] = useState([]);
  const [paused, setPaused] = useState(false);
  const [frozenRows, setFrozenRows] = useState([]);
  const [selectedTechnique, setSelectedTechnique] = useState(null);
  const [expanded, setExpanded] = useState({});
  const [severityFilter, setSeverityFilter] = useState("all");
  const [sourceFilter, setSourceFilter] = useState("all");
  const [techniqueFilter, setTechniqueFilter] = useState("all");
  const [timeFilter, setTimeFilter] = useState(5);
  const [actionNotice, setActionNotice] = useState("");
  const [exposureReview, setExposureReview] = useState({});
  const [externalIntelObservations, setExternalIntelObservations] = useState([]);
  const [externalIntelStatus, setExternalIntelStatus] = useState("not-configured");
  const [externalIntelError, setExternalIntelError] = useState("");
  useEffect(() => {
    setEvents([]);
    liveCursorRef.current = null;
  }, [mode]);
  useEffect(() => {
    if (mode === "simulator") {
      setLiveStatus("disconnected");
      setLiveError("");
      return createSimulatorSource().start(batch => {
        setEvents(previous => [...previous, ...batch].slice(-MAX_EVENTS));
      }, intervalMs);
    }
    return createLiveTelemetryAdapter(liveCursorRef).start(batch => {
      setEvents(previous => {
        const existingIds = new Set(previous.map(event => event.id).filter(Boolean));
        return [...previous, ...batch.filter(event => !event.id || !existingIds.has(event.id))].slice(-MAX_EVENTS);
      });
    }, intervalMs, setLiveStatus, setLiveError);
  }, [mode, intervalMs]);
  useEffect(() => {
    const adapter = createExternalIntelAdapterStub();
    return adapter.start({
      onObservation: observation => {
        try {
          const normalized = normalizeExternalIntelObservation(observation);
          setExternalIntelObservations(previous => [normalized, ...previous.filter(item => item.id !== normalized.id)].slice(0, MAX_EXTERNAL_OBSERVATIONS));
          setExternalIntelError("");
        } catch (error) {
          setExternalIntelError(error.message);
        }
      },
      onStatus: setExternalIntelStatus,
      onError: error => setExternalIntelError(error instanceof Error ? error.message : String(error))
    });
  }, []);

  const detections = useMemo(
    () => detect(events, windowMinutes * 60 * 1000, thresholds),
    [events, windowMinutes, thresholds]
  );
  const filterSince = Date.now() - timeFilter * 60 * 1000;
  const filteredDetections = detections.filter(detection => {
    const techMatch = techniqueFilter === "all" || detection.technique_id === techniqueFilter || detection.technique_id.startsWith(`${techniqueFilter}.`);
    const severityMatch = severityFilter === "all" || detection.severity === severityFilter;
    const sourceMatch = sourceFilter === "all" || detection.evidence.some(event => event.log_source === sourceFilter);
    return techMatch && severityMatch && sourceMatch && Date.parse(detection.last_seen) >= filterSince;
  });
  const eventMatchesTechnique = event => {
    if (techniqueFilter === "all" || event.technique_id === techniqueFilter || event.technique_id.startsWith(`${techniqueFilter}.`)) return true;
    return filteredDetections.some(detection =>
      (detection.technique_id === techniqueFilter || detection.technique_id.startsWith(`${techniqueFilter}.`)) &&
      detection.evidence.includes(event)
    );
  };
  const eventMatchesFilters = event =>
    Date.parse(event.timestamp) >= filterSince &&
    (severityFilter === "all" || event.severity === severityFilter) &&
    (sourceFilter === "all" || event.log_source === sourceFilter) &&
    eventMatchesTechnique(event);
  const filteredEvents = events.filter(eventMatchesFilters).slice().reverse();
  const visibleEvents = paused ? frozenRows.filter(eventMatchesFilters).slice().reverse() : filteredEvents;
  const uniqueSources = new Set(filteredDetections.map(item => item.source_ip)).size;
  const triggeredParents = new Set(filteredDetections.map(item => item.technique_id.split(".")[0])).size;
  const eventTotal = events.filter(event => Date.parse(event.timestamp) >= filterSince).length;
  const detectionCountByTechnique = new Map();
  filteredDetections.forEach(item => {
    const parent = item.technique_id.split(".")[0];
    detectionCountByTechnique.set(parent, (detectionCountByTechnique.get(parent) || 0) + 1);
  });
  const topSources = [...filteredDetections.reduce((map, item) => {
    const current = map.get(item.source_ip) || { source_ip: item.source_ip, count: 0, severity: item.severity };
    current.count += 1;
    if (item.severity === "high") current.severity = "high";
    map.set(item.source_ip, current);
    return map;
  }, new Map()).values()].sort((a, b) => b.count - a.count).slice(0, 5);
  const timeline = Array.from({ length: 10 }, (_, index) => {
    const start = Date.now() - (9 - index) * 60_000;
    const end = start + 60_000;
    return { label: new Date(start).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }), count: filteredDetections.filter(item => Date.parse(item.last_seen) >= start && Date.parse(item.last_seen) < end).length };
  });
  const maxTimeline = Math.max(1, ...timeline.map(point => point.count));
  const selectedDetections = selectedTechnique
    ? filteredDetections.filter(item => item.technique_id === selectedTechnique.id || item.technique_id.startsWith(`${selectedTechnique.id}.`))
    : [];
  const selectedEvents = selectedTechnique?.visibility === "NOT OBSERVABLE" ? [] : selectedDetections.flatMap(item => item.evidence)
    .filter((event, index, list) => list.findIndex(other => other.timestamp === event.timestamp && other.source_ip === event.source_ip) === index)
    .slice(-20).reverse();

  const updateThreshold = (key, value) => setThresholds(current => ({ ...current, [key]: Math.max(1, Number(value) || 1) }));
  const openTechnique = technique => setSelectedTechnique(technique);
  const handlePause = () => {
    if (!paused) setFrozenRows(events);
    setPaused(value => !value);
  };
  const mockAction = (action, sourceIp) => setActionNotice(`${action} action queued for ${sourceIp} (mock only).`);

  return (
    <Layout title="Reconnaissance detection" subtitle="ATT&CK TA0043 · Visibility-aware monitoring and exposure guidance" connected={connected} onOpenPalette={onOpenPalette}>
      <Stack spacing={2.2}>
        {mode === "simulator"
          ? <Alert severity="info" icon={<SensorsIcon />} sx={{ border: `1px solid ${colors.panelBorder}`, bgcolor: colors.panel, color: colors.textDim, "& .MuiAlert-icon": { color: colors.accent } }}>
            <strong>SIMULATED TELEMETRY</strong> — dashboard events are generated locally for demonstration and testing. They are not real network observations.
          </Alert>
          : <Alert severity={liveStatus === "error" ? "error" : "info"} icon={<SensorsIcon />} sx={{ border: `1px solid ${colors.panelBorder}`, bgcolor: colors.panel, color: colors.textDim, "& .MuiAlert-icon": { color: colors.accent } }}>
            <strong>LIVE SENSOR TELEMETRY · {liveStatus.toUpperCase()}</strong> — authenticated events from configured firewall, web, DNS, email, Suricata, and Zeek sources. Only configured and ingested sources will appear.
            {liveError && <Typography sx={{ mt: .5, fontSize: 12 }}>{liveError}</Typography>}
          </Alert>}
        {externalIntelError && <Alert severity="error" onClose={() => setExternalIntelError("")}>External intelligence feed: {externalIntelError}</Alert>}
        {actionNotice && <Alert severity="success" onClose={() => setActionNotice("")}>{actionNotice}</Alert>}

        <Grid container spacing={1.5}>
          <Grid item xs={12} sm={6} lg={3}><Kpi icon={SensorsIcon} label="Total events" value={eventTotal.toLocaleString()} hint={`last ${timeFilter} minutes · buffer ${events.length}/${MAX_EVENTS}`} color={colors.accent} /></Grid>
          <Grid item xs={12} sm={6} lg={3}><Kpi icon={SecurityIcon} label="Active detections" value={filteredDetections.length} hint="evidence-backed rules in window" color={colors.crit} /></Grid>
          <Grid item xs={12} sm={6} lg={3}><Kpi icon={PublicIcon} label="Unique recon sources" value={uniqueSources} hint="sources with an active detection" color={colors.accent2} /></Grid>
          <Grid item xs={12} sm={6} lg={3}><Kpi icon={RadarIcon} label="Techniques triggered" value={`${triggeredParents}/12`} hint="parent techniques with detections" color={colors.ok} /></Grid>
        </Grid>

        <Panel title="Telemetry & detection controls" meta={mode === "simulator" ? "SIMULATOR ACTIVE" : `LIVE API ${liveStatus.toUpperCase()}`}>
          <Stack direction={{ xs: "column", lg: "row" }} spacing={2} alignItems={{ lg: "center" }} justifyContent="space-between">
            <Stack direction="row" flexWrap="wrap" gap={1} alignItems="center">
              <FormControl size="small" sx={{ minWidth: 150 }}>
                <InputLabel id="recon-mode-label">Telemetry source</InputLabel>
                <Select labelId="recon-mode-label" value={mode} label="Telemetry source" onChange={event => setMode(event.target.value)}>
                  <MenuItem value="simulator">Simulator (labeled)</MenuItem><MenuItem value="live">Live collected events</MenuItem>
                </Select>
              </FormControl>
              <FormControl size="small" sx={{ minWidth: 128 }}>
                <InputLabel id="recon-interval-label">Event interval</InputLabel>
                <Select labelId="recon-interval-label" value={intervalMs} label="Event interval" onChange={event => setIntervalMs(Number(event.target.value))}>
                  <MenuItem value={1000}>1 second</MenuItem><MenuItem value={1500}>1.5 seconds</MenuItem><MenuItem value={2000}>2 seconds</MenuItem>
                </Select>
              </FormControl>
              <TextField size="small" type="number" label="Detection window (min)" value={windowMinutes} onChange={event => setWindowMinutes(Math.max(1, Math.min(60, Number(event.target.value) || 1)))} inputProps={{ min: 1, max: 60 }} sx={{ width: 168 }} />
              <Chip size="small" label={mode === "simulator" ? "SIMULATED · local only" : `EVENT API · ${liveStatus.toUpperCase()}`} color={mode === "simulator" ? "success" : "default"} variant="outlined" />
            </Stack>
            <Stack direction="row" gap={1} alignItems="center">
              <Typography sx={{ fontSize: 12, color: colors.textDim }}>Thresholds</Typography>
              {[
                ["distinctIps", "Distinct IPs", INITIAL_THRESHOLDS.distinctIps],
                ["distinctPorts", "Distinct ports", INITIAL_THRESHOLDS.distinctPorts],
                ["notFound", "404s", INITIAL_THRESHOLDS.notFound],
                ["crawlPaths", "Crawl paths", INITIAL_THRESHOLDS.crawlPaths],
                ["phishingScore", "Email indicators", INITIAL_THRESHOLDS.phishingScore],
                ["hostInfoPages", "Host paths", INITIAL_THRESHOLDS.hostInfoPages],
                ["identityPages", "Identity paths", INITIAL_THRESHOLDS.identityPages],
                ["orgInfoPages", "Org paths", INITIAL_THRESHOLDS.orgInfoPages]
              ].map(([key, label, fallback]) => <TextField key={key} size="small" type="number" label={label} value={thresholds[key] ?? fallback} onChange={event => updateThreshold(key, event.target.value)} inputProps={{ min: 1 }} sx={{ width: 108 }} />)}
            </Stack>
          </Stack>
          {mode === "live" && <Typography sx={{ fontSize: 11, color: colors.textFaint, mt: 1.3 }}>Polling the authenticated backend telemetry feed every {intervalMs / 1000} seconds. Enable and route the corresponding source logs through Fluent Bit or another configured collector.</Typography>}
        </Panel>

        <Grid container spacing={2}>
          <Grid item xs={12} lg={8}>
            <Panel title="ATT&CK TA0043 technique matrix" meta="12 techniques · expand to view sub-techniques">
              <Grid container spacing={1.1}>
                {TECHNIQUES.map(technique => {
                  const count = detectionCountByTechnique.get(technique.id) || 0;
                  const max = Math.max(1, ...detectionCountByTechnique.values());
                  const expandable = technique.subs.length > 0;
                  return <Grid item xs={12} sm={6} key={technique.id}>
                    <Paper onClick={() => openTechnique(technique)} role="button" tabIndex={0} onKeyDown={event => { if (event.key === "Enter") openTechnique(technique); }}
                      sx={{ p: 1.35, cursor: "pointer", borderRadius: 1.5, borderColor: count ? `color-mix(in srgb, ${colors.accent} ${Math.min(50, 16 + count / max * 34)}%, ${colors.panelBorder})` : colors.panelBorder,
                        bgcolor: count ? `color-mix(in srgb, ${colors.accent} ${Math.min(20, count / max * 16)}%, ${colors.panel})` : colors.panel, "&:hover": { borderColor: colors.accent } }}>
                      <Stack direction="row" alignItems="flex-start" justifyContent="space-between" gap={1}>
                        <Box sx={{ minWidth: 0 }}>
                          <Typography sx={{ fontSize: 10, color: colors.accent, fontWeight: 800, fontFamily: "monospace" }}>{technique.id}</Typography>
                          <Typography sx={{ color: colors.text, fontSize: 13, fontWeight: 700, mt: .25 }}>{technique.name}</Typography>
                        </Box>
                        <Stack alignItems="flex-end" gap={.6}>
                          <VisibilityBadge value={technique.visibility} />
                          {technique.visibility !== "NOT OBSERVABLE" && <Typography sx={{ fontSize: 11, color: count ? colors.accent : colors.textFaint }}>{count} detections</Typography>}
                        </Stack>
                      </Stack>
                      {expandable && <Button size="small" endIcon={<ExpandMoreIcon sx={{ transform: expanded[technique.id] ? "rotate(180deg)" : "none" }} />}
                        onClick={event => { event.stopPropagation(); setExpanded(current => ({ ...current, [technique.id]: !current[technique.id] })); }}
                        sx={{ mt: .6, p: 0, minWidth: 0, color: colors.textFaint, fontSize: 10 }}>
                        {technique.subs.length} sub-techniques {expanded[technique.id] ? "· collapse" : "· expand"}
                      </Button>}
                      {expandable && expanded[technique.id] && <Stack spacing={.5} sx={{ mt: .8, pt: .8, borderTop: `1px solid ${colors.panelBorder}` }}>
                        {technique.subs.map(([id, name]) => <Box key={id} onClick={event => { event.stopPropagation(); setSelectedTechnique({ ...technique, ...technique.subTechniqueDetails?.[id], name, selectedSub: id }); }}
                          sx={{ display: "flex", justifyContent: "space-between", gap: 1, alignItems: "center", cursor: "pointer", "&:hover": { color: colors.accent } }}>
                          <Typography sx={{ fontSize: 10.5, color: colors.textDim }}><Box component="span" sx={{ color: colors.textFaint, fontFamily: "monospace", mr: .7 }}>{id}</Box>{name}</Typography>
                          {technique.visibility !== "NOT OBSERVABLE" && (detectionCountByTechnique.get(id) || 0) > 0 && <Typography sx={{ fontSize: 10, color: colors.accent }}>{detectionCountByTechnique.get(id)}</Typography>}
                        </Box>)}
                      </Stack>}
                    </Paper>
                  </Grid>;
                })}
              </Grid>
              <Stack direction="row" gap={1.5} flexWrap="wrap" sx={{ mt: 1.5 }}>
                <VisibilityBadge value="OBSERVABLE" /><Typography sx={{ fontSize: 10, color: colors.textFaint, alignSelf: "center" }}>victim telemetry</Typography>
                <VisibilityBadge value="PARTIAL" /><Typography sx={{ fontSize: 10, color: colors.textFaint, alignSelf: "center" }}>indirect/enrichment only</Typography>
                <VisibilityBadge value="NOT OBSERVABLE" /><Typography sx={{ fontSize: 10, color: colors.textFaint, alignSelf: "center" }}>external exposure guidance; no detection count</Typography>
              </Stack>
            </Panel>
          </Grid>
          <Grid item xs={12} lg={4}>
            <Panel title="Detections per minute" meta="last 10 minutes">
              <Box sx={{ height: 205, display: "flex", alignItems: "flex-end", gap: .8, px: .5, pt: 2 }}>
                {timeline.map((point, index) => <Box key={`${point.label}-${index}`} sx={{ flex: 1, height: "100%", display: "flex", flexDirection: "column", justifyContent: "flex-end", alignItems: "center", gap: .5 }}>
                  <Typography sx={{ fontSize: 9, color: colors.textFaint }}>{point.count || ""}</Typography>
                  <Box title={`${point.label}: ${point.count} detections`} sx={{ width: "100%", maxWidth: 26, minHeight: 2, height: `${Math.max(3, point.count / maxTimeline * 76)}%`, borderRadius: "4px 4px 0 0", bgcolor: point.count ? colors.accent : "rgba(var(--accent-rgb),0.12)", transition: "height .3s" }} />
                  <Typography sx={{ fontSize: 8, color: colors.textFaint, whiteSpace: "nowrap" }}>{point.label}</Typography>
                </Box>)}
              </Box>
            </Panel>
            <Box sx={{ mt: 2 }}>
              <Panel title="Top recon sources" meta={`${topSources.length} ranked`}>
                <Stack spacing={1}>
                  {topSources.length === 0 && <Typography sx={{ color: colors.textFaint, fontSize: 12 }}>Waiting for detections...</Typography>}
                  {topSources.map(item => <Stack key={item.source_ip} direction="row" alignItems="center" justifyContent="space-between" gap={1} sx={{ p: .8, borderRadius: 1, bgcolor: colors.panel2 }}>
                    <Box><Typography sx={{ fontFamily: "monospace", fontSize: 12, color: colors.text }}>{item.source_ip}</Typography><Typography sx={{ fontSize: 10, color: colors.textFaint }}>{item.count} rule hits · {item.severity}</Typography></Box>
                    <Stack direction="row" gap={.5}><Button size="small" onClick={() => mockAction("Block", item.source_ip)} sx={{ minWidth: 0, fontSize: 10, px: .8 }}>Block</Button><Button size="small" onClick={() => mockAction("Watchlist", item.source_ip)} sx={{ minWidth: 0, fontSize: 10, px: .8 }}>Watch</Button></Stack>
                  </Stack>)}
                </Stack>
              </Panel>
            </Box>
          </Grid>
        </Grid>

        <Panel title="Live event stream" meta={`${visibleEvents.length} shown · ${paused ? "table paused" : "updating live"}`}>
          <Stack direction={{ xs: "column", sm: "row" }} gap={1} alignItems={{ sm: "center" }} justifyContent="space-between" sx={{ mb: 1.3 }}>
            <Stack direction="row" gap={1} flexWrap="wrap">
              <FormControl size="small" sx={{ minWidth: 120 }}><InputLabel id="recon-time-label">Time range</InputLabel><Select labelId="recon-time-label" value={timeFilter} label="Time range" onChange={event => setTimeFilter(Number(event.target.value))}><MenuItem value={5}>Last 5 min</MenuItem><MenuItem value={15}>Last 15 min</MenuItem><MenuItem value={60}>Last 60 min</MenuItem></Select></FormControl>
              <FormControl size="small" sx={{ minWidth: 112 }}><InputLabel id="recon-severity-label">Severity</InputLabel><Select labelId="recon-severity-label" value={severityFilter} label="Severity" onChange={event => setSeverityFilter(event.target.value)}><MenuItem value="all">All severities</MenuItem>{["high", "medium", "low"].map(value => <MenuItem key={value} value={value}>{value}</MenuItem>)}</Select></FormControl>
              <FormControl size="small" sx={{ minWidth: 125 }}><InputLabel id="recon-source-label">Log source</InputLabel><Select labelId="recon-source-label" value={sourceFilter} label="Log source" onChange={event => setSourceFilter(event.target.value)}><MenuItem value="all">All sources</MenuItem>{["firewall", "webserver", "dns", "email", "suricata", "zeek"].map(value => <MenuItem key={value} value={value}>{value}</MenuItem>)}</Select></FormControl>
              <FormControl size="small" sx={{ minWidth: 150 }}><InputLabel id="recon-technique-label">Technique</InputLabel><Select labelId="recon-technique-label" value={techniqueFilter} label="Technique" onChange={event => setTechniqueFilter(event.target.value)}><MenuItem value="all">All techniques</MenuItem>{TECHNIQUES.map(item => <MenuItem key={item.id} value={item.id}>{item.id} · {item.name}</MenuItem>)}</Select></FormControl>
            </Stack>
            <Button size="small" variant="outlined" startIcon={paused ? <PlayArrowIcon /> : <PauseIcon />} onClick={handlePause}>{paused ? "Resume table" : "Pause table"}</Button>
          </Stack>
          <Box sx={{ overflowX: "auto" }}>
            <Box sx={{ minWidth: 940 }}>
              <Box sx={{ display: "grid", gridTemplateColumns: "88px 125px 125px 75px 90px 1fr 72px 82px", gap: 1, px: 1, py: .8, borderBottom: `1px solid ${colors.panelBorder}` }}>
                {["Time", "Source IP", "Destination", "Port", "Log source", "Path / query / alert", "Status / action", "Technique"].map(label => <Typography key={label} sx={{ fontSize: 9, color: colors.textFaint, textTransform: "uppercase", letterSpacing: ".05em", fontWeight: 800 }}>{label}</Typography>)}
              </Box>
              <Box sx={{ maxHeight: 380, overflowY: "auto" }}>
                {visibleEvents.length === 0 && <Typography sx={{ p: 2, color: colors.textFaint, fontSize: 12 }}>{mode === "simulator" ? "No events match these filters. Start the simulator to generate labeled demo events." : "No collected events match these filters. Confirm that the relevant source is configured and sending telemetry."}</Typography>}
                {visibleEvents.slice(0, 100).map((event, index) => <Box key={`${event.timestamp}-${event.source_ip}-${index}`} sx={{ display: "grid", gridTemplateColumns: "88px 125px 125px 75px 90px 1fr 72px 82px", gap: 1, px: 1, py: .8, borderBottom: `1px solid ${colors.panelBorder}`, "&:hover": { bgcolor: colors.panel2 } }}>
                  <Typography sx={{ fontSize: 10, color: colors.textDim, fontFamily: "monospace" }}>{timeLabel(event.timestamp)}</Typography>
                  <Typography sx={{ fontSize: 10, color: colors.accent, fontFamily: "monospace" }}>{event.source_ip || "—"}</Typography>
                  <Typography sx={{ fontSize: 10, color: colors.textDim, fontFamily: "monospace" }}>{event.dest_ip || "—"}</Typography>
                  <Typography sx={{ fontSize: 10, color: colors.textDim }}>{event.dest_port || "—"}</Typography>
                  <Typography sx={{ fontSize: 10, color: colors.textDim }}>{event.log_source}</Typography>
                  <Tooltip title={event.user_agent}><Typography noWrap sx={{ fontSize: 10, color: colors.textDim }}>{event.url_path}</Typography></Tooltip>
                  <Typography sx={{ fontSize: 10, color: event.status_code >= 400 ? colors.warn : colors.textDim }}>{event.status_code || event.action || "—"}</Typography>
                  <Typography sx={{ fontSize: 10, color: colors.accent, fontFamily: "monospace" }}>{event.technique_id || "—"}</Typography>
                </Box>)}
              </Box>
            </Box>
          </Box>
        </Panel>
      </Stack>

      <Drawer anchor="right" open={Boolean(selectedTechnique)} onClose={() => setSelectedTechnique(null)} PaperProps={{ sx: { width: { xs: "100%", sm: 520 }, bgcolor: colors.bgSoft, color: colors.text, borderLeft: `1px solid ${colors.panelBorder}` } }}>
        {selectedTechnique && <Box sx={{ p: 2.5, height: "100%", overflowY: "auto" }}>
          <Stack direction="row" justifyContent="space-between" alignItems="flex-start" gap={1}>
            <Box><Typography sx={{ fontFamily: "monospace", color: colors.accent, fontSize: 12, fontWeight: 800 }}>{selectedTechnique.selectedSub || selectedTechnique.id}</Typography>
              <Typography sx={{ fontSize: 20, fontWeight: 800, mt: .5 }}>{selectedTechnique.name}</Typography></Box>
            <IconButton aria-label="Close technique details" onClick={() => setSelectedTechnique(null)} sx={{ color: colors.textDim }}><CloseIcon /></IconButton>
          </Stack>
          <Box sx={{ mt: 1.5 }}><VisibilityBadge value={selectedTechnique.visibility} /></Box>
          <Typography sx={{ mt: 2, fontSize: 13, lineHeight: 1.7, color: colors.textDim }}>{selectedTechnique.description}</Typography>
          {selectedTechnique.visibility === "NOT OBSERVABLE" ? <Alert severity="info" sx={{ mt: 2 }}>This activity occurs in third-party/public sources and is not visible in victim logs. No detection count is shown; use the exposure-hardening guidance below.</Alert> :
            <Paper sx={{ p: 1.5, mt: 2, bgcolor: colors.panel }}><Typography sx={{ fontSize: 11, textTransform: "uppercase", color: colors.textFaint, fontWeight: 800 }}>Active detections</Typography><Typography sx={{ fontSize: 23, fontWeight: 800, mt: .4 }}>{selectedDetections.length}</Typography><Typography sx={{ fontSize: 11, color: colors.textFaint }}>Rules with evidence in the current detection window</Typography></Paper>}
          <Typography sx={{ mt: 2.5, mb: 1, fontSize: 12, textTransform: "uppercase", letterSpacing: ".06em", fontWeight: 800, color: colors.textDim }}>Data sources needed</Typography>
          <Stack direction="row" flexWrap="wrap" gap={.7}>{(selectedTechnique.sources.length ? selectedTechnique.sources : ["External exposure review", "Threat intelligence"]).map(source => <Chip key={source} size="small" label={source} variant="outlined" sx={{ color: colors.textDim, borderColor: colors.panelBorder }} />)}</Stack>
          <Typography sx={{ mt: 2.5, mb: 1, fontSize: 12, textTransform: "uppercase", letterSpacing: ".06em", fontWeight: 800, color: colors.textDim }}>{selectedTechnique.visibility === "NOT OBSERVABLE" ? "Exposure / hardening guidance" : "Recommended mitigations"}</Typography>
          <Stack spacing={.8}>{selectedTechnique.mitigations.map((item, index) => <Typography key={item} sx={{ fontSize: 12, lineHeight: 1.6, color: colors.textDim }}>{index + 1}. {item}</Typography>)}</Stack>
          {selectedTechnique.visibility === "NOT OBSERVABLE" && <><Typography sx={{ mt: 2.5, mb: 1, fontSize: 12, textTransform: "uppercase", letterSpacing: ".06em", fontWeight: 800, color: colors.textDim }}>Exposure review · not a detection</Typography>
            <Stack spacing={.4}>{selectedTechnique.reviewChecks.map((check, index) => <FormControlLabel key={check} control={<Checkbox size="small" checked={Boolean(exposureReview[`${selectedTechnique.id}-${index}`])} onChange={event => setExposureReview(current => ({ ...current, [`${selectedTechnique.id}-${index}`]: event.target.checked }))} />} label={<Typography sx={{ fontSize: 12, color: colors.textDim }}>{check}</Typography>} />)}</Stack>
            <Paper sx={{ p: 1.5, mt: 2, bgcolor: colors.panel }}>
              <Stack direction="row" justifyContent="space-between" alignItems="center" gap={1}>
                <Typography sx={{ fontSize: 11, textTransform: "uppercase", color: colors.textFaint, fontWeight: 800 }}>External intelligence observations</Typography>
                <Chip size="small" label={externalIntelStatus === "connected" ? "PROVIDER CONNECTED" : "NO PROVIDER CONNECTED"} color={externalIntelStatus === "connected" ? "success" : "default"} variant="outlined" />
              </Stack>
              <Typography sx={{ fontSize: 11, lineHeight: 1.6, color: colors.textFaint, mt: .6 }}>
                Provider-supplied observations only; these are not victim-side detections and do not prove an adversary searched the source.
              </Typography>
              {(() => {
                const observations = externalIntelObservations.filter(item =>
                  selectedTechnique.selectedSub
                    ? item.technique_id === selectedTechnique.selectedSub
                    : item.technique_id === selectedTechnique.id || item.technique_id.startsWith(`${selectedTechnique.id}.`)
                );
                return <Stack spacing={.8} sx={{ mt: 1.2 }}>
                  {observations.length === 0 && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No provider observations received.</Typography>}
                  {observations.map(item => <Box key={item.id} sx={{ p: 1, borderRadius: 1, border: `1px solid ${colors.panelBorder}` }}>
                    <Stack direction="row" justifyContent="space-between" gap={1}>
                      <Typography sx={{ fontSize: 10, color: colors.accent, fontWeight: 700 }}>{item.provider} · {item.technique_id}</Typography>
                      <Typography sx={{ fontSize: 10, color: colors.textFaint }}>{timeLabel(item.observed_at)}</Typography>
                    </Stack>
                    {item.subject && <Typography sx={{ fontSize: 11, color: colors.textDim, mt: .5 }}>Subject: {item.subject}</Typography>}
                    <Typography sx={{ fontSize: 11, lineHeight: 1.5, color: colors.textDim, mt: .5 }}>{item.summary}</Typography>
                    {item.reference_url && <Typography component="a" href={item.reference_url} target="_blank" rel="noopener noreferrer" sx={{ display: "inline-block", fontSize: 11, mt: .5, color: colors.accent, overflowWrap: "anywhere" }}>Open provider reference</Typography>}
                  </Box>)}
                </Stack>;
              })()}
            </Paper>
          </>}
          {selectedTechnique.visibility !== "NOT OBSERVABLE" && <><Typography sx={{ mt: 2.5, mb: 1, fontSize: 12, textTransform: "uppercase", letterSpacing: ".06em", fontWeight: 800, color: colors.textDim }}>Evidence events</Typography>
            <Stack spacing={.8}>{selectedEvents.length === 0 && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No matching evidence in the selected time range.</Typography>}
              {selectedEvents.map((event, index) => <Paper key={`${event.timestamp}-${event.source_ip}-${index}`} sx={{ p: 1.2, bgcolor: colors.panel, borderRadius: 1 }}>
                <Stack direction="row" justifyContent="space-between" gap={1}><Typography sx={{ fontSize: 10, fontFamily: "monospace", color: colors.accent }}>{event.source_ip}</Typography><Typography sx={{ fontSize: 10, color: colors.textFaint }}>{timeLabel(event.timestamp)}</Typography></Stack>
                <Typography sx={{ fontSize: 11, color: colors.textDim, mt: .5 }}>{event.log_source} · {event.dest_ip}:{event.dest_port} · {event.status_code || "—"} · {event.url_path}</Typography>
                <Typography sx={{ fontSize: 10, color: colors.textFaint, mt: .4 }}>confidence {(event.confidence * 100).toFixed(0)}% · {event.severity}</Typography>
              </Paper>)}</Stack></>}
        </Box>}
      </Drawer>
    </Layout>
  );
}
