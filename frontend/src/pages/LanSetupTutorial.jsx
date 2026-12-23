import { useState } from "react";
import {
  Alert,
  Box,
  Button,
  LinearProgress,
  MenuItem,
  Stack,
  Step,
  StepButton,
  StepLabel,
  Stepper,
  TextField,
  Typography
} from "@mui/material";
import ArrowBackIcon from "@mui/icons-material/ArrowBackRounded";
import ArrowForwardIcon from "@mui/icons-material/ArrowForwardRounded";
import CheckIcon from "@mui/icons-material/CheckRounded";
import ContentCopyIcon from "@mui/icons-material/ContentCopyRounded";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

function CodeBlock({ label, value }) {
  const [copied, setCopied] = useState(false);

  async function copy() {
    await navigator.clipboard.writeText(value);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1500);
  }

  return (
    <Box sx={{ mt: 1.5 }}>
      {label && <Typography sx={{ fontSize: 11, color: colors.textFaint, mb: 0.75 }}>{label}</Typography>}
      <Box sx={{ position: "relative" }}>
        <Box component="pre" sx={{
          m: 0, p: 1.75, pr: 8, overflowX: "auto",
          border: `1px solid ${colors.panelBorder}`, borderRadius: 2,
          bgcolor: "rgba(0,0,0,.32)", color: "#C8DCF0",
          fontSize: 12, lineHeight: 1.65
        }}>
          <code>{value}</code>
        </Box>
        <Button size="small" startIcon={<ContentCopyIcon />} onClick={copy}
          sx={{ position: "absolute", top: 7, right: 7, minWidth: 0 }}>
          {copied ? "Copied" : "Copy"}
        </Button>
      </Box>
    </Box>
  );
}

const bodySx = { mt: 1, fontSize: 13.5, lineHeight: 1.75, color: colors.textDim };

const steps = [
  {
    label: "LAN address",
    title: "Find and test the server LAN address",
    body: (
      <>
        <Typography sx={bodySx}>
          On the CyberCore server, identify the IPv4 address of the LAN adapter. The examples use <b>172.16.22.10</b>; replace it with the server's actual address.
        </Typography>
        <CodeBlock value={"ipconfig"} />
        <Typography sx={bodySx}>From the new device, test TCP access to secure edge HTTPS:</Typography>
        <CodeBlock value={"Test-NetConnection 172.16.22.10 -Port 443"} />
        <Alert severity="info" sx={{ mt: 2 }}>TCP must succeed before troubleshooting certificates or agent credentials. Check routing, VLANs, Windows/Linux firewalls, and the secure-edge listener.</Alert>
      </>
    )
  },
  {
    label: "TLS certificate",
    title: "Trust a certificate valid for the LAN address",
    body: (
      <>
        <Typography sx={bodySx}>
          The HTTPS certificate SAN must match the IP or DNS name used to open CyberCore. For IP access, it should include <code>IP:172.16.22.10</code>.
        </Typography>
        <Alert severity="warning" sx={{ mt: 2 }}>
          Do not disable TLS verification permanently. The server certificate trust file and the per-agent mTLS client certificate/key are separate credentials.
        </Alert>
        <Typography sx={bodySx}>
          Copy <code>deploy/pki/siem-server.crt</code> to the new device. If it is a private/self-signed certificate, import it into Trusted Root Certification Authorities and restart the browser.
        </Typography>
        <CodeBlock label="Windows certificate import (administrator)" value={'certutil -addstore -f "Root" C:\\path\\to\\siem-server.crt'} />
      </>
    )
  },
  {
    label: "Sign in",
    title: "Open CyberCore and sign in",
    body: (
      <>
        <Typography sx={bodySx}>Open <code>https://172.16.22.10/</code> from the new device.</Typography>
        <Alert severity="info" sx={{ mt: 2 }}>If using DNS instead of an IP, use that name consistently for the browser URL, Keycloak issuer, API configuration, and certificate SAN.</Alert>
        <Typography sx={bodySx}>Sign in with the configured Keycloak account and confirm the Dashboard, Collector status, and live stream load without persistent 401/429 errors.</Typography>
        <Alert severity="warning" sx={{ mt: 2 }}>A browser warning should remain only if the private certificate is not trusted or the URL/IP is not covered by the certificate SAN.</Alert>
      </>
    )
  },
  {
    label: "Enrollment",
    title: "Enroll the endpoint",
    body: (
      <>
        <Typography sx={bodySx}>
          Open <b>Detection Center → Agents</b>, add the endpoint, and download its matching enrollment JSON.
        </Typography>
        <Alert severity="error" sx={{ mt: 2 }}>
          Treat the enrollment JSON as a secret. Only use it on the intended endpoint, delete unnecessary copies, and revoke/re-enroll if a key is exposed.
        </Alert>
        <Typography sx={bodySx}>
          Obtain the endpoint's unique mTLS client certificate/key and the organization's central agent PKI CA/client-CA files. The collector needs both enrollment credentials and mTLS credentials.
        </Typography>
      </>
    )
  },
  {
    label: "Collector",
    title: "Install Fluent Bit on Windows or Linux",
    body: (
      <>
        <Typography sx={bodySx}>Copy the repository/collector package and required enrollment/PKI files to the endpoint. Choose the setup for the endpoint operating system.</Typography>
        <Typography sx={{ ...bodySx, fontWeight: 600 }}>Windows</Typography>
        <Typography sx={bodySx}>Open elevated PowerShell in the repository, then run:</Typography>
        <CodeBlock value={[
          ".\\collector\\Install-Agent-Windows.ps1",
          "  -EnrollmentResponsePath C:\\path\\to\\agent-enrollment.json",
          "  -SiemHost 172.16.22.10",
          "  -SiemPort 443",
          "  -SiemCaCert C:\\path\\to\\siem-server.crt",
          "  -SiemClientCert C:\\path\\to\\agent.crt",
          "  -SiemClientKey C:\\path\\to\\agent.key"
        ].join("\n")} />
        <Typography sx={bodySx}>Expected verified agent settings:</Typography>
        <CodeBlock value={[
          "SIEM_TLS=on",
          "SIEM_TLS_VERIFY=on",
          "SIEM_CA_CERT=<path>\\siem-server.crt",
          "SIEM_CLIENT_CERT=<path>\\agent.crt",
          "SIEM_CLIENT_KEY=<path>\\agent.key"
        ].join("\n")} />
        <Alert severity="info" sx={{ mt: 2 }}>
          Linux endpoints use the separate Linux installer described in the next step.
        </Alert>
      </>
    )
  },
  {
    label: "Linux collector",
    title: "Install the collector on Linux",
    body: (
      <>
        <Typography sx={bodySx}>
          Copy the repository checkout, enrollment JSON, and the server/agent mTLS files to the Linux endpoint. Python 3 and Fluent Bit must already be installed and <code>fluent-bit</code> must be available in <code>PATH</code>.
        </Typography>
        <CodeBlock label="Verify prerequisites" value={"python3 --version\nfluent-bit --version"} />
        <Typography sx={bodySx}>
          Optionally enable Linux audit telemetry before starting the collector. The setup script supports Debian-derived systems with <code>apt-get</code> and installs/configures <code>auditd</code>.
        </Typography>
        <CodeBlock value={"sudo ./collector/setup-auditd.sh"} />
        <Typography sx={bodySx}>
          Install the enrolled collector and heartbeat as systemd services. Port 443 enables HTTPS and certificate verification; arguments 4–6 are optional but required for mTLS.
        </Typography>
        <CodeBlock value={[
          "sudo ./collector/Install-Agent-Linux.sh \\",
          "  ./enrollment.json \\",
          "  172.16.22.10 \\",
          "  443 \\",
          "  ./siem-server.crt \\",
          "  ./agent.crt \\",
          "  ./agent.key"
        ].join("\n")} />
        <Alert severity="warning" sx={{ mt: 2 }}>
          Keep the enrollment JSON and private agent key readable only by authorized administrators. The Linux installer protects <code>/etc/matekk-agent/agent.env</code> with mode <code>0600</code>.
        </Alert>
      </>
    )
  },
  {
    label: "Verification",
    title: "Verify the collector is delivering",
    body: (
      <>
        <Typography sx={bodySx}>For Windows, restart/check the managed service:</Typography>
        <CodeBlock value={"Restart-Service MatekkFluentBit\nGet-Service MatekkFluentBit"} />
        <Typography sx={bodySx}>For Linux, check both systemd services:</Typography>
        <CodeBlock value={"sudo ./collector/Start-Agent-Linux.sh status"} />
        <Typography sx={bodySx}>
          Open <b>Collector Management</b> on the central system and confirm the endpoint appears active. Server logs should show HTTP 200 for <code>/api/events/fluent-bit</code>.
        </Typography>
        <Alert severity="success" sx={{ mt: 2 }}>
          HTTP 200 confirms TLS and credentials are working. Use 401/403 logs to distinguish agent-key, hostname/header, or mTLS failures.
        </Alert>
      </>
    )
  },
  {
    label: "Failed logins",
    title: "Validate Windows and Linux failed-login alerts",
    body: (
      <>
        <Typography sx={bodySx}>
          Run controlled authentication failures from an authorized attacker PC. Alert conditions require collector delivery, matching source-address fields, and repeated events within the configured window.
        </Typography>
        <Alert severity="warning" sx={{ mt: 2 }}>
          Only test accounts and systems you are authorized to access. Use disposable passwords and stop immediately if the target has lockout controls or affects production access.
        </Alert>

        <Typography sx={{ ...bodySx, fontWeight: 600 }}>Windows SMB / NTLM</Typography>
        <Typography sx={bodySx}>
          Send five or more failed SMB attempts to the Windows target from the attacker. Keep all attempts within five minutes.
        </Typography>
        <CodeBlock value={[
          "netexec smb 172.16.20.4 -u Bryan -p 'Invalid-Password-1'",
          "netexec smb 172.16.20.4 -u Bryan -p 'Invalid-Password-2'",
          "netexec smb 172.16.20.4 -u Bryan -p 'Invalid-Password-3'",
          "netexec smb 172.16.20.4 -u Bryan -p 'Invalid-Password-4'",
          "netexec smb 172.16.20.4 -u Bryan -p 'Invalid-Password-5'"
        ].join("\n")} />
        <Typography sx={bodySx}>
          On the Windows target, verify five type-3 <code>4625</code> events and a later type-3 <code>4624</code> event after a valid login:
        </Typography>
        <CodeBlock value={[
          "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625} -MaxEvents 100 |",
          "  Format-Table TimeCreated,Id,Message -Wrap"
        ].join("\n")} />
        <CodeBlock label="Valid login" value={"netexec smb 172.16.20.4 -u Bryan -p '<valid-password>'"} />
        <Typography sx={bodySx}>
          Rule <code>1201</code> correlates at least five <code>4625</code> failures by source IP, username, and logon type within 300 seconds, then needs a matching <code>4624</code> success.
        </Typography>

        <Typography sx={{ ...bodySx, fontWeight: 600 }}>Linux SSH</Typography>
        <Typography sx={bodySx}>
          From the attacker, send at least five failed SSH password attempts within 60 seconds:
        </Typography>
        <CodeBlock value={[
          "for i in {1..5}; do",
          "  ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no \\",
          "    bryan@<linux-target-ip>",
          "  sleep 1",
          "done"
        ].join("\n")} />
        <Typography sx={bodySx}>
          On the Linux target, confirm the authentication log received the failures:
        </Typography>
        <CodeBlock value={"sudo grep 'Failed password' /var/log/auth.log | tail -n 20"} />
        <Typography sx={bodySx}>
          Rule <code>1100</code> groups five matching SSH failures from the same source within 60 seconds. The Linux collector must be running and <code>/var/log/auth.log</code> must be included in the Linux Fluent Bit input.
        </Typography>
        <CodeBlock value={[
          "sudo ./collector/Start-Agent-Linux.sh status",
          "sudo journalctl -u matekk-agent.service -u matekk-agent-heartbeat.service --no-pager -n 50"
        ].join("\n")} />
      </>
    )
  },
  {
    label: "Juice target",
    title: "Run OWASP Juice Shop as the member web target",
    body: (
      <>
        <Typography sx={bodySx}>
          The vulnerable Juice Shop target runs on the member PC. Run the logging proxy and keep it on an isolated/trusted lab VLAN or VPN; do not publish it directly to the internet.
        </Typography>
        <CodeBlock value={"docker compose -f lab\\juice-shop\\docker-compose.yml up -d --build"} />
        <Typography sx={bodySx}>
          The repository compose file uses a loopback-only proxy binding. For authorized LAN access, change the <code>juice-proxy</code> port in <code>lab/juice-shop/docker-compose.yml</code> from:
        </Typography>
        <CodeBlock value={'ports:\n  - "127.0.0.1:3002:3002"'} />
        <Typography sx={bodySx}>to a LAN-restricted binding:</Typography>
        <CodeBlock value={'ports:\n  - "0.0.0.0:3002:3002"'} />
        <Alert severity="warning" sx={{ mt: 2 }}>
          <code>0.0.0.0</code> makes the port available on host interfaces; Docker and Windows Firewall/router ACLs must still restrict who can reach TCP 3002.
        </Alert>
        <Typography sx={bodySx}>
          Find the member PC LAN IP with <code>ipconfig</code>, test TCP 3002, then open <code>http://&lt;member-PC-IP&gt;:3002</code> from an authorized attacker PC.
        </Typography>
        <CodeBlock value={"Test-NetConnection <member-PC-IP> -Port 3002"} />
      </>
    )
  },
  {
    label: "Juice firewall",
    title: "Restrict access to authorized lab networks",
    body: (
      <>
        <Typography sx={bodySx}>
          Apply a Windows Firewall rule on the member PC for the lab attacker subnet. Replace the example CIDR and port as needed.
        </Typography>
        <CodeBlock value={[
          "New-NetFirewallRule `",
          '  -DisplayName "Authorized Juice Shop 3002" `',
          "  -Direction Inbound `",
          "  -Protocol TCP `",
          "  -LocalPort 3002 `",
          "  -RemoteAddress 172.16.22.0/24 `",
          "  -Action Allow"
        ].join("\n")} />
        <Alert severity="error" sx={{ mt: 2 }}>
          The rule is only a host control. VLAN/router ACLs should also prevent unauthorized devices from reaching the vulnerable target.
        </Alert>
      </>
    )
  },
  {
    label: "Juice logs",
    title: "Verify the logging proxy creates web JSONL",
    body: (
      <>
        <Typography sx={bodySx}>
          The Juice logging proxy should remain the browser-facing entry point. It sends the upstream application traffic to Juice Shop and writes JSON request records to <code>collector/data/web-access-juice.jsonl</code> through the Compose bind mount.
        </Typography>
        <CodeBlock value={"Get-Content .\\collector\\data\\web-access-juice.jsonl -Tail 10"} />
        <Typography sx={bodySx}>
          Generate traffic by browsing or attacking Juice Shop, then confirm records contain <code>source_type=web_server</code>, the member hostname, remote address, URL, HTTP method/status, and user agent.
        </Typography>
        <Alert severity="info" sx={{ mt: 2 }}>
          The backend does not need Docker port 3002 forwarded to secure-edge 443. Those ports have different purposes: 3002 is user/attacker access, while 443 delivers collector telemetry to CyberCore.
        </Alert>
      </>
    )
  },
  {
    label: "Log collector",
    title: "Tail Juice logs with the member agent",
    body: (
      <>
        <Typography sx={bodySx}>
          The member PC's enrolled Fluent Bit already uses a managed Windows tail input for <code>collector\data\web-access-*.jsonl</code>, which includes <code>web-access-juice.jsonl</code>.
        </Typography>
        <CodeBlock value={[
          "SIEM_HOST=<CyberCore LAN IP or DNS>",
          "SIEM_PORT=443",
          "SIEM_TLS=on",
          "SIEM_TLS_VERIFY=on",
          "SIEM_CA_CERT=<server certificate or trusted CA>",
          "SIEM_CLIENT_CERT=<member unique agent.crt>",
          "SIEM_CLIENT_KEY=<member unique agent.key>",
          "AGENT_KEY=<member enrollment key>",
          "AGENT_ID=<member agent ID>",
          "AGENT_HOSTNAME=<member unique hostname>"
        ].join("\n")} />
        <Alert severity="warning" sx={{ mt: 2 }}>
          This setup requires Docker, the logging proxy, JSONL volume, and Fluent Bit to be on a host that Fluent Bit can read. If Docker runs on another PC, do not assume another collector can see the bind-mounted file; ship/shared-mount the log or collect it from that Docker host.
        </Alert>
      </>
    )
  },
  {
    label: "Juice verify",
    title: "Verify user access and central telemetry",
    body: (
      <>
        <Typography sx={bodySx}>Restart/check the member collector and verify its status:</Typography>
        <CodeBlock value={"Restart-Service MatekkFluentBit\nGet-Service MatekkFluentBit"} />
        <Typography sx={bodySx}>
          Check the central server/Collector Management and confirm:
        </Typography>
        <CodeBlock value={[
          "1. Authorized attacker PC can open http://<member-PC-IP>:3002",
          "2. web-access-juice.jsonl receives requests",
          "3. Fluent Bit tails web-access-*.jsonl",
          "4. /api/events/fluent-bit returns HTTP 200",
          "5. Collector Management shows the unique member agent",
          "6. Web logs normalize with source_type=web_server"
        ].join("\n")} />
        <Alert severity="success" sx={{ mt: 2 }}>
          3002 and 443 are independent paths: 3002 is vulnerable-app access; 443 is encrypted/mTLS collector delivery.
        </Alert>
      </>
    )
  }
];

export default function LanSetupTutorial({ onOpenPalette }) {
  const { connected } = useLiveConnection();
  const [activeStep, setActiveStep] = useState(0);
  const [completed, setCompleted] = useState(() => new Set());
  const step = steps[activeStep];

  function go(next) {
    setActiveStep(next);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function completeAndContinue() {
    setCompleted(current => new Set([...current, activeStep]));
    if (activeStep < steps.length - 1) go(activeStep + 1);
  }

  return (
    <Layout title="LAN Setup Tutorial" subtitle="A guided, step-by-step device enrollment checklist" connected={connected} onOpenPalette={onOpenPalette}>
      <Box sx={{ width: "100%", maxWidth: 1040, mx: "auto" }}>
        <Panel title="Device setup guide" meta={`${activeStep + 1} of ${steps.length}`} source="live" sx={{ mb: 2 }}>
          <LinearProgress variant="determinate" value={((activeStep + 1) / steps.length) * 100} sx={{ mb: 2.5, borderRadius: 99 }} />
          <TextField
            select fullWidth size="small" label="Step" value={activeStep}
            onChange={event => go(Number(event.target.value))}
            sx={{ display: { md: "none" } }}
          >
            {steps.map((item, index) => (
              <MenuItem key={item.label} value={index}>{index + 1}. {item.label}{completed.has(index) ? " (done)" : ""}</MenuItem>
            ))}
          </TextField>
          <Stepper activeStep={activeStep} alternativeLabel sx={{ display: { xs: "none", md: "flex" }, mb: 1, "& .MuiStepLabel-label": { mt: 0.75, fontSize: 11 } }}>
            {steps.map((item, index) => (
              <Step key={item.label} completed={completed.has(index)}>
                <StepButton onClick={() => go(index)}>
                  <StepLabel>{item.label}</StepLabel>
                </StepButton>
              </Step>
            ))}
          </Stepper>
        </Panel>

        <Panel title={step.title} meta={`Step ${activeStep + 1}`} source="live" sx={{ minHeight: 430 }}>
          {step.body}
          <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mt: 3, pt: 2, borderTop: `1px solid ${colors.panelBorder}` }}>
            <Button variant="text" startIcon={<ArrowBackIcon />} disabled={activeStep === 0} onClick={() => go(activeStep - 1)}>Back</Button>
            {activeStep < steps.length - 1 ? (
              <Button variant="contained" endIcon={<ArrowForwardIcon />} onClick={completeAndContinue}>Complete & continue</Button>
            ) : (
              <Button variant="contained" startIcon={<CheckIcon />} onClick={() => setCompleted(current => new Set([...current, activeStep]))}>Finish guide</Button>
            )}
          </Stack>
        </Panel>

        <Alert severity="warning" sx={{ mt: 2 }}>
          Replace example addresses, paths, hostnames, and certificate names for the target network. Never publish enrollment keys or private agent keys.
        </Alert>
      </Box>
    </Layout>
  );
}
