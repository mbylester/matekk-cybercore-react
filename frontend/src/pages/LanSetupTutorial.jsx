import { useState } from "react";
import {
  Alert,
  Box,
  Button,
  LinearProgress,
  Stack,
  Step,
  StepButton,
  StepLabel,
  Stepper,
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
          On the CyberCore server, identify the IPv4 address of the LAN adapter. The examples use <b>172.16.22.4</b>; replace it with the server's actual address.
        </Typography>
        <CodeBlock value={"ipconfig"} />
        <Typography sx={bodySx}>From the new device, test TCP access to secure edge HTTPS:</Typography>
        <CodeBlock value={"Test-NetConnection 172.16.22.4 -Port 443"} />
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
          The HTTPS certificate SAN must match the IP or DNS name used to open CyberCore. For IP access, it should include <code>IP:172.16.22.4</code>.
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
        <Typography sx={bodySx}>Open <code>https://172.16.22.4/</code> from the new device.</Typography>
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
    title: "Install Fluent Bit on Windows",
    body: (
      <>
        <Typography sx={bodySx}>Copy the repository/collector package and required enrollment/PKI files to the endpoint, then open elevated PowerShell in the repository.</Typography>
        <CodeBlock value={[
          ".\\collector\\Install-Agent-Windows.ps1",
          "  -EnrollmentResponsePath C:\\path\\to\\agent-enrollment.json",
          "  -SiemHost 172.16.22.4",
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
      </>
    )
  },
  {
    label: "Verification",
    title: "Verify the collector is delivering",
    body: (
      <>
        <Typography sx={bodySx}>Start/restart the Windows service and check it:</Typography>
        <CodeBlock value={"Restart-Service MatekkFluentBit\nGet-Service MatekkFluentBit"} />
        <Typography sx={bodySx}>
          Open <b>Collector Management</b> on the central system and confirm the endpoint appears active. Server logs should show HTTP 200 for <code>/api/events/fluent-bit</code>.
        </Typography>
        <Alert severity="success" sx={{ mt: 2 }}>
          HTTP 200 confirms TLS and credentials are working. Use 401/403 logs to distinguish agent-key, hostname/header, or mTLS failures.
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
          <Stepper activeStep={activeStep} alternativeLabel sx={{ mb: 1, "& .MuiStepLabel-label": { mt: 0.75, fontSize: 11 } }}>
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
