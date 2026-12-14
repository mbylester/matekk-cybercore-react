import { useEffect, useState } from "react";
import { Alert, Button, Grid, Stack, Typography } from "@mui/material";
import HubIcon from "@mui/icons-material/HubOutlined";
import OpenInNewIcon from "@mui/icons-material/OpenInNewOutlined";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import { api } from "../api/client.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

const externalTool = (envName, fallback) => {
  const value = import.meta.env[envName];
  return typeof value === "string" && value.trim() ? value.trim() : fallback;
};

export default function Integrations({ onOpenPalette }) {
  const [status, setStatus] = useState(null);
  const [error, setError] = useState("");
  const { connected } = useLiveConnection();

  useEffect(() => {
    api.integrationStatus()
      .then(setStatus)
      .catch(loadError => setError(loadError instanceof Error ? loadError.message : "Could not load integration status."));
  }, []);

  const providers = [
    {
      name: "AbuseIPDB",
      category: "Threat intelligence",
      configured: status?.threatIntel?.configured,
      description: "Explicit lookups of public IPs only. Requests include the selected IP and are cached for 24 hours.",
      setup: "Set ABUSEIPDB_API_KEY in backend/.env. No indicator is submitted automatically."
    },
    {
      name: "VirusTotal",
      category: "Threat intelligence",
      configured: status?.threatIntel?.providers?.virustotal?.configured,
      description: "Explicit lookups of public IP reports only. Reputation and vendor detections are shown separately and cached for 24 hours.",
      setup: "Set VIRUSTOTAL_API_KEY in backend/.env. No indicator is submitted automatically."
    },
    {
      name: "shuffle",
      category: "Response orchestration",
      configured: status?.response?.configured,
      description: "Confirmed IP-block and managed-host isolation requests are sent to a configured shuffle webhook.",
      setup: status?.response?.configurationError || "Webhook is configured. Each action requires analyst authorization, a reason, and typing EXECUTE."
    }
  ];

  const tools = [
    {
      name: "Graylog",
      category: "Log management",
      url: externalTool("VITE_GRAYLOG_URL", "http://localhost:9000"),
      description: "Optional centralized log search, pipelines, retention, and RBAC. Fluent Bit GELF dual-shipping is currently disabled; CyberCore remains the detection authority.",
      setup: "Start with: docker compose --profile logmgmt up -d. Default local login: admin / admin (change before non-lab use)."
    },
    {
      name: "Velociraptor",
      category: "DFIR / endpoint hunting",
      url: externalTool("VITE_VELOCIRAPTOR_URL", "https://localhost:8889"),
      description: "Endpoint triage, artifact collection, and threat hunting. Use it to collect evidence for CyberCore alerts/cases; agent enrollment is per endpoint.",
      setup: "Start with: docker compose --profile dfir up -d. GUI uses local-lab basic auth (admin / admin); enroll agents against the host frontend address."
    }
  ];

  return (
    <Layout title="Integrations" subtitle="Threat intel, response actions, and external SOC tools" connected={connected} onOpenPalette={onOpenPalette}>
      <Alert severity="info" sx={{ mb: 2 }}>
        Provider credentials stay on the backend. Public-IP lookups are user initiated; private and non-public IPs are rejected. shuffle accepts workflow requests, but its execution and target state must be verified in shuffle and the managed control.
      </Alert>
      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}
      <Grid container spacing={2}>
        {providers.map(provider => (
          <Grid item xs={12} md={6} key={provider.name}>
            <Panel>
              <Stack direction="row" justifyContent="space-between" alignItems="flex-start" gap={2}>
                <div>
                  <Typography sx={{ fontSize: 10.5, color: colors.accent, fontWeight: 800, letterSpacing: "0.08em" }}>
                    {provider.category.toUpperCase()}
                  </Typography>
                  <Typography sx={{ mt: 0.4, fontSize: 17, fontWeight: 700 }}>{provider.name}</Typography>
                </div>
                <Typography role="status" sx={{ color: provider.configured ? colors.ok : colors.warn, fontSize: 12, fontWeight: 700 }}>
                  {provider.configured ? "CONFIGURED" : status ? "NOT CONFIGURED" : "CHECKING"}
                </Typography>
              </Stack>
              <Typography sx={{ mt: 1.5, fontSize: 13, color: colors.textDim }}>{provider.description}</Typography>
              <Typography sx={{ mt: 1, fontSize: 12, color: colors.textFaint }}>{provider.setup}</Typography>
            </Panel>
          </Grid>
        ))}

        {tools.map(tool => (
          <Grid item xs={12} md={6} key={tool.name}>
            <Panel>
              <Stack direction="row" justifyContent="space-between" alignItems="flex-start" gap={2}>
                <div>
                  <Typography sx={{ fontSize: 10.5, color: colors.accent, fontWeight: 800, letterSpacing: "0.08em" }}>
                    {tool.category.toUpperCase()}
                  </Typography>
                  <Typography sx={{ mt: 0.4, fontSize: 17, fontWeight: 700 }}>{tool.name}</Typography>
                </div>
                <Button
                  size="small"
                  variant="outlined"
                  endIcon={<OpenInNewIcon sx={{ fontSize: 14 }} />}
                  href={tool.url}
                  target="_blank"
                  rel="noreferrer"
                  sx={{ borderColor: colors.panelBorder, color: colors.text, whiteSpace: "nowrap" }}
                >
                  Open
                </Button>
              </Stack>
              <Typography sx={{ mt: 1.5, fontSize: 13, color: colors.textDim }}>{tool.description}</Typography>
              <Typography sx={{ mt: 1, fontSize: 12, color: colors.textFaint }}>{tool.setup}</Typography>
              <Typography sx={{ mt: 0.8, fontSize: 11, color: colors.textFaint, wordBreak: "break-all" }}>
                {tool.url}
              </Typography>
            </Panel>
          </Grid>
        ))}

        <Grid item xs={12}>
          <Panel>
            <Stack direction="row" gap={1} alignItems="center">
              <HubIcon sx={{ color: colors.accent }} />
              <Typography sx={{ fontSize: 14, fontWeight: 700 }}>Integration model</Typography>
            </Stack>
            <Typography sx={{ mt: 0.8, fontSize: 12, color: colors.textFaint }}>
              CyberCore owns detection, alerting, case workflow, and raw log search. Graylog remains an optional log-search/retention layer, but current collector profiles do not dual-ship events; Velociraptor is the DFIR/evidence layer (link hunt/flow evidence back into cases).
            </Typography>
          </Panel>
        </Grid>
      </Grid>
    </Layout>
  );
}
