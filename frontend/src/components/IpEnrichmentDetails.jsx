import { Box, Button, Chip, Grid, Stack, Typography } from "@mui/material";
import { colors } from "../theme.js";

function displayValue(value) {
  if (value === null || value === undefined || value === "") return "Not reported";
  return String(value);
}

function displayDate(value, unixSeconds = false) {
  if (value === null || value === undefined || value === "") return "Not reported";
  const date = unixSeconds ? new Date(value * 1000) : new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}

function Detail({ label, value }) {
  return (
    <Grid item xs={12} sm={6} md={4}>
      <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>{label}</Typography>
      <Typography sx={{ fontSize: 12.5, fontWeight: 600, overflowWrap: "anywhere" }}>
        {displayValue(value)}
      </Typography>
    </Grid>
  );
}

export default function IpEnrichmentDetails({ result }) {
  const evidence = result.evidence || {};
  const isVirusTotal = result.source === "VirusTotal";
  const stats = evidence.lastAnalysisStats || {};
  const details = isVirusTotal
    ? [
        { label: "Reputation", value: evidence.reputation },
        { label: "Malicious engines", value: stats.malicious },
        { label: "Suspicious engines", value: stats.suspicious },
        { label: "Harmless engines", value: stats.harmless },
        { label: "Undetected engines", value: stats.undetected },
        { label: "Country", value: evidence.country },
        { label: "ASN", value: evidence.asn },
        { label: "AS owner", value: evidence.asOwner },
        { label: "Network range", value: evidence.network },
        { label: "Regional registry", value: evidence.regionalInternetRegistry },
        { label: "Last analysis", value: displayDate(evidence.lastAnalysisDate, true) }
      ]
    : [
        { label: "Abuse confidence", value: `${result.confidence}/100` },
        { label: "Country", value: evidence.countryCode },
        { label: "IP version", value: evidence.ipVersion },
        { label: "ISP", value: evidence.isp },
        { label: "Usage type", value: evidence.usageType },
        { label: "Domain", value: evidence.domain },
        { label: "Reports", value: evidence.totalReports },
        { label: "Last reported", value: displayDate(evidence.lastReportedAt) },
        {
          label: "Provider-whitelisted",
          value: evidence.isWhitelisted === true
            ? "Yes"
            : evidence.isWhitelisted === false ? "No" : undefined
        }
      ];

  return (
    <Box sx={{ mt: 1.5, p: 1.5, borderRadius: "10px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
      <Stack direction="row" justifyContent="space-between" alignItems="center" gap={1} flexWrap="wrap">
        <Box>
          <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>IP address</Typography>
          <Typography sx={{ fontSize: 14, fontWeight: 700, fontFamily: "ui-monospace, Consolas, monospace", overflowWrap: "anywhere" }}>
            {result.indicator}
          </Typography>
        </Box>
        <Stack direction="row" gap={0.7} alignItems="center">
          <Chip size="small" label={result.source} variant="outlined" />
          <Chip size="small" label={result.cached ? "Cached" : "Live lookup"} color={result.cached ? "default" : "success"} variant="outlined" />
        </Stack>
      </Stack>

      <Grid container spacing={1.4} sx={{ mt: 0.4 }}>
        {details.map(detail => (
          <Detail key={detail.label} label={detail.label} value={detail.value} />
        ))}
      </Grid>

      {isVirusTotal && evidence.tags?.length > 0 && (
        <Box sx={{ mt: 1.2 }}>
          <Typography sx={{ fontSize: 10.5, color: colors.textFaint, mb: 0.5 }}>VirusTotal tags</Typography>
          <Stack direction="row" gap={0.5} flexWrap="wrap">
            {evidence.tags.map(tag => <Chip key={tag} size="small" label={tag} variant="outlined" />)}
          </Stack>
        </Box>
      )}

      <Typography sx={{ mt: 1.2, fontSize: 10.5, color: colors.textFaint }}>
        Looked up {displayDate(result.lookedUpAt)} · expires {displayDate(result.expiresAt)}
      </Typography>

      {isVirusTotal && (
        <Button
          component="a"
          href={`https://www.virustotal.com/gui/ip-address/${encodeURIComponent(result.indicator)}`}
          target="_blank"
          rel="noopener noreferrer"
          size="small"
          sx={{ mt: 0.8, px: 0 }}
        >
          Open VirusTotal report
        </Button>
      )}
    </Box>
  );
}
