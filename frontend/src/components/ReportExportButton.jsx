import { useState } from "react";
import { Button, CircularProgress } from "@mui/material";
import DownloadIcon from "@mui/icons-material/DownloadRounded";
import { socApi } from "../services/socApi.js";
import { useToast } from "../context/Toast.jsx";

export default function ReportExportButton({
  reportType,
  options = {},
  filename,
  label = "Export PDF",
  size = "small",
  variant = "outlined"
}) {
  const [loading, setLoading] = useState(false);
  const toast = useToast();

  async function exportReport() {
    if (loading) return;
    setLoading(true);
    try {
      const result = await socApi.exportPDF(reportType, options);
      if (!result.data) {
        toast(result.error || "Report export returned no file.", { severity: "error" });
        return;
      }

      const url = URL.createObjectURL(result.data);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      toast(
        result.source === "demo"
          ? "Downloaded a watermarked sample report. It does not contain your data."
          : "Report downloaded.",
        { severity: result.source === "demo" ? "warning" : "success" }
      );
    } catch (error) {
      toast(error instanceof Error ? error.message : "Could not export the report.", { severity: "error" });
    } finally {
      setLoading(false);
    }
  }

  return (
    <Button
      size={size}
      variant={variant}
      startIcon={loading ? <CircularProgress size={14} /> : <DownloadIcon />}
      onClick={() => void exportReport()}
      disabled={loading}
    >
      {loading ? "Preparing…" : label}
    </Button>
  );
}
