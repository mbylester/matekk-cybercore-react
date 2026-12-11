import { Alert } from "@mui/material";

export default function DemoDataBanner({ source = "recorded", sx }) {
  if (source !== "demo") return null;
  return (
    <Alert severity="warning" role="status" sx={sx}>
      Showing demo data: backend unavailable. This data is not live or persisted.
    </Alert>
  );
}
