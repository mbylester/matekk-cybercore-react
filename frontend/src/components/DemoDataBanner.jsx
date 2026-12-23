import { Alert } from "@mui/material";

export default function DemoDataBanner({ source = "recorded", sx }) {
  if (source !== "demo") return null;
  return (
    <Alert severity="warning" role="status" sx={sx}>
      The server can’t be reached, so this page shows demo data. It is not live and won’t be saved.
    </Alert>
  );
}
