import { Alert } from "@mui/material";

export default function DataSourceNotice({ children, sx }) {
  return (
    <Alert severity="warning" variant="outlined" sx={{ mb: 2, alignItems: "center", ...sx }}>
      {children}
    </Alert>
  );
}
