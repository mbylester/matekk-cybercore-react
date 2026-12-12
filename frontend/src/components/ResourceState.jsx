import { Alert, Box, Button, Skeleton, Stack, Typography } from "@mui/material";
import { colors } from "../theme.js";
import DemoDataBanner from "./DemoDataBanner.jsx";

export default function ResourceState({
  loading = false,
  error = null,
  errorCode = null,
  source = "recorded",
  onRetry,
  empty = false,
  emptyMessage = "No data available",
  children
}) {
  return (
    <Stack spacing={1}>
      <DemoDataBanner source={source} />
      {loading ? (
        <Box aria-label="Loading data" sx={{ py: 1 }}>
          <Skeleton height={34} />
          <Skeleton height={34} />
          <Skeleton height={34} width="72%" />
        </Box>
      ) : error ? (
        <Alert
          severity={errorCode === "directory_not_configured" ? "warning" : "error"}
          role="alert"
          action={onRetry && <Button color="inherit" size="small" onClick={onRetry}>Retry</Button>}
        >
          {errorCode === "directory_not_configured" && (
            <Typography component="strong" sx={{ display: "block" }}>User directory not configured</Typography>
          )}
          {error}
        </Alert>
      ) : empty ? (
        <Typography role="status" sx={{ py: 3, textAlign: "center", color: colors.textFaint, fontSize: 13 }}>
          {emptyMessage}
        </Typography>
      ) : children}
    </Stack>
  );
}
