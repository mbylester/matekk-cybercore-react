import { Box, Tooltip } from "@mui/material";
import { colors } from "../theme.js";
import Sparkline from "./Sparkline.jsx";
import ResourceState from "./ResourceState.jsx";

export default function HostSparkline({
  data = [],
  label = "Recent activity",
  loading = false,
  error = null,
  errorCode = null,
  source = "recorded",
  onRetry,
  color = colors.accent
}) {
  return (
    <Box sx={{ minWidth: 92 }}>
      <ResourceState
        loading={loading}
        error={error}
        errorCode={errorCode}
        source={source}
        onRetry={onRetry}
        empty={data.length < 2}
        emptyMessage="No trend"
      >
        <Tooltip title={label}>
          <Box aria-label={label}>
            <Sparkline data={data} color={color} width={90} height={30} />
          </Box>
        </Tooltip>
      </ResourceState>
    </Box>
  );
}
