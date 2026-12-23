import { Link as RouterLink, useLocation } from "react-router-dom";
import { Box, Button, Paper, Stack, Typography } from "@mui/material";
import Layout from "../components/Layout.jsx";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

export default function NotFound({ onOpenPalette }) {
  const { connected } = useLiveConnection();
  const { pathname } = useLocation();
  return (
    <Layout title="Page not found" connected={connected} onOpenPalette={onOpenPalette}>
      <Paper sx={{ p: { xs: 2.5, sm: 4 }, maxWidth: 640, borderRadius: "16px" }}>
        <Typography sx={{ fontSize: 15, lineHeight: 1.6, color: colors.text }}>
          There is no page at{" "}
          <Box component="span" sx={{ fontFamily: "ui-monospace, Consolas, monospace", color: colors.accent, overflowWrap: "anywhere" }}>{pathname}</Box>
        </Typography>
        <Typography sx={{ mt: 1, fontSize: 13.5, lineHeight: 1.6, color: colors.textDim }}>
          The address may be mistyped, or the page may have moved. Nothing was changed.
        </Typography>
        <Stack direction={{ xs: "column", sm: "row" }} gap={1.2} sx={{ mt: 2.5 }}>
          <Button component={RouterLink} to="/" variant="contained">Go to the dashboard</Button>
          <Button variant="outlined" onClick={onOpenPalette}>Find a page</Button>
        </Stack>
      </Paper>
    </Layout>
  );
}
