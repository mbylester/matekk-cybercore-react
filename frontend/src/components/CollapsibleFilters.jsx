import { useId, useState } from "react";
import { Box, Button, Collapse, useMediaQuery } from "@mui/material";
import TuneIcon from "@mui/icons-material/TuneOutlined";
import ExpandMoreIcon from "@mui/icons-material/ExpandMoreRounded";
import { colors } from "../theme.js";

export const usePhoneFilters = () => useMediaQuery(theme => theme.breakpoints.down("md"), { noSsr: true });

// On phones the filters fold behind one button, so the results come first.
// On wider screens the children are shown as they are.
export default function CollapsibleFilters({ activeCount = 0, children }) {
  const phone = usePhoneFilters();
  const [open, setOpen] = useState(false);
  const id = useId();
  if (!phone) return children;
  return (
    <Box sx={{ minWidth: 0 }}>
      <Button
        fullWidth
        size="small"
        aria-expanded={open}
        aria-controls={id}
        aria-label={activeCount ? `Filters, ${activeCount} active` : "Filters"}
        onClick={() => setOpen(value => !value)}
        startIcon={<TuneIcon />}
        endIcon={<ExpandMoreIcon sx={{ transform: open ? "rotate(180deg)" : "none" }} />}
        sx={{
          minHeight: 40, justifyContent: "flex-start", color: activeCount ? colors.accent : colors.text,
          border: `1px solid ${activeCount ? colors.accent : colors.panelBorder}`, "& .MuiButton-endIcon": { ml: "auto" }
        }}
      >
        Filters{activeCount ? ` (${activeCount})` : ""}
      </Button>
      <Collapse in={open} id={id} unmountOnExit>
        <Box sx={{ pt: 1.5 }}>{children}</Box>
      </Collapse>
    </Box>
  );
}
