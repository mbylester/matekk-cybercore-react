import { Box } from "@mui/material";
import { useEntity } from "../context/Entity.jsx";
import { isEntity } from "../lib/entity.js";
import { colors } from "../theme.js";

// Clickable IP / host / domain / hash. Opens the Entity 360 drawer.
export default function EntityLink({ value, children }) {
  const { open } = useEntity();
  if (!isEntity(value)) return <span>{value}</span>;
  return (
    <Box component="span" title="Open Entity 360" onClick={e => { e.stopPropagation(); open(value); }}
      sx={{ fontFamily: "ui-monospace, Consolas, monospace", fontSize: "0.95em", color: colors.accent, cursor: "pointer", borderBottom: "1px dashed transparent",
        "&:hover": { borderBottomColor: colors.accent } }}>
      {children ?? value}
    </Box>
  );
}
