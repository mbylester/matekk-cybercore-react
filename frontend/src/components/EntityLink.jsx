import { Box } from "@mui/material";
import { useEntity } from "../context/Entity.jsx";
import { isEntity } from "../lib/entity.js";
import { colors } from "../theme.js";

// Clickable IP / host / domain / hash. Opens the Entity 360 drawer.
export default function EntityLink({
  value,
  entityType,
  children,
  color = colors.accent
}) {
  const { open } = useEntity();
  if (!isEntity(value)) return <span>{value}</span>;
  return (
    <Box component="span" title="Open Entity 360" onClick={e => { e.stopPropagation(); open(value, entityType); }}
      sx={{ fontFamily: "ui-monospace, Consolas, monospace", fontSize: "0.95em", color, cursor: "pointer", borderBottom: "1px dashed transparent",
        "&:hover": { borderBottomColor: color } }}>
      {children ?? value}
    </Box>
  );
}
