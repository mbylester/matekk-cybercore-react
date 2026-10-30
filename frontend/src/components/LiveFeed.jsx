import { memo, useEffect, useRef } from "react";
import { Box } from "@mui/material";
import EntityLink from "./EntityLink.jsx";
import { colors } from "../theme.js";
import DataSourceBadge from "./DataSourceBadge.jsx";

const tagColor = (level) => level === "crit" ? colors.crit : level === "warn" ? colors.warn : colors.accent;

export default function LiveFeed({ lines, height = 168, onSelect }) {
  const boxRef = useRef(null);

  useEffect(() => {
    if (boxRef.current) boxRef.current.scrollTop = boxRef.current.scrollHeight;
  }, [lines]);

  return (
    <Box
      ref={boxRef}
      sx={{
        bgcolor: colors.terminal, border: `1px solid ${colors.panelBorder}`, borderRadius: "12px",
        p: "14px 16px", fontFamily: "'SFMono-Regular', Consolas, monospace", fontSize: 12,
        lineHeight: 1.9, height, overflowY: "auto"
      }}
    >
      {lines.length === 0 && <Box sx={{ color: colors.textFaint }}>Waiting for live events…</Box>}
      {lines.map((l, i) => (
        <Box key={l.id || i} onClick={() => onSelect?.(l)} sx={{ color: colors.textDim, whiteSpace: "pre-wrap", display: "flex", alignItems: "flex-start", gap: 0.8, cursor: onSelect ? "pointer" : "default", "&:hover": onSelect ? { bgcolor: "rgba(var(--accent-rgb),0.06)" } : {} }}>
          <Box sx={{ flex: 1 }}><Box component="span" sx={{ color: tagColor(l.level) }}>[{l.tag}]</Box> {l.text.split(/(\b\d{1,3}(?:\.\d{1,3}){3}\b)/).map((p, k) => (k % 2 ? <EntityLink key={k} value={p} /> : p))}</Box>
          <DataSourceBadge type={l.source === "live" ? "live" : "demo"} />
        </Box>
      ))}
    </Box>
  );
}

export default memo(LiveFeed);
