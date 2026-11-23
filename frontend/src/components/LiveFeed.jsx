import { memo, useEffect, useRef } from "react";
import { Box } from "@mui/material";
import EntityLink from "./EntityLink.jsx";
import { colors } from "../theme.js";

const tagColor = (level) => level === "crit" ? colors.crit : level === "warn" ? colors.warn : colors.terminalAccent;

function LiveFeed({ lines, height = 168 }) {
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
        lineHeight: 1.9, height, overflowY: "auto", color: colors.terminalTextDim
      }}
    >
      {lines.length === 0 && <Box sx={{ color: colors.terminalTextDim }}>Waiting for live events…</Box>}
      {lines.map((l, i) => (
        <Box key={i} sx={{ color: colors.terminalTextDim, whiteSpace: "pre-wrap" }}>
          <Box component="span" sx={{ color: tagColor(l.level) }}>[{l.tag}]</Box> {l.text.split(/(\b\d{1,3}(?:\.\d{1,3}){3}\b)/).map((p, k) => (k % 2 ? <EntityLink key={k} value={p} color={colors.terminalAccent} /> : p))}
        </Box>
      ))}
    </Box>
  );
}

export default memo(LiveFeed);
