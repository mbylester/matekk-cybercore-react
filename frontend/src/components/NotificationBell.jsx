import { useRef, useState } from "react";
import { IconButton, Badge, Popover, Box, Typography, Button, Stack } from "@mui/material";
import BellIcon from "@mui/icons-material/NotificationsNoneOutlined";
import { useLiveEvents } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

const lvl = l => (l === "crit" ? colors.crit : l === "warn" ? colors.warn : colors.accent);

export default function NotificationBell() {
  const { lines = [] } = useLiveEvents() || {};
  const seen = useRef(new WeakSet());
  const [anchor, setAnchor] = useState(null);
  const [, bump] = useState(0);
  const important = lines.filter(l => l.level);
  const unread = important.filter(l => !seen.current.has(l)).length;
  const markRead = () => { important.forEach(l => seen.current.add(l)); bump(n => n + 1); };

  return (
    <>
      <IconButton size="small" onClick={e => setAnchor(e.currentTarget)} sx={{ color: colors.textDim, border: `1px solid ${colors.panelBorder}`, bgcolor: colors.panel }}>
        <Badge badgeContent={unread} color="error" max={9}><BellIcon fontSize="small" /></Badge>
      </IconButton>
      <Popover open={!!anchor} anchorEl={anchor} onClose={() => setAnchor(null)} anchorOrigin={{ vertical: "bottom", horizontal: "right" }} transformOrigin={{ vertical: "top", horizontal: "right" }}
        PaperProps={{ sx: { width: 360, mt: 1, p: 1.5 } }}>
        <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mb: 1 }}>
          <Typography sx={{ fontWeight: 700 }}>Notifications</Typography>
          <Button size="small" onClick={markRead} disabled={!unread}>Mark all read</Button>
        </Stack>
        <Box sx={{ maxHeight: 320, overflowY: "auto" }}>
          {important.length === 0 && <Typography sx={{ fontSize: 13, color: colors.textFaint, p: 1 }}>No warnings yet. Critical and warning events appear here.</Typography>}
          {[...important].reverse().slice(0, 12).map((l, i) => (
            <Box key={i} sx={{ p: "8px 6px", borderBottom: `1px solid ${colors.panelBorder}`, opacity: seen.current.has(l) ? 0.55 : 1 }}>
              <Typography sx={{ fontSize: 11, fontWeight: 800, color: lvl(l.level), textTransform: "capitalize" }}>{l.tag}</Typography>
              <Typography sx={{ fontSize: 12.5 }}>{l.text}</Typography>
            </Box>
          ))}
        </Box>
      </Popover>
    </>
  );
}
