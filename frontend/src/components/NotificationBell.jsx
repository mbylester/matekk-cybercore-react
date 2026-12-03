import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Alert, IconButton, Badge, Popover, Box, Typography, Button, Stack } from "@mui/material";
import BellIcon from "@mui/icons-material/NotificationsNoneOutlined";
import { api } from "../api/client.js";
import { useLiveEvents } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

const lvl = l => (l === "crit" ? colors.crit : l === "warn" ? colors.warn : colors.accent);

export default function NotificationBell() {
  const { lines = [] } = useLiveEvents() || {};
  const navigate = useNavigate();
  const seenObjects = useRef(new WeakSet());
  const seenIds = useRef(new Set());
  const [anchor, setAnchor] = useState(null);
  const [slaNotifications, setSlaNotifications] = useState([]);
  const [loadError, setLoadError] = useState("");
  const [, bump] = useState(0);
  useEffect(() => {
    let active = true;
    api.caseSlaNotifications()
      .then(items => {
        if (!active) return;
        setSlaNotifications(items);
        setLoadError("");
      })
      .catch(error => {
        if (active) setLoadError(error instanceof Error ? error.message : "Could not load SLA alerts.");
      });
    return () => { active = false; };
  }, []);

  const liveNotifications = lines.filter(line => line.level);
  const byId = new Map();
  slaNotifications.forEach(item => byId.set(item.notificationKey, {
    ...item,
    level: item.severity,
    tag: "SLA",
    text: item.message,
    notification_id: item.notificationKey
  }));
  liveNotifications.forEach(item => {
    if (item.notification_id) byId.set(item.notification_id, item);
  });
  const important = [...byId.values(), ...liveNotifications.filter(item => !item.notification_id)];
  const isSeen = item => item.notification_id
    ? seenIds.current.has(item.notification_id)
    : seenObjects.current.has(item);
  const unread = important.filter(item => !isSeen(item)).length;
  const markRead = () => {
    important.forEach(item => {
      if (item.notification_id) seenIds.current.add(item.notification_id);
      else seenObjects.current.add(item);
    });
    bump(n => n + 1);
  };
  const openNotification = item => {
    setAnchor(null);
    if (item.notification_id?.startsWith("case_detection_action:")) {
      navigate("/tasks");
    } else if (item.caseId) {
      navigate(`/cases?case=${encodeURIComponent(item.caseId)}`);
    }
  };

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
        {loadError && <Alert severity="warning" sx={{ mb: 1 }}>Could not load saved SLA alerts: {loadError}</Alert>}
        <Box sx={{ maxHeight: 320, overflowY: "auto" }}>
          {important.length === 0 && <Typography sx={{ fontSize: 13, color: colors.textFaint, p: 1 }}>No SLA alerts or critical live events.</Typography>}
          {[...important].reverse().slice(0, 12).map((item, i) => (
            <Box
              key={item.notification_id || `${item.tag}-${item.ts}-${i}`}
              onClick={() => openNotification(item)}
              role={item.caseId ? "button" : undefined}
              tabIndex={item.caseId ? 0 : undefined}
              onKeyDown={event => {
                if (item.caseId && (event.key === "Enter" || event.key === " ")) openNotification(item);
              }}
              sx={{
                p: "8px 6px",
                borderBottom: `1px solid ${colors.panelBorder}`,
                opacity: isSeen(item) ? 0.55 : 1,
                cursor: item.caseId ? "pointer" : "default",
                "&:hover": item.caseId ? { bgcolor: colors.bgSoft } : undefined
              }}
            >
              <Typography sx={{ fontSize: 11, fontWeight: 800, color: lvl(item.level), textTransform: "capitalize" }}>{item.tag}</Typography>
              <Typography sx={{ fontSize: 12.5 }}>{item.text}</Typography>
            </Box>
          ))}
        </Box>
      </Popover>
    </>
  );
}
