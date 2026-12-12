import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Alert, IconButton, Badge, Popover, Box, Typography, Button, Stack } from "@mui/material";
import BellIcon from "@mui/icons-material/NotificationsNoneOutlined";
import { api } from "../api/client.js";
import { socApi } from "../services/socApi.js";
import { useLiveEvents } from "../context/LiveContext.jsx";
import { useToast } from "../context/Toast.jsx";
import { colors } from "../theme.js";
import DemoDataBanner from "./DemoDataBanner.jsx";
import {
  notificationRefreshDelta,
  shouldPollNotifications
} from "./notificationBehavior.js";

const lvl = l => (l === "crit" ? colors.crit : l === "warn" ? colors.warn : colors.accent);

export default function NotificationBell() {
  const { lines = [] } = useLiveEvents() || {};
  const navigate = useNavigate();
  const seenObjects = useRef(new WeakSet());
  const seenIds = useRef(new Set());
  const savedSearchIds = useRef(new Set());
  const savedSearchNotificationsInitialized = useRef(false);
  const [anchor, setAnchor] = useState(null);
  const [slaNotifications, setSlaNotifications] = useState([]);
  const [savedSearchNotifications, setSavedSearchNotifications] = useState([]);
  const [savedSearchSource, setSavedSearchSource] = useState("live");
  const [loadError, setLoadError] = useState("");
  const [, bump] = useState(0);
  const toast = useToast();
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
    const refreshSavedSearchNotifications = async () => {
      const response = await socApi.getSavedSearchNotifications();
      if (!active) return;
      setSavedSearchSource(response.source);
      if (response.error) {
        setLoadError(response.error);
        return;
      }
      const items = response.data || [];
      const delta = notificationRefreshDelta(
        savedSearchIds.current,
        items,
        savedSearchNotificationsInitialized.current
      );
      savedSearchIds.current = delta.nextIds;
      if (shouldPollNotifications(document.visibilityState) && delta.added.length) {
        const latest = delta.added[0];
        toast(
          `New saved-search alert: ${latest.search_name} returned ${latest.result_count} matches.`,
          { severity: "warning" }
        );
      }
      savedSearchNotificationsInitialized.current = true;
      setSavedSearchNotifications(items);
    };
    if (shouldPollNotifications(document.visibilityState)) void refreshSavedSearchNotifications();
    const intervalId = window.setInterval(() => {
      if (shouldPollNotifications(document.visibilityState)) void refreshSavedSearchNotifications();
    }, 30000);
    const handleVisibility = () => {
      if (shouldPollNotifications(document.visibilityState)) void refreshSavedSearchNotifications();
    };
    document.addEventListener("visibilitychange", handleVisibility);
    return () => {
      active = false;
      window.clearInterval(intervalId);
      document.removeEventListener("visibilitychange", handleVisibility);
    };
  }, [toast]);

  const liveNotifications = lines.filter(line => line.level);
  const byId = new Map();
  slaNotifications.forEach(item => byId.set(item.notificationKey, {
    ...item,
    level: item.severity,
    tag: "SLA",
    text: item.message,
    notification_id: item.notificationKey
  }));
  savedSearchNotifications.forEach(item => byId.set(`saved-search:${item.id}`, {
    ...item,
    level: "warn",
    tag: "SAVED SEARCH",
    text: `${item.search_name} returned ${item.result_count} matches (threshold ${item.threshold}).`,
    notification_id: `saved-search:${item.id}`,
    saved_search_notification_id: item.id
  }));
  liveNotifications.forEach(item => {
    if (item.notification_id) byId.set(item.notification_id, item);
  });
  const important = [...byId.values(), ...liveNotifications.filter(item => !item.notification_id)];
  const isSeen = item => item.read_at || (item.notification_id
    ? seenIds.current.has(item.notification_id)
    : seenObjects.current.has(item));
  const unread = important.filter(item => !isSeen(item)).length;
  const markRead = async () => {
    const savedItems = important.filter(item => item.saved_search_notification_id && !item.read_at);
    if (savedItems.length) {
      const result = await socApi.markAllSavedSearchNotificationsRead();
      if (!result.ok || !result.applied) {
        setLoadError(result.error || "Could not mark saved-search notifications as read.");
        return;
      }
      setSavedSearchNotifications(current => current.map(item => (
        item.read_at ? item : { ...item, read_at: new Date().toISOString() }
      )));
    }
    important.forEach(item => {
      if (item.notification_id) seenIds.current.add(item.notification_id);
      else seenObjects.current.add(item);
    });
    setLoadError("");
    bump(n => n + 1);
  };
  const openNotification = item => {
    setAnchor(null);
    if (item.saved_search_notification_id) {
      void socApi.markSavedSearchNotificationRead(item.saved_search_notification_id).then(result => {
        if (!result.ok || !result.applied) {
          setLoadError(result.error || "Could not mark saved-search notification as read.");
        }
      });
      setSavedSearchNotifications(current => current.map(notification => (
        notification.id === item.saved_search_notification_id
          ? { ...notification, read_at: new Date().toISOString() }
          : notification
      )));
      navigate("/search");
    }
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
        <DemoDataBanner source={savedSearchSource} sx={{ mb: 1 }} />
        {loadError && <Alert severity="warning" sx={{ mb: 1 }}>Could not load saved SLA alerts: {loadError}</Alert>}
        <Box sx={{ maxHeight: 320, overflowY: "auto" }}>
          {important.length === 0 && <Typography sx={{ fontSize: 13, color: colors.textFaint, p: 1 }}>No saved-search alerts, SLA alerts, or critical live events.</Typography>}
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
