import { useEffect, useMemo, useRef, useState } from "react";
import { Box, IconButton, Tooltip, Typography } from "@mui/material";
import ZoomInIcon from "@mui/icons-material/ZoomInRounded";
import ZoomOutIcon from "@mui/icons-material/ZoomOutRounded";
import ResetZoomIcon from "@mui/icons-material/CenterFocusStrongRounded";
import ExpandIcon from "@mui/icons-material/FullscreenRounded";
import { colors } from "../theme.js";

// Simplified continent outlines [lon, lat]. Stylized on purpose: rendered as a dot-matrix map.
const LAND = [
  [[-168,66],[-156,71],[-140,70],[-125,70],[-95,72],[-82,68],[-65,62],[-56,52],[-66,44],[-76,35],[-81,25],[-97,26],[-97,19],[-88,16],[-83,9],[-78,8],[-90,14],[-105,20],[-112,30],[-117,32],[-124,40],[-125,49],[-135,58],[-150,60],[-165,60]],
  [[-73,78],[-60,82],[-30,83],[-20,75],[-24,70],[-43,60],[-52,65],[-58,75]],
  [[-78,8],[-72,12],[-62,10],[-50,0],[-35,-6],[-40,-22],[-48,-28],[-58,-38],[-65,-42],[-68,-52],[-74,-50],[-73,-38],[-71,-18],[-81,-6],[-80,2]],
  [[-10,36],[-9,43],[-2,48],[-5,50],[2,51],[8,54],[10,57],[5,62],[15,69],[28,71],[40,67],[40,55],[30,46],[28,41],[23,36],[14,38],[8,44],[3,43],[-1,38]],
  [[-17,21],[-10,30],[-5,36],[10,37],[20,32],[32,31],[34,28],[43,12],[51,12],[40,-3],[40,-15],[33,-26],[20,-35],[14,-28],[12,-12],[9,-1],[9,5],[-8,4],[-17,14]],
  [[28,41],[36,36],[35,30],[44,13],[52,16],[58,22],[67,25],[73,20],[78,8],[80,15],[88,22],[92,20],[98,10],[101,3],[104,10],[109,12],[108,21],[121,30],[122,40],[130,43],[142,52],[160,60],[180,66],[170,70],[130,72],[110,77],[80,73],[60,70],[40,67],[40,55],[50,45],[40,41]],
  [[114,-22],[122,-18],[130,-12],[137,-12],[142,-11],[146,-19],[153,-26],[150,-37],[140,-38],[131,-31],[116,-35],[113,-26]],
  [[130,31],[135,34],[140,36],[142,41],[141,45],[138,38]],
  [[-6,50],[1,51],[0,55],[-3,58],[-6,56]],
  [[109,1],[117,7],[119,1],[116,-4],[110,-3]],
  [[120,18.5],[122.3,18.3],[122,14],[124,13],[121,13.5],[120,14.5]]
];

const W = 1000, H = 500;
const px = lon => ((lon + 180) / 360) * W;
const py = lat => ((90 - lat) / 180) * H;
const sevColor = s => (s === "critical" ? colors.crit : s === "medium" ? colors.warn : colors.ok);

export default function GeoMap({ origins = [], target, compact = false, onSelect, selectedId, controls = false, onExpand, height, uid = "m" }) {
  const [hover, setHover] = useState(null);
  const [zoom, setZoom] = useState(1);
  const [center, setCenter] = useState({ x: W / 2, y: H / 2 });
  const [drag, setDrag] = useState(null);
  const mapRef = useRef(null);
  const max = Math.max(1, ...origins.map(o => o.count));
  const land = useMemo(() => LAND.map(poly => poly.map(([lo, la]) => `${px(lo)},${py(la)}`).join(" ")), []);
  const T = target ? [px(target.lon), py(target.lat)] : null;
  const viewWidth = W / zoom;
  const viewHeight = H / zoom;
  const viewBox = `${center.x - viewWidth / 2} ${center.y - viewHeight / 2} ${viewWidth} ${viewHeight}`;

  function startPan(event) {
    if (zoom <= 1 || event.target.closest?.('[role="button"]')) return;
    event.currentTarget.setPointerCapture(event.pointerId);
    setDrag({ x: event.clientX, y: event.clientY, centerX: center.x, centerY: center.y });
  }

  function movePan(event) {
    if (!drag) return;
    const bounds = event.currentTarget.getBoundingClientRect();
    const nextX = drag.centerX - ((event.clientX - drag.x) / bounds.width) * viewWidth;
    const nextY = drag.centerY - ((event.clientY - drag.y) / bounds.height) * viewHeight;
    setCenter({
      x: Math.max(viewWidth / 2, Math.min(W - viewWidth / 2, nextX)),
      y: Math.max(viewHeight / 2, Math.min(H - viewHeight / 2, nextY))
    });
  }

  useEffect(() => {
    const element = mapRef.current;
    if (!element) return undefined;
    function onWheel(event) {
      if (zoom <= 1) return;
      event.preventDefault();
      const bounds = element.getBoundingClientRect();
      setCenter(current => ({
        x: Math.max(viewWidth / 2, Math.min(W - viewWidth / 2, current.x + (event.deltaX / bounds.width) * viewWidth)),
        y: Math.max(viewHeight / 2, Math.min(H - viewHeight / 2, current.y + (event.deltaY / bounds.height) * viewHeight))
      }));
    }
    element.addEventListener("wheel", onWheel, { passive: false });
    return () => element.removeEventListener("wheel", onWheel);
  }, [zoom, viewWidth, viewHeight]);

  function stopPan(event) {
    if (drag && event.currentTarget.hasPointerCapture(event.pointerId)) event.currentTarget.releasePointerCapture(event.pointerId);
    setDrag(null);
  }

  return (
    <Box ref={mapRef} onPointerDown={startPan} onPointerMove={movePan} onPointerUp={stopPan} onPointerCancel={stopPan}
      sx={{ position: "relative", height: height || "auto", borderRadius: compact ? "8px" : "10px", overflow: "hidden", border: `1px solid ${colors.panelBorder}`,
        touchAction: zoom > 1 ? "none" : "pan-y", cursor: drag ? "grabbing" : zoom > 1 ? "grab" : "default",
        background: "radial-gradient(ellipse at 50% 40%, rgba(var(--accent-rgb),0.08), transparent 70%) , var(--terminal)" }}>
      <svg viewBox={viewBox} style={{ width: "100%", height: height ? "100%" : "auto", display: "block" }}>
        <defs>
          <pattern id={`dots-${uid}`} width="7" height="7" patternUnits="userSpaceOnUse"><circle cx="3.5" cy="3.5" r="1.5" fill="var(--accent)" opacity="0.55" /></pattern>
        </defs>
        {[-60, -30, 0, 30, 60].map(la => <line key={la} x1="0" x2={W} y1={py(la)} y2={py(la)} stroke="var(--accent)" opacity="0.07" />)}
        {[-120, -60, 0, 60, 120].map(lo => <line key={lo} y1="0" y2={H} x1={px(lo)} x2={px(lo)} stroke="var(--accent)" opacity="0.07" />)}
        {land.map((pts, i) => <polygon key={i} points={pts} fill={`url(#dots-${uid})`} stroke="var(--accent)" strokeOpacity="0.3" strokeWidth="1" />)}

        {T && origins.map((o, i) => {
          const x = px(o.lon), y = py(o.lat), c = sevColor(o.severity);
          const mx = (x + T[0]) / 2, my = Math.min(y, T[1]) - Math.hypot(x - T[0], y - T[1]) * 0.28;
          const d = `M${x},${y} Q${mx},${my} ${T[0]},${T[1]}`;
          const w = 1 + (o.count / max) * 2;
          return (
            <g key={o.id} opacity={hover && hover.id !== o.id ? 0.7 : 1} style={{ transition: "opacity .2s" }}>
              <path d={d} fill="none" stroke={c} strokeWidth={selectedId === o.id ? w + 1 : w} strokeOpacity={selectedId === o.id ? 0.9 : 0.55} strokeDasharray="5 7">
                <animate attributeName="stroke-dashoffset" from="0" to="-24" dur={`${1.2 + (i % 4) * 0.25}s`} repeatCount="indefinite" />
              </path>
              <circle r={compact ? 2.2 : 3.2} fill={c}>
                <animateMotion dur={`${2.6 + (i % 5) * 0.4}s`} begin={`${(i * 0.37).toFixed(2)}s`} repeatCount="indefinite" path={d} />
              </circle>
              <circle cx={x} cy={y} r={selectedId === o.id ? 12 + (o.count / max) * 5 : 4 + (o.count / max) * 5} fill={c} opacity={selectedId === o.id ? 0.32 : 0.25}>
                <animate attributeName="r" values={`${4 + (o.count / max) * 5};${10 + (o.count / max) * 8};${4 + (o.count / max) * 5}`} dur="2.4s" repeatCount="indefinite" />
                <animate attributeName="opacity" values="0.35;0;0.35" dur="2.4s" repeatCount="indefinite" />
              </circle>
              <circle cx={x} cy={y} r={compact ? 3 : 4.5} fill={c} stroke="var(--terminal)" strokeWidth="1.5" style={{ cursor: onSelect ? "pointer" : "default" }}
                role={onSelect ? "button" : undefined} tabIndex={onSelect ? 0 : undefined} aria-label={onSelect ? `${o.city}, ${o.country}: ${o.count} ${o.type} events` : undefined}
                onMouseEnter={() => setHover(o)} onMouseLeave={() => setHover(null)} onClick={() => onSelect?.(o)}
                onKeyDown={event => {
                  if (onSelect && (event.key === "Enter" || event.key === " ")) {
                    event.preventDefault();
                    onSelect(o);
                  }
                }} />
              {!compact && o.count > max * 0.3 && <text x={x + 9} y={y + 4} fontSize="11" fill="var(--text-dim)" style={{ pointerEvents: "none" }}>{o.city}</text>}
            </g>
          );
        })}
        {T && (
          <g>
            {[0, 1, 2].map(k => (
              <circle key={k} cx={T[0]} cy={T[1]} r="6" fill="none" stroke="var(--accent)" strokeWidth="1.5">
                <animate attributeName="r" from="6" to="30" dur="3s" begin={`${k}s`} repeatCount="indefinite" />
                <animate attributeName="opacity" from="0.8" to="0" dur="3s" begin={`${k}s`} repeatCount="indefinite" />
              </circle>
            ))}
            <circle cx={T[0]} cy={T[1]} r="6" fill="var(--accent)" stroke="var(--terminal)" strokeWidth="2" />
            {!compact && <text x={T[0] + 10} y={T[1] - 8} fontSize="12" fontWeight="700" fill="var(--accent)">{target.name}</text>}
          </g>
        )}
      </svg>
      {controls && (
        <Box role="toolbar" aria-label="Map controls" sx={{ position: "absolute", top: 10, right: 10, display: "flex", alignItems: "center", gap: 0.3, p: 0.4, border: `1px solid ${colors.panelBorder}`, borderRadius: "8px", bgcolor: "rgba(3,9,18,0.82)", backdropFilter: "blur(8px)" }}>
          <Tooltip title="Zoom out"><span><IconButton aria-label="Zoom out" size="small" disabled={zoom <= 1} onClick={() => setZoom(value => {
            const next = Math.max(1, value - 0.5);
            if (next === 1) setCenter({ x: W / 2, y: H / 2 });
            return next;
          })} sx={{ color: colors.textDim, "&.Mui-disabled": { color: colors.textFaint } }}><ZoomOutIcon fontSize="small" /></IconButton></span></Tooltip>
          <Typography sx={{ minWidth: 34, textAlign: "center", fontSize: 10, color: colors.accent, fontFamily: "ui-monospace, Consolas, monospace" }}>{zoom.toFixed(1)}×</Typography>
          <Tooltip title="Zoom in"><span><IconButton aria-label="Zoom in" size="small" disabled={zoom >= 4} onClick={() => setZoom(value => Math.min(4, value + 0.5))} sx={{ color: colors.textDim, "&.Mui-disabled": { color: colors.textFaint } }}><ZoomInIcon fontSize="small" /></IconButton></span></Tooltip>
          <Tooltip title="Reset map view"><span><IconButton aria-label="Reset map view" size="small" disabled={zoom === 1} onClick={() => { setZoom(1); setCenter({ x: W / 2, y: H / 2 }); }} sx={{ color: colors.textDim, "&.Mui-disabled": { color: colors.textFaint } }}><ResetZoomIcon fontSize="small" /></IconButton></span></Tooltip>
          {onExpand && <Tooltip title="Expand map"><IconButton aria-label="Expand map" size="small" onClick={onExpand} sx={{ color: colors.accent }}><ExpandIcon fontSize="small" /></IconButton></Tooltip>}
        </Box>
      )}
      {controls && (
        <Box sx={{ position: "absolute", bottom: 10, left: 10, display: "flex", gap: 0.8, alignItems: "center", px: 1, py: 0.55, border: `1px solid ${colors.panelBorder}`, borderRadius: "6px", bgcolor: "rgba(3,9,18,0.78)", color: colors.textFaint, fontSize: 9, fontFamily: "ui-monospace, Consolas, monospace", letterSpacing: "0.06em" }}>
          <Box sx={{ width: 6, height: 6, borderRadius: "50%", bgcolor: colors.ok, boxShadow: `0 0 8px ${colors.ok}` }} /> GEOINT · {origins.length} ORIGINS · HQ {target?.lat.toFixed(1)}°, {target?.lon.toFixed(1)}°{zoom > 1 ? " · DRAG / SCROLL TO PAN" : ""}
        </Box>
      )}
      {hover && (
        <Box sx={{ position: "absolute", top: 10, left: 10, p: "10px 12px", borderRadius: "10px", bgcolor: "rgba(0,0,0,0.72)", backdropFilter: "blur(6px)", border: `1px solid ${sevColor(hover.severity)}`, minWidth: 190, pointerEvents: "none" }}>
          <Typography sx={{ fontSize: 13, fontWeight: 800, color: "#fff" }}>{hover.city}, {hover.country}</Typography>
          <Typography sx={{ fontSize: 11.5, color: "#9fb4c9" }}>{hover.count} attacks · {hover.type}</Typography>
          <Typography sx={{ fontSize: 11.5, color: "#9ef0ff", fontFamily: "ui-monospace, Consolas, monospace" }}>{hover.topIp}</Typography>
          <Typography sx={{ fontSize: 10.5, color: "#7e93a8", mt: 0.4 }}>Click to open Entity 360</Typography>
        </Box>
      )}
    </Box>
  );
}
