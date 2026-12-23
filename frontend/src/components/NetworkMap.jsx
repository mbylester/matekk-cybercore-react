import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Box, Typography } from "@mui/material";
import { colors, cssVars } from "../theme.js";

const colorFor = (k) => k === "hostile" ? colors.crit : k === "destination" ? colors.accent2 : k === "core" ? colors.accent : k === "technique" ? colors.warn : colors.ok;
// The canvas is dark in both themes, so everything on it uses the dark palette.
const CANVAS = "#0D0B1A";
const darkVars = cssVars("dark");
const HEIGHT = 360;
// Room above the map for the live badge, so it never covers a node.
const BADGE_ROOM = 34;
// Nodes arrive between 10 and 89 across; this margin keeps their labels inside the map.
const MARGIN = 13;
const FIRST_X = 10;
const LAST_X = 89;
const clamp = (value, min, max) => Math.min(max, Math.max(min, value));

function linkPath(source, target, sourceId, targetId) {
  const dx = target.x - source.x;
  const dy = target.y - source.y;
  const length = Math.hypot(dx, dy) || 1;
  const normalX = -dy / length;
  const normalY = dx / length;
  const direction = [...`${sourceId}|${targetId}`].reduce((sum, char) => sum + char.charCodeAt(0), 0) % 2 ? 1 : -1;
  const bend = Math.min(14, Math.max(4, length * 0.2)) * direction;
  const control1 = {
    x: source.x + dx * 0.3 + normalX * bend,
    y: source.y + dy * 0.3 + normalY * bend
  };
  const control2 = {
    x: source.x + dx * 0.7 - normalX * bend,
    y: source.y + dy * 0.7 - normalY * bend
  };
  return `M${source.x} ${source.y} C${control1.x} ${control1.y}, ${control2.x} ${control2.y}, ${target.x} ${target.y}`;
}

export default function NetworkMap({ nodes, links, flowLinks = [], onSelect, selectedId, live = false }) {
  const [positions, setPositions] = useState({});
  const canvasRef = useRef(null);
  const [viewWidth, setViewWidth] = useState(180);
  const dragRef = useRef(null);
  const suppressClickRef = useRef(null);

  useEffect(() => {
    setPositions(current => {
      const next = Object.fromEntries(nodes.map(node => [
        node.id,
        current[node.id] || { x: node.x, y: node.y }
      ]));
      const currentIds = Object.keys(current);
      const nextIds = Object.keys(next);
      return currentIds.length === nextIds.length && nextIds.every(id => current[id] === next[id])
        ? current
        : next;
    });
  }, [nodes]);

  // One map unit is the same size on every screen, so labels never shrink on a phone.
  const hasNodes = nodes.length > 0;
  useLayoutEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return undefined;
    const measure = () => setViewWidth(Math.max(60, canvas.clientWidth / HEIGHT * 100));
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(canvas);
    return () => observer.disconnect();
  }, [hasNodes]);

  if (!nodes.length) return null;
  const span = (viewWidth - MARGIN * 2) / (LAST_X - FIRST_X);
  const toView = x => MARGIN + (x - FIRST_X) * span;
  const placedNodes = nodes.map(node => {
    const { x, y } = positions[node.id] || node;
    return { ...node, x: toView(x), y };
  });
  const byId = Object.fromEntries(placedNodes.map(n => [n.id, n]));

  const canvasPoint = event => {
    const rect = event.currentTarget.ownerSVGElement.getBoundingClientRect();
    const scale = rect.height / 100;
    return {
      x: clamp((((event.clientX - rect.left) / scale) - MARGIN) / span + FIRST_X, FIRST_X, LAST_X),
      y: clamp((event.clientY - rect.top) / scale, 9, 88)
    };
  };

  const startDrag = (event, node) => {
    if (event.button !== 0) return;
    event.preventDefault();
    event.currentTarget.setPointerCapture(event.pointerId);
    event.currentTarget.style.cursor = "grabbing";
    dragRef.current = {
      id: node.id,
      pointerId: event.pointerId,
      startX: event.clientX,
      startY: event.clientY,
      moved: false
    };
  };

  const moveNode = event => {
    const drag = dragRef.current;
    if (!drag || drag.pointerId !== event.pointerId) return;
    if (Math.hypot(event.clientX - drag.startX, event.clientY - drag.startY) > 2) drag.moved = true;
    if (drag.moved) {
      const point = canvasPoint(event);
      setPositions(current => ({ ...current, [drag.id]: point }));
    }
  };

  const stopDrag = event => {
    const drag = dragRef.current;
    if (!drag || drag.pointerId !== event.pointerId) return;
    if (drag.moved) suppressClickRef.current = { id: drag.id, expiresAt: Date.now() + 200 };
    event.currentTarget.style.cursor = "grab";
    if (event.currentTarget.hasPointerCapture(event.pointerId)) event.currentTarget.releasePointerCapture(event.pointerId);
    dragRef.current = null;
  };

  const selectNode = (node) => {
    const suppressClick = suppressClickRef.current;
    if (suppressClick?.id === node.id && suppressClick.expiresAt >= Date.now()) {
      suppressClickRef.current = null;
      return;
    }
    suppressClickRef.current = null;
    onSelect?.(node);
  };

  return (
    <Box ref={canvasRef} sx={{
      ...darkVars, colorScheme: "dark", backgroundColor: CANVAS,
      position: "relative", width: "100%", pt: `${BADGE_ROOM}px`, borderRadius: "12px", border: `1px solid ${colors.panelBorder}`,
      backgroundImage: `
        linear-gradient(rgba(var(--accent-rgb),0.06) 1px, transparent 1px),
        linear-gradient(90deg, rgba(var(--accent-rgb),0.06) 1px, transparent 1px),
        radial-gradient(ellipse at 50% 50%, rgba(var(--accent-rgb),0.08), transparent 70%)`,
      backgroundSize: "28px 28px, 28px 28px, 100% 100%"
    }}>
      <Box aria-label={live ? "Live alert stream connected" : "Live alert stream reconnecting"} sx={{
        position: "absolute", top: 10, right: 12, zIndex: 1, display: "flex", alignItems: "center", gap: 0.7,
        px: 1, py: 0.45, borderRadius: 8, bgcolor: "rgba(10,18,24,0.86)",
        border: `1px solid ${live ? "rgba(58,220,150,0.32)" : "rgba(255,190,80,0.32)"}`
      }}>
        <Box sx={{
          width: 6, height: 6, borderRadius: "50%", bgcolor: live ? colors.ok : colors.warn,
          boxShadow: `0 0 8px ${live ? colors.ok : colors.warn}`
        }} />
        <Typography sx={{ color: live ? colors.ok : colors.warn, fontSize: 10.5, fontWeight: 800, letterSpacing: 0.7 }}>
          {live ? "LIVE" : "RECONNECTING"}
        </Typography>
      </Box>
      <svg viewBox={`0 0 ${viewWidth} 100`} style={{ display: "block", width: "100%", height: HEIGHT }}>
        {links.map((link, i) => {
          const a = Array.isArray(link) ? link[0] : link.from;
          const b = Array.isArray(link) ? link[1] : link.to;
          const n1 = byId[a], n2 = byId[b];
          if (!n1 || !n2) return null;
          const dashed = link.relation === "co-observed" || link.relation === "neighbor";
          const webObserved = link.relation === "web-observed";
          return <path key={i} d={linkPath(n1, n2, a, b)} fill="none" stroke={link.relation === "neighbor" ? colors.ok : webObserved ? colors.crit : dashed ? "rgba(167,159,201,0.6)" : "rgba(167,159,201,0.75)"} strokeWidth={webObserved ? "0.75" : dashed ? "0.4" : "0.55"} strokeDasharray={dashed ? "1.2 1" : undefined} strokeLinecap="round" />;
        })}
        {flowLinks.map(({ from, to, kind, triggerKey }, i) => {
          const source = byId[from], target = byId[to];
          if (!source || !target) return null;
          const path = linkPath(source, target, from, to);
          const webWave = kind === "web-observed";
          const pulseDuration = webWave ? "4s" : "10s";
          const pulseDelays = webWave ? [0, 3, 6] : [0];
          return (
            <g key={`${from}-${to}-${triggerKey}`} aria-hidden="true" data-flow-kind={kind} data-flow-trigger={triggerKey}>
              <path d={path} fill="none" stroke={colors.crit} strokeWidth="2" opacity="0" style={{ filter: `drop-shadow(0 0 2px ${colors.crit})` }}>
                <animate attributeName="opacity" values="0;0.85;0.2;0" dur="10s" repeatCount="1" fill="freeze" />
              </path>
              {[source, target].map((node, lightIndex) => (
                <circle key={lightIndex} cx={node.x} cy={node.y} r="3.5" fill="none" stroke={colors.crit} strokeWidth="0.8" opacity="0" style={{ filter: `drop-shadow(0 0 2px ${colors.crit})` }}>
                  <animate attributeName="r" values="3.5;9;11" dur="10s" repeatCount="1" fill="freeze" />
                  <animate attributeName="opacity" values="0;0.75;0" dur="10s" repeatCount="1" fill="freeze" />
                </circle>
              ))}
              {pulseDelays.map((delay, pulseIndex) => (
                <circle key={pulseIndex} r={webWave ? "1.45" : "1.2"} fill={colors.crit} opacity="0" style={{ filter: `drop-shadow(0 0 2px ${colors.crit})` }}>
                  <animateMotion dur={pulseDuration} begin={`${delay}s`} repeatCount="1" fill="freeze" path={path} />
                  <animate attributeName="opacity" values="0;1;1;0" keyTimes="0;0.08;0.72;1" dur={pulseDuration} begin={`${delay}s`} repeatCount="1" fill="freeze" />
                </circle>
              ))}
            </g>
          );
        })}
        {placedNodes.map(n => (
          <g key={n.id}>
            <circle cx={n.x} cy={n.y} r={n.kind === "core" ? 3.4 : n.kind === "technique" ? 3 : 2.7} fill={colorFor(n.kind)} opacity={0.9} />
            <circle cx={n.x} cy={n.y} r={selectedId === n.id ? 7.5 : n.kind === "core" ? 6 : 4.8} fill={colorFor(n.kind)} opacity={selectedId === n.id ? 0.35 : 0.15} stroke={selectedId === n.id ? "#fff" : "none"} strokeWidth="0.7" />
            {/* Neighbouring columns put their labels on opposite sides, so they don't run together. */}
            <text
              x={n.x} y={n.kind === "core" || n.kind === "neighbor" ? n.y - 7.2 : n.y + 8.4}
              fontSize="3.1" textAnchor="middle" pointerEvents="none"
              style={{ fill: colors.text, stroke: CANVAS, strokeWidth: 0.9, strokeLinejoin: "round", paintOrder: "stroke" }}
            >
              {n.label}{n.alerts?.length > 1 ? ` (${n.alerts.length})` : ""}
            </text>
            <circle cx={n.x} cy={n.y} r="8.5" fill="transparent" pointerEvents="all" role="button" tabIndex={0}
              aria-label={`Inspect ${n.name || n.label}, ${n.kind} node with ${n.alerts?.length || 0} linked alerts`} style={{ cursor: "grab", touchAction: "none" }}
              onPointerDown={event => startDrag(event, n)} onPointerMove={moveNode} onPointerUp={stopDrag} onPointerCancel={stopDrag}
              onClick={() => selectNode(n)} onKeyDown={event => {
                if (event.key === "Enter" || event.key === " ") {
                  event.preventDefault();
                  onSelect?.(n);
                }
              }} />
          </g>
        ))}
      </svg>
    </Box>
  );
}
