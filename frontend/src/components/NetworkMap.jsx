import { Box } from "@mui/material";
import { colors } from "../theme.js";

const colorFor = (k) => k === "hostile" ? colors.crit : k === "destination" ? colors.accent2 : k === "core" ? colors.accent : k === "technique" ? colors.warn : colors.ok;

export default function NetworkMap({ nodes, links, flowLinks = [], onSelect, selectedId }) {
  if (!nodes.length) return null;
  const byId = Object.fromEntries(nodes.map(n => [n.id, n]));

  return (
    <Box sx={{
      width: "100%", height: 360, borderRadius: "12px", border: `1px solid ${colors.panelBorder}`,
      background: `
        linear-gradient(rgba(var(--accent-rgb),0.06) 1px, transparent 1px) 0 0/28px 28px,
        linear-gradient(90deg, rgba(var(--accent-rgb),0.06) 1px, transparent 1px) 0 0/28px 28px,
        radial-gradient(ellipse at 50% 50%, rgba(var(--accent-rgb),0.08), transparent 70%),
        #0D0B1A`
    }}>
      <svg viewBox="0 0 100 100" style={{ width: "100%", height: "100%" }}>
        {links.map((link, i) => {
          const a = Array.isArray(link) ? link[0] : link.from;
          const b = Array.isArray(link) ? link[1] : link.to;
          const n1 = byId[a], n2 = byId[b];
          if (!n1 || !n2) return null;
          const dashed = link.relation === "co-observed" || link.relation === "neighbor";
          return <line key={i} x1={n1.x} y1={n1.y} x2={n2.x} y2={n2.y} stroke={link.relation === "neighbor" ? colors.ok : dashed ? "rgba(167,159,201,0.38)" : "rgba(167,159,201,0.58)"} strokeWidth={dashed ? "0.4" : "0.55"} strokeDasharray={dashed ? "1.2 1" : undefined} />;
        })}
        {flowLinks.map(({ from, to, count }, i) => {
          const source = byId[from], target = byId[to];
          if (!source || !target) return null;
          const path = `M${source.x} ${source.y} L${target.x} ${target.y}`;
          return (
            <g key={`${from}-${to}`} aria-hidden="true">
              <circle r="1.15" fill={colors.crit}>
                <animateMotion dur={count > 1 ? "1.2s" : "1.8s"} repeatCount="indefinite" path={path} />
              </circle>
              <circle r="2.2" fill={colors.crit} opacity="0.3">
                <animateMotion dur={count > 1 ? "1.2s" : "1.8s"} repeatCount="indefinite" path={path} />
                <animate attributeName="opacity" values="0.35;0.08;0.35" dur="1.8s" repeatCount="indefinite" />
              </circle>
            </g>
          );
        })}
        {nodes.map(n => (
          <g key={n.id}>
            <circle cx={n.x} cy={n.y} r={n.kind === "core" ? 3.4 : n.kind === "technique" ? 3 : 2.7} fill={colorFor(n.kind)} opacity={0.9} />
            <circle cx={n.x} cy={n.y} r={selectedId === n.id ? 7.5 : n.kind === "core" ? 6 : 4.8} fill={colorFor(n.kind)} opacity={selectedId === n.id ? 0.35 : 0.15} stroke={selectedId === n.id ? "#fff" : "none"} strokeWidth="0.7" />
            <text x={n.x} y={n.y + (n.kind === "core" ? 8 : 6.5)} fontSize="2.45" fill={colors.textDim} textAnchor="middle" pointerEvents="none">{n.label}{n.alerts?.length > 1 ? ` (${n.alerts.length})` : ""}</text>
            <circle cx={n.x} cy={n.y} r="8.5" fill="transparent" pointerEvents="all" role="button" tabIndex={0}
              aria-label={`Inspect ${n.name || n.label}, ${n.kind} node with ${n.alerts?.length || 0} linked alerts`} style={{ cursor: "pointer" }}
              onClick={() => onSelect?.(n)} onKeyDown={event => {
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
