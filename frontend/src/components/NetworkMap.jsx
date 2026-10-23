import { Box } from "@mui/material";
import { colors } from "../theme.js";

const colorFor = (k) => k === "hostile" ? colors.crit : k === "core" ? colors.accent : colors.ok;

export default function NetworkMap({ nodes, links, onSelect, selectedId }) {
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
        {links.map(([a, b], i) => {
          const n1 = byId[a], n2 = byId[b];
          return <line key={i} x1={n1.x} y1={n1.y} x2={n2.x} y2={n2.y} stroke="rgba(167,159,201,0.22)" strokeWidth="0.35" />;
        })}
        {links.map(([a, b], i) => {
          const n1 = byId[a], n2 = byId[b];
          if (n1.kind !== "hostile") return null;
          return (
            <circle key={`p${i}`} r="0.9" fill={colors.crit}>
              <animateMotion dur={`${2 + (i % 3) * 0.6}s`} repeatCount="indefinite" path={`M${n1.x} ${n1.y} L${n2.x} ${n2.y}`} />
            </circle>
          );
        })}
        {nodes.map(n => (
          <g key={n.id}>
            <circle cx={n.x} cy={n.y} r={n.kind === "core" ? 3.4 : 2.4} fill={colorFor(n.kind)} opacity={0.9} />
            <circle cx={n.x} cy={n.y} r={selectedId === n.id ? 7.5 : n.kind === "core" ? 6 : 4.4} fill={colorFor(n.kind)} opacity={selectedId === n.id ? 0.35 : 0.15} stroke={selectedId === n.id ? "#fff" : "none"} strokeWidth="0.7" />
            <text x={n.x} y={n.y + (n.kind === "core" ? 8 : 6.5)} fontSize="2.6" fill={colors.textDim} textAnchor="middle" pointerEvents="none">{n.label}</text>
            <circle cx={n.x} cy={n.y} r="8.5" fill="transparent" pointerEvents="all" role="button" tabIndex={0}
              aria-label={`Inspect ${n.label}, ${n.kind} node`} style={{ cursor: "pointer" }}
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
