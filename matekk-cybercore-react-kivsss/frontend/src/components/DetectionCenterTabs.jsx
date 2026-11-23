import { ToggleButton, ToggleButtonGroup } from "@mui/material";

export default function DetectionCenterTabs({ value, onChange }) {
  return (
    <ToggleButtonGroup
      exclusive
      size="small"
      value={value}
      onChange={onChange}
      aria-label="Detection Center section"
      sx={{
        flexShrink: 0,
        "& .MuiToggleButton-root": {
          px: 1,
          py: 0.55,
          fontSize: 11,
          lineHeight: 1.2,
          whiteSpace: "nowrap"
        }
      }}
    >
      <ToggleButton value="attackers" aria-label="Attacker detection">Attackers</ToggleButton>
      <ToggleButton value="agents" aria-label="Detection agents">Agents</ToggleButton>
    </ToggleButtonGroup>
  );
}
