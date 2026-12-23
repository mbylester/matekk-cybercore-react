import { colors } from "../theme.js";

// Turns table rows into cards on phones, so no column is cut off.
// Mark the header "stack-head", the body "stack-body" and each row "stack-row".
// A cell shows its data-label beside its value; a cell without one fills the width.
export const stackedRows = {
  "@media (max-width:899.95px)": {
    display: "block",
    "& .stack-head": { display: "none" },
    "& .stack-body": { display: "block" },
    "& .stack-row": {
      display: "block", minHeight: 0, mb: 1, p: "10px 12px",
      border: `1px solid ${colors.panelBorder}`, borderRadius: "10px", bgcolor: colors.bgSoft
    },
    "& .stack-row > *": {
      display: "block", boxSizing: "border-box", width: "100%", minWidth: 0, maxWidth: "none",
      p: "4px 0", border: 0, overflow: "visible", whiteSpace: "normal", overflowWrap: "anywhere", textAlign: "left"
    },
    "& .stack-row > [data-label]": { display: "flex", alignItems: "baseline", gap: "12px" },
    "& .stack-row > [data-label]::before": {
      content: "attr(data-label)", flex: "0 0 104px", fontSize: 11.5, fontWeight: 400, color: colors.textFaint
    },
    "& .stack-row > [data-label] > *": { minWidth: 0 }
  }
};
