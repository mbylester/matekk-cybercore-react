// The one definition of coverage. The server applies it when it builds the
// ATT&CK matrix (backend/app/services/mitre_heatmap.py), and every page shows
// that result, so the figures always agree.
export const COVERAGE_LABEL = "Techniques covered";
export const COVERAGE_DEFINITION =
  "A technique is covered when at least one detection rule that is on in this environment maps to it. A parent technique also needs every one of its sub-techniques covered. If a matching rule is suppressed, or all of them are off, the technique is partly covered.";

export const COVERAGE_STATE_LABELS = { covered: "Covered", partial: "Partly covered", none: "Not covered" };

export function coverageFigure(matrix) {
  if (!matrix?.summary) return null;
  const { covered = 0, partial = 0, total_techniques: total = 0 } = matrix.summary;
  return {
    value: `${covered} of ${total}`,
    partial,
    environment: `Environment: ${matrix.filters?.environment || "not reported"}`
  };
}

export function mappedTechniques(matrix) {
  const byId = new Map();
  for (const tactic of matrix?.tactics || []) {
    for (const technique of tactic.techniques) {
      if (technique.coverage_state !== "none") byId.set(technique.id, technique);
    }
  }
  return [...byId.values()].sort((a, b) =>
    (a.coverage_state === "covered" ? 0 : 1) - (b.coverage_state === "covered" ? 0 : 1) || a.id.localeCompare(b.id));
}
