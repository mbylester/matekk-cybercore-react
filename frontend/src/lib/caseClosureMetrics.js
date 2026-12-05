export const CASE_CLOSURE_OUTCOMES = [
  ["confirmed_incident", "Confirmed incident"],
  ["false_positive", "False positive"],
  ["benign_activity", "Benign activity"],
  ["duplicate", "Duplicate"],
  ["other", "Other"]
];

export function getCaseClosureMetrics(cases) {
  const closedCases = cases.filter(item => ["closed", "recovered"].includes(item.status));
  const outcomeCounts = Object.fromEntries(
    CASE_CLOSURE_OUTCOMES.map(([outcome]) => [outcome, 0])
  );
  const durations = [];
  let reviewedClosures = 0;

  closedCases.forEach(item => {
    const review = item.closureReview;
    const outcomeIsKnown = CASE_CLOSURE_OUTCOMES.some(([outcome]) => outcome === review?.outcome);
    const openedAt = Date.parse(item.openedAt || "");
    const closedAt = Date.parse(review?.closedAt || "");

    if (!outcomeIsKnown || !Number.isFinite(closedAt)) return;

    reviewedClosures += 1;
    outcomeCounts[review.outcome] += 1;
    if (!Number.isFinite(openedAt) || closedAt < openedAt) return;
    durations.push(closedAt - openedAt);
  });

  durations.sort((left, right) => left - right);
  const middle = Math.floor(durations.length / 2);
  const medianResolutionMs = durations.length === 0
    ? null
    : durations.length % 2 === 0
      ? (durations[middle - 1] + durations[middle]) / 2
      : durations[middle];

  return {
    totalClosed: closedCases.length,
    reviewedClosures,
    closuresWithoutReview: closedCases.length - reviewedClosures,
    outcomeCounts,
    durationSamples: durations.length,
    meanResolutionMs: durations.length
      ? durations.reduce((total, duration) => total + duration, 0) / durations.length
      : null,
    medianResolutionMs
  };
}
