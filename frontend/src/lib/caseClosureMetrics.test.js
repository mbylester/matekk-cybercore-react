import test from "node:test";
import assert from "node:assert/strict";
import { getCaseClosureMetrics } from "./caseClosureMetrics.js";

test("aggregates closure outcomes and mean and median resolution time", () => {
  const metrics = getCaseClosureMetrics([
    {
      status: "closed",
      openedAt: "2026-12-03T08:00:00Z",
      closureReview: {
        outcome: "confirmed_incident",
        closedAt: "2026-12-03T09:00:00Z"
      }
    },
    {
      status: "recovered",
      openedAt: "2026-12-03T08:00:00Z",
      closureReview: {
        outcome: "false_positive",
        closedAt: "2026-12-03T11:00:00Z"
      }
    },
    {
      status: "open",
      openedAt: "2026-12-03T08:00:00Z",
      closureReview: {
        outcome: "other",
        closedAt: "2026-12-03T10:00:00Z"
      }
    }
  ]);

  assert.equal(metrics.totalClosed, 2);
  assert.equal(metrics.reviewedClosures, 2);
  assert.equal(metrics.closuresWithoutReview, 0);
  assert.equal(metrics.outcomeCounts.confirmed_incident, 1);
  assert.equal(metrics.outcomeCounts.false_positive, 1);
  assert.equal(metrics.meanResolutionMs, 2 * 60 * 60 * 1000);
  assert.equal(metrics.medianResolutionMs, 2 * 60 * 60 * 1000);
});

test("excludes incomplete and invalid closures from duration metrics", () => {
  const metrics = getCaseClosureMetrics([
    { status: "closed", openedAt: "invalid", closureReview: { outcome: "other", closedAt: "2026-12-03T10:00:00Z" } },
    { status: "closed", openedAt: "2026-12-03T11:00:00Z", closureReview: { outcome: "other", closedAt: "2026-12-03T10:00:00Z" } },
    { status: "closed", openedAt: "2026-12-03T08:00:00Z", closureReview: null },
    { status: "recovered", openedAt: "2026-12-03T08:00:00Z", closureReview: { outcome: "unknown", closedAt: "2026-12-03T10:00:00Z" } }
  ]);

  assert.equal(metrics.totalClosed, 4);
  assert.equal(metrics.reviewedClosures, 2);
  assert.equal(metrics.closuresWithoutReview, 2);
  assert.equal(metrics.durationSamples, 0);
  assert.equal(metrics.meanResolutionMs, null);
  assert.equal(metrics.medianResolutionMs, null);
});
