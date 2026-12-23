import assert from "node:assert/strict";
import test from "node:test";
import { coverageFigure, mappedTechniques } from "./coverage.js";

const matrix = {
  filters: { environment: "prod" },
  summary: { covered: 2, partial: 1, none: 7, total_techniques: 10 },
  tactics: [
    { techniques: [{ id: "T2", coverage_state: "partial" }, { id: "T9", coverage_state: "none" }, { id: "T3", coverage_state: "covered" }] },
    { techniques: [{ id: "T3", coverage_state: "covered" }, { id: "T1", coverage_state: "covered" }] }
  ]
};

test("the coverage figure names the environment it was measured in", () => {
  assert.deepEqual(coverageFigure(matrix), { value: "2 of 10", partial: 1, environment: "Environment: prod" });
  assert.equal(coverageFigure(null), null);
});

test("a technique listed under two tactics appears once, covered ones first", () => {
  assert.deepEqual(mappedTechniques(matrix).map(item => item.id), ["T1", "T3", "T2"]);
});
