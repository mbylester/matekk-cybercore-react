import test from "node:test";
import assert from "node:assert/strict";
import {
  getCaseAssignmentRequest,
  getCaseAssignmentValue,
  matchesCaseQueue
} from "./caseAssignment.js";

test("encodes and decodes analyst, team, and unassigned assignments", () => {
  assert.equal(getCaseAssignmentValue({ ownerSub: "analyst-1" }), "user:analyst-1");
  assert.deepEqual(getCaseAssignmentRequest("user:analyst-1"), {
    assignment_type: "user",
    assignee_sub: "analyst-1"
  });
  assert.equal(getCaseAssignmentValue({ owner: "Threat Hunter" }), "team:Threat%20Hunter");
  assert.deepEqual(getCaseAssignmentRequest("team:Threat%20Hunter"), {
    assignment_type: "team",
    team: "Threat Hunter"
  });
  assert.equal(getCaseAssignmentValue({ owner: "Unassigned" }), "unassigned");
  assert.deepEqual(getCaseAssignmentRequest("unassigned"), {
    assignment_type: "unassigned"
  });
});

test("filters cases into mine, unassigned, and team queues", () => {
  const assignedToMe = { owner: "analyst.one", ownerSub: "analyst-1" };
  const teamOwned = { owner: "Threat Hunter", ownerSub: null };
  const unassigned = { owner: "Unassigned", ownerSub: null };

  assert.equal(matchesCaseQueue(assignedToMe, "mine", "analyst-1"), true);
  assert.equal(matchesCaseQueue(assignedToMe, "mine", "analyst-2"), false);
  assert.equal(matchesCaseQueue(teamOwned, "team:Threat%20Hunter", "analyst-1"), true);
  assert.equal(matchesCaseQueue(teamOwned, "unassigned", "analyst-1"), false);
  assert.equal(matchesCaseQueue(unassigned, "unassigned", "analyst-1"), true);
  assert.equal(matchesCaseQueue(unassigned, "all", "analyst-1"), true);
});
