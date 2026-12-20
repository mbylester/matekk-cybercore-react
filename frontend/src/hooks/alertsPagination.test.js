import assert from "node:assert/strict";
import test from "node:test";
import { mergeAlertPage } from "./alertsPagination.js";

test("refreshing the first alert page preserves older loaded pages", () => {
  const previous = [
    { id: "200", title: "old current page" },
    { id: "199", title: "older page" },
    { id: "198", title: "older page" }
  ];
  const refreshed = [
    { id: "201", title: "new alert" },
    { id: "200", title: "updated alert" }
  ];

  assert.deepEqual(mergeAlertPage(previous, refreshed), [
    { id: "201", title: "new alert" },
    { id: "200", title: "updated alert" },
    { id: "199", title: "older page" },
    { id: "198", title: "older page" }
  ]);
});
