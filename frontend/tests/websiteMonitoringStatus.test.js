import assert from "node:assert/strict";
import test from "node:test";

import {
  classifyMonitoringStatus,
  resolveMonitoringStatus,
  statusClass,
  statusLabel,
} from "../src/websiteMonitoringStatus.js";

test("website monitoring statuses show health without hiding reachability", () => {
  const cases = [
    [200, "healthy", "Healthy"],
    [301, "redirect", "Redirect"],
    [404, "warning", "Warning"],
    [403, "warning", "Warning"],
    [500, "critical", "Critical"],
  ];

  for (const [statusCode, expectedStatus, expectedLabel] of cases) {
    assert.equal(classifyMonitoringStatus(statusCode, true), expectedStatus);
    assert.equal(
      resolveMonitoringStatus(expectedStatus, statusCode, true),
      expectedStatus,
    );
    assert.equal(statusLabel(expectedStatus), expectedLabel);
    assert.equal(statusClass(expectedStatus), expectedStatus);
  }
});

test("connection failures are offline and unchecked websites stay pending", () => {
  assert.equal(classifyMonitoringStatus(null, false), "offline");
  assert.equal(statusLabel("offline"), "Offline");
  assert.equal(statusClass("offline"), "offline");
  assert.equal(classifyMonitoringStatus(null, null), "pending");
  assert.equal(statusLabel("pending"), "Pending first check");
});

test("legacy API responses derive status from the HTTP code", () => {
  assert.equal(resolveMonitoringStatus(undefined, 404, true), "warning");
  assert.equal(resolveMonitoringStatus(undefined, 500, true), "critical");
});
