import assert from "node:assert/strict";
import test from "node:test";

import client, { setCsrfToken } from "../src/services/apiClient.js";
import {
  deleteBrowserTarget,
  getBrowserMonitoringDashboard,
  getBrowserResult,
  getBrowserScreenshot,
  getBrowserTargetHistory,
  queueBrowserCheck,
  registerBrowserTarget,
  updateBrowserTarget,
} from "../src/services/websiteMonitoringApi.js";

test("browser monitoring API uses authenticated routes and CSRF on mutations", async () => {
  const originalAdapter = client.defaults.adapter;
  const requests = [];
  const targetId = "a".repeat(32);
  const resultId = "b".repeat(32);
  client.defaults.adapter = async (config) => {
    requests.push(config);
    return {
      data: {},
      status: config.method === "delete" ? 204 : 200,
      statusText: "OK",
      headers: {},
      config,
    };
  };
  setCsrfToken("browser-csrf-token");

  try {
    await getBrowserMonitoringDashboard();
    await getBrowserTargetHistory(targetId);
    await getBrowserTargetHistory(targetId, 2);
    await getBrowserResult(resultId);
    await getBrowserScreenshot(resultId);
    await registerBrowserTarget({ name: "Site" });
    await updateBrowserTarget(targetId, { name: "Updated site" });
    await queueBrowserCheck(targetId);
    await deleteBrowserTarget(targetId);

    assert.deepEqual(
      requests.map(({ method, url }) => [method, url]),
      [
        ["get", "/browser-monitoring/targets"],
        ["get", `/browser-monitoring/targets/${targetId}/history`],
        ["get", `/browser-monitoring/targets/${targetId}/history`],
        ["get", `/browser-monitoring/results/${resultId}`],
        ["get", `/browser-monitoring/results/${resultId}/screenshot`],
        ["post", "/browser-monitoring/targets"],
        ["put", `/browser-monitoring/targets/${targetId}`],
        ["post", `/browser-monitoring/targets/${targetId}/checks`],
        ["delete", `/browser-monitoring/targets/${targetId}`],
      ],
    );
    assert.equal(requests[1].params.page, 1);
    assert.equal(requests[1].params.limit, 20);
    assert.equal(requests[2].params.page, 2);
    assert.equal(requests[4].responseType, "blob");
    assert.ok(requests.every(({ withCredentials }) => withCredentials));
    assert.ok(
      requests.slice(0, 5).every(
        ({ headers }) => headers.get("X-CSRF-Token") === undefined,
      ),
    );
    assert.ok(
      requests.slice(5).every(
        ({ headers }) =>
          headers.get("X-CSRF-Token") === "browser-csrf-token",
      ),
    );
  } finally {
    setCsrfToken("");
    client.defaults.adapter = originalAdapter;
  }
});
