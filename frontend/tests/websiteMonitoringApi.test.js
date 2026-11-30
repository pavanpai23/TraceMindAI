import assert from "node:assert/strict";
import test from "node:test";

import client, { setCsrfToken } from "../src/services/apiClient.js";
import {
  deleteWebsite,
  getMonitoringDashboard,
  getWebsiteDetails,
  getWebsiteHistory,
  registerWebsite,
} from "../src/services/websiteMonitoringApi.js";

test("website monitoring API uses operator credentials and CSRF on mutations", async () => {
  const originalAdapter = client.defaults.adapter;
  const requests = [];
  const websiteId = "a".repeat(32);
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
  setCsrfToken("monitoring-csrf-token");

  try {
    await getMonitoringDashboard();
    await getWebsiteDetails(websiteId);
    await getWebsiteHistory(websiteId);
    await registerWebsite({
      name: "Authorized site",
      url: "https://example.org/",
      environment: "production",
      interval_seconds: 300,
    });
    await deleteWebsite(websiteId);

    assert.deepEqual(
      requests.map(({ method, url }) => [method, url]),
      [
        ["get", "/websites"],
        ["get", "/monitoring/alerts"],
        ["get", `/websites/${websiteId}`],
        ["get", `/websites/${websiteId}/history`],
        ["post", "/websites"],
        ["delete", `/websites/${websiteId}`],
      ],
    );
    assert.ok(requests.every(({ withCredentials }) => withCredentials));
    assert.equal(requests[1].params.limit, 20);
    assert.equal(requests[3].params.limit, 100);
    assert.ok(
      requests.slice(0, 4).every(
        ({ headers }) => headers.get("X-CSRF-Token") === undefined,
      ),
    );
    assert.ok(
      requests.slice(4).every(
        ({ headers }) =>
          headers.get("X-CSRF-Token") === "monitoring-csrf-token",
      ),
    );
    assert.equal(
      JSON.parse(requests[4].data).authorized,
      undefined,
    );
  } finally {
    setCsrfToken("");
    client.defaults.adapter = originalAdapter;
  }
});
