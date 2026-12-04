import assert from "node:assert/strict";
import test from "node:test";

import client, { setCsrfToken } from "../src/services/apiClient.js";
import {
  acknowledgeIncident,
  getIncident,
  getIncidents,
  updateIncident,
} from "../src/services/incidentsApi.js";

test("incident API keeps reads authenticated and sends CSRF on management mutations", async () => {
  const originalAdapter = client.defaults.adapter;
  const requests = [];
  const incidentId = "a".repeat(32);
  client.defaults.adapter = async (config) => {
    requests.push(config);
    return {
      data: {},
      status: 200,
      statusText: "OK",
      headers: {},
      config,
    };
  };
  setCsrfToken("incident-csrf-token");

  try {
    await getIncidents({
      page: 2,
      limit: 25,
      severity: "critical",
      status: "open",
      search: "checkout",
    });
    await getIncident(incidentId);
    await acknowledgeIncident(incidentId);
    await updateIncident(incidentId, {
      status: "resolved",
      resolution_notes: "Service recovered.",
    });

    assert.deepEqual(
      requests.map(({ method, url }) => [method, url]),
      [
        ["get", "/incidents"],
        ["get", `/incidents/${incidentId}`],
        ["post", `/incidents/${incidentId}/acknowledge`],
        ["patch", `/incidents/${incidentId}`],
      ],
    );
    assert.equal(requests[0].params.page, 2);
    assert.equal(requests[0].params.severity, "critical");
    assert.ok(requests.every(({ withCredentials }) => withCredentials));
    assert.ok(
      requests.slice(0, 2).every(
        ({ headers }) => headers.get("X-CSRF-Token") === undefined,
      ),
    );
    assert.ok(
      requests.slice(2).every(
        ({ headers }) =>
          headers.get("X-CSRF-Token") === "incident-csrf-token",
      ),
    );
  } finally {
    setCsrfToken("");
    client.defaults.adapter = originalAdapter;
  }
});
