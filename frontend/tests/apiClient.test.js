import assert from "node:assert/strict";
import test from "node:test";

import client from "../src/services/apiClient.js";

test("401 protected API responses expire the operator session", async () => {
  const originalAdapter = client.defaults.adapter;
  const originalWindow = globalThis.window;
  const dispatchedEvents = [];
  globalThis.window = {
    dispatchEvent(event) {
      dispatchedEvents.push(event.type);
    },
  };
  client.defaults.adapter = async (config) => {
    const error = new Error("Unauthorized");
    error.config = config;
    error.response = { status: 401, data: {}, config };
    throw error;
  };

  try {
    await assert.rejects(client.get("/analyses"));
    assert.deepEqual(dispatchedEvents, ["operator-session-expired"]);

    dispatchedEvents.length = 0;
    await assert.rejects(client.get("/operator/session"));
    assert.deepEqual(dispatchedEvents, []);
  } finally {
    client.defaults.adapter = originalAdapter;
    if (originalWindow === undefined) {
      delete globalThis.window;
    } else {
      globalThis.window = originalWindow;
    }
  }
});

test("API timeouts keep the existing limit and return actionable retry guidance", async () => {
  const originalAdapter = client.defaults.adapter;
  client.defaults.adapter = async (config) => {
    const error = new Error("timeout of 10000ms exceeded");
    error.code = "ECONNABORTED";
    error.config = config;
    throw error;
  };

  try {
    assert.equal(client.defaults.timeout, 10000);
    await assert.rejects(
      client.get("/browser-monitoring/targets"),
      /timed out after 10 seconds\. Check the latest status before retrying\./,
    );
  } finally {
    client.defaults.adapter = originalAdapter;
  }
});

test("API client preserves a backend service error for the dashboard", async () => {
  const originalAdapter = client.defaults.adapter;
  const backendError = new Error("Request failed");
  backendError.response = {
    status: 503,
    data: { detail: "Website monitoring is temporarily unavailable." },
  };
  client.defaults.adapter = async () => {
    throw backendError;
  };

  try {
    await assert.rejects(
      client.get("/websites"),
      (error) =>
        error.response?.status === 503 &&
        error.response.data.detail ===
          "Website monitoring is temporarily unavailable.",
    );
  } finally {
    client.defaults.adapter = originalAdapter;
  }
});
