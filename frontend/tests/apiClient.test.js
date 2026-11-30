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
