import assert from "node:assert/strict";
import test from "node:test";

import { resolveApiBaseUrl } from "../src/apiConfig.js";
import client, { setCsrfToken } from "../src/services/apiClient.js";
import {
  loginOperator,
  OperatorApiError,
} from "../src/services/operatorApi.js";

test("production API requests use the same-origin Vercel proxy", () => {
  assert.equal(
    resolveApiBaseUrl({
      isProduction: true,
      configuredApiBaseUrl: "https://tracemindai-gd46.onrender.com",
    }),
    "/api",
  );
  assert.equal(
    resolveApiBaseUrl({
      isProduction: false,
      configuredApiBaseUrl: "http://127.0.0.1:8000",
    }),
    "http://127.0.0.1:8000",
  );
  assert.equal(resolveApiBaseUrl({ isProduction: false }), "http://localhost:8000");
});

test("login verifies that the cookie-backed session is available", async () => {
  const originalAdapter = client.defaults.adapter;
  const requests = [];
  client.defaults.adapter = async (config) => {
    requests.push(config);
    const data =
      config.url === "/operator/login"
        ? { csrf_token: "login-csrf-token" }
        : {
            operator: { username: "operator" },
            csrf_token: "verified-csrf-token",
          };
    return {
      data,
      status: 200,
      statusText: "OK",
      headers: {},
      config,
    };
  };
  setCsrfToken("stale-csrf-token");

  try {
    const session = await loginOperator("operator", "example-password");
    await client.post("/operator/logout", {});
    assert.equal(session.operator.username, "operator");
    assert.deepEqual(
      requests.map(({ url }) => url),
      ["/operator/login", "/operator/session", "/operator/logout"],
    );
    assert.ok(requests.every(({ withCredentials }) => withCredentials));
    assert.equal(requests[0].headers.get("X-CSRF-Token"), undefined);
    assert.equal(requests[1].headers.get("X-CSRF-Token"), undefined);
    assert.equal(
      requests[2].headers.get("X-CSRF-Token"),
      "verified-csrf-token",
    );
  } finally {
    setCsrfToken("");
    client.defaults.adapter = originalAdapter;
  }
});

test("login rejects when the browser did not retain the session cookie", async () => {
  const originalAdapter = client.defaults.adapter;
  let requestCount = 0;
  const requests = [];
  client.defaults.adapter = async (config) => {
    requestCount += 1;
    requests.push(config);
    if (requestCount === 1) {
      return {
        data: { csrf_token: "login-csrf-token" },
        status: 200,
        statusText: "OK",
        headers: {},
        config,
      };
    }
    const error = new Error("Session cookie was not sent.");
    error.response = {
      status: 401,
      data: { detail: "No active operator session." },
      config,
    };
    if (requestCount === 2) throw error;
    return {
      data: {},
      status: 200,
      statusText: "OK",
      headers: {},
      config,
    };
  };

  try {
    await assert.rejects(
      loginOperator("operator", "example-password"),
      (error) => error instanceof OperatorApiError && error.status === 401,
    );
    await client.post("/operator/logout", {});
    assert.equal(requestCount, 3);
    assert.equal(requests[2].headers.get("X-CSRF-Token"), undefined);
  } finally {
    setCsrfToken("");
    client.defaults.adapter = originalAdapter;
  }
});
