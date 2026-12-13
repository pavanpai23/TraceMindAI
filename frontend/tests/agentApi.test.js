import assert from "node:assert/strict";
import test from "node:test";

import client from "../src/services/apiClient.js";
import {
  AgentApiError,
  startAgentAnalysis,
} from "../src/services/agentApi.js";

test("startAgentAnalysis submits filters to the selected agent endpoint", async () => {
  const originalPost = client.post;
  const request = {
    application_id: "checkout",
    environment: "production",
    batch_limit: 3,
    batch_offset: 2,
  };
  const receipt = {
    analysis_id: "a".repeat(32),
    status: "queued",
    source_batch_ids: ["b".repeat(32)],
    source_record_count: 12,
  };
  let submittedPath;
  let submittedBody;
  client.post = async (path, body) => {
    submittedPath = path;
    submittedBody = body;
    return { data: receipt };
  };

  try {
    assert.deepEqual(
      await startAgentAnalysis("c".repeat(32), request),
      receipt,
    );
    assert.equal(submittedPath, `/agents/${"c".repeat(32)}/analyses`);
    assert.deepEqual(submittedBody, request);
  } finally {
    client.post = originalPost;
  }
});

test("startAgentAnalysis reports missing agents and backend failures clearly", async () => {
  const originalPost = client.post;
  const originalWindow = globalThis.window;
  globalThis.window = { dispatchEvent() {} };
  try {
    for (const [status, message] of [
      [401, "invalid or expired"],
      [403, "not authorized"],
      [404, "could not be found"],
      [500, "could not complete"],
    ]) {
      client.post = async () => {
        throw { response: { status } };
      };
      await assert.rejects(
        startAgentAnalysis("c".repeat(32), {}),
        (error) =>
          error instanceof AgentApiError &&
          error.status === status &&
          error.message.includes(message),
      );
    }
  } finally {
    client.post = originalPost;
    if (originalWindow === undefined) {
      delete globalThis.window;
    } else {
      globalThis.window = originalWindow;
    }
  }
});

test("startAgentAnalysis explains a backend request timeout", async () => {
  const originalPost = client.post;
  client.post = async () => {
    const error = new Error(
      "The request timed out after 10 seconds. Check the latest status before retrying.",
    );
    error.code = "ECONNABORTED";
    throw error;
  };

  try {
    await assert.rejects(
      startAgentAnalysis("c".repeat(32), {}),
      (error) =>
        error instanceof AgentApiError &&
        error.message.includes("Check the latest status before retrying."),
    );
  } finally {
    client.post = originalPost;
  }
});
