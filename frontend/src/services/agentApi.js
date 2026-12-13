import client from "./apiClient.js";

export class AgentApiError extends Error {
  constructor(message, status = null) {
    super(message);
    this.name = "AgentApiError";
    this.status = status;
  }
}

function requestFailed(error, fallback) {
  const status = error.response?.status ?? null;
  if (error.code === "ECONNABORTED" || error.code === "ETIMEDOUT") {
    return new AgentApiError(error.message, status);
  }
  const detail = error.response?.data?.detail;
  const backendMessage =
    typeof detail === "string"
      ? detail
      : typeof detail?.message === "string"
        ? detail.message
        : "";
  if (status === 401 || status === 403) {
    return new AgentApiError(
      status === 401
        ? "Your operator session is invalid or expired. Sign in again."
        : "This operator session is not authorized for the requested action.",
      status,
    );
  }
  if (status === 503) {
    return new AgentApiError(
      "Agent management is temporarily unavailable. Check backend configuration and database connectivity.",
      status,
    );
  }
  if (status === 404) {
    return new AgentApiError(
      "The selected agent or analysis could not be found. Refresh the agent list and try again.",
      status,
    );
  }
  if (status === 422) {
    return new AgentApiError(
      backendMessage || "The selected filters contain no analyzable log batches.",
      status,
    );
  }
  if (status === 500) {
    return new AgentApiError(
      "The backend could not complete this agent request. Try again later or check backend logs.",
      status,
    );
  }
  if (status !== null) {
    return new AgentApiError(
      `The agent service request failed (HTTP ${status}).`,
      status,
    );
  }
  return new AgentApiError(fallback);
}

async function get(path, options, fallback) {
  try {
    const response = await client.get(path, options);
    return response.data;
  } catch (error) {
    throw requestFailed(error, fallback);
  }
}

export async function listAgents(limit = 100, signal) {
  const data = await get(
    "/agents",
    { params: { limit }, signal },
    "Unable to connect to the agent service.",
  );
  if (!Array.isArray(data?.agents)) {
    throw new AgentApiError("The agent list response was invalid.");
  }
  return data.agents;
}

export async function revokeAgent(agentId) {
  try {
    const response = await client.post(`/agents/${agentId}/revoke`);
    return response.data;
  } catch (error) {
    throw requestFailed(error, "Unable to revoke this agent.");
  }
}

export async function listAgentAnalyses(agentId, filters = {}, signal) {
  const data = await get(
    `/agents/${agentId}/analyses`,
    { params: { limit: 100, ...filters }, signal },
    "Unable to load agent analysis history.",
  );
  if (!Array.isArray(data?.analyses)) {
    throw new AgentApiError("The agent analysis history response was invalid.");
  }
  return data.analyses;
}

export async function startAgentAnalysis(agentId, filters) {
  let data;
  try {
    const response = await client.post(`/agents/${agentId}/analyses`, filters);
    data = response.data;
  } catch (error) {
    throw requestFailed(error, "Unable to submit agent analysis.");
  }
  if (
    typeof data?.analysis_id !== "string" ||
    typeof data?.status !== "string" ||
    !Array.isArray(data?.source_batch_ids)
  ) {
    throw new AgentApiError("The agent analysis submission response was invalid.");
  }
  return data;
}

export async function getAgentAnalysis(agentId, analysisId, signal) {
  return get(
    `/agents/${agentId}/analyses/${analysisId}`,
    { signal },
    "Unable to load this agent analysis.",
  );
}

export async function getAgentAnalysisStatus(agentId, analysisId, signal) {
  const data = await get(
    `/agents/${agentId}/analyses/${analysisId}/status`,
    { signal },
    "Unable to load the agent analysis status.",
  );
  if (!data?.analysis || typeof data.analysis.status !== "string") {
    throw new AgentApiError("The agent analysis status response was invalid.");
  }
  return data.analysis;
}
