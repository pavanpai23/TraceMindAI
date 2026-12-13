import client, { setCsrfToken } from "./apiClient.js";

export class OperatorApiError extends Error {
  constructor(message, status = null) {
    super(message);
    this.name = "OperatorApiError";
    this.status = status;
  }
}

function safeError(error, fallback) {
  const status = error.response?.status ?? null;
  if (error.code === "ECONNABORTED" || error.code === "ETIMEDOUT") {
    return new OperatorApiError(error.message, status);
  }
  if (status === 401) {
    return new OperatorApiError("Sign in with a valid operator account.", status);
  }
  if (status === 403) {
    return new OperatorApiError("The request could not be authorized.", status);
  }
  if (status === 429) {
    return new OperatorApiError(
      "Too many sign-in attempts. Try again later.",
      status,
    );
  }
  if (status === 503) {
    return new OperatorApiError(
      "Operator sign-in is unavailable. Check backend configuration and database connectivity.",
      status,
    );
  }
  return new OperatorApiError(fallback, status);
}

export async function getOperatorSession() {
  try {
    const response = await client.get("/operator/session");
    setCsrfToken(response.data?.csrf_token);
    return response.data;
  } catch (error) {
    setCsrfToken("");
    throw safeError(error, "Unable to verify the operator session.");
  }
}

export async function loginOperator(username, password) {
  setCsrfToken("");
  try {
    const response = await client.post("/operator/login", { username, password });
    setCsrfToken(response.data?.csrf_token);
  } catch (error) {
    setCsrfToken("");
    throw safeError(error, "Unable to sign in.");
  }
  return getOperatorSession();
}

export async function logoutOperator() {
  try {
    await client.post("/operator/logout");
  } catch (error) {
    if (error.response?.status !== 401) {
      throw safeError(error, "Unable to sign out.");
    }
  } finally {
    setCsrfToken("");
  }
}
