import axios from "axios";
import { API_BASE_URL } from "../apiConfig.js";

let csrfToken = "";

export function setCsrfToken(token) {
  csrfToken = typeof token === "string" ? token : "";
}

const client = axios.create({
  baseURL: API_BASE_URL,
  timeout: 10000,
  withCredentials: true,
});

client.interceptors.request.use((config) => {
  if (
    csrfToken &&
    ["post", "put", "patch", "delete"].includes(config.method?.toLowerCase())
  ) {
    config.headers.set("X-CSRF-Token", csrfToken);
  }
  return config;
});

client.interceptors.response.use(
  (response) => response,
  (error) => {
    const url = error.config?.url || "";
    const isOperatorAuthRequest =
      /^\/?operator\/(?:login|session|logout)(?:[/?#]|$)/.test(url);
    if (
      error.response?.status === 401 &&
      !isOperatorAuthRequest &&
      typeof window !== "undefined"
    ) {
      window.dispatchEvent(new Event("operator-session-expired"));
    }
    return Promise.reject(error);
  },
);

export default client;
