export function resolveApiBaseUrl({
  isProduction,
  configuredApiBaseUrl,
} = {}) {
  if (isProduction) return "/api";
  return configuredApiBaseUrl || "http://localhost:8000";
}

export const API_BASE_URL = resolveApiBaseUrl({
  isProduction: import.meta.env?.PROD,
  configuredApiBaseUrl: import.meta.env?.VITE_API_BASE_URL,
});
