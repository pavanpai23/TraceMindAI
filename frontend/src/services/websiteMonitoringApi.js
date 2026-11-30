import client from "./apiClient.js";

export function getMonitoringDashboard() {
  return Promise.all([
    client.get("/websites"),
    client.get("/monitoring/alerts", { params: { limit: 20 } }),
  ]);
}

export function getWebsiteDetails(websiteId) {
  return client.get(`/websites/${websiteId}`);
}

export function getWebsiteHistory(websiteId) {
  return client.get(`/websites/${websiteId}/history`, {
    params: { limit: 100 },
  });
}

export function registerWebsite(website) {
  return client.post("/websites", website);
}

export function deleteWebsite(websiteId) {
  return client.delete(`/websites/${websiteId}`);
}
