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

export function getBrowserMonitoringDashboard(signal) {
  return client.get("/browser-monitoring/targets", { signal });
}

export function getBrowserTargetHistory(targetId, page = 1) {
  return client.get(`/browser-monitoring/targets/${targetId}/history`, {
    params: { page, limit: 20 },
  });
}

export function registerBrowserTarget(target) {
  return client.post("/browser-monitoring/targets", target);
}

export function updateBrowserTarget(targetId, target) {
  return client.put(`/browser-monitoring/targets/${targetId}`, target);
}

export function queueBrowserCheck(targetId) {
  return client.post(`/browser-monitoring/targets/${targetId}/checks`);
}

export function deleteBrowserTarget(targetId) {
  return client.delete(`/browser-monitoring/targets/${targetId}`);
}

export function getBrowserResult(resultId) {
  return client.get(`/browser-monitoring/results/${resultId}`);
}

export function getBrowserScreenshot(resultId) {
  return client.get(`/browser-monitoring/results/${resultId}/screenshot`, {
    responseType: "blob",
  });
}
