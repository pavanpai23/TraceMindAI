import client from "./apiClient.js";

export function getIncidents(filters = {}) {
  return client.get("/incidents", { params: filters });
}

export function getIncident(incidentId) {
  return client.get(`/incidents/${incidentId}`);
}

export function acknowledgeIncident(incidentId) {
  return client.post(`/incidents/${incidentId}/acknowledge`);
}

export function updateIncident(incidentId, changes) {
  return client.patch(`/incidents/${incidentId}`, changes);
}
