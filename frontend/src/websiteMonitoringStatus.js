const STATUS_LABELS = {
  healthy: "Healthy",
  redirect: "Redirect",
  warning: "Warning",
  critical: "Critical",
  offline: "Offline",
  pending: "Pending first check",
  unknown: "Unknown",
};

export function classifyMonitoringStatus(statusCode, isReachable) {
  if (Number.isInteger(statusCode)) {
    if (statusCode >= 200 && statusCode < 300) return "healthy";
    if (statusCode >= 300 && statusCode < 400) return "redirect";
    if (statusCode >= 400 && statusCode < 500) return "warning";
    if (statusCode >= 500 && statusCode < 600) return "critical";
    return "unknown";
  }
  if (isReachable === false) return "offline";
  if (isReachable == null) return "pending";
  return "unknown";
}

export function resolveMonitoringStatus(
  healthStatus,
  statusCode,
  isReachable,
) {
  if (Object.prototype.hasOwnProperty.call(STATUS_LABELS, healthStatus)) {
    return healthStatus;
  }
  return classifyMonitoringStatus(statusCode, isReachable);
}

export function statusLabel(status) {
  return STATUS_LABELS[status] || STATUS_LABELS.unknown;
}

export function statusClass(status) {
  return STATUS_LABELS[status] ? status : "unknown";
}
