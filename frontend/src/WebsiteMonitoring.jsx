import { lazy, Suspense, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  BellRing,
  BrainCircuit,
  Bug,
  Clock3,
  ExternalLink,
  FileSearch,
  Globe,
  History,
  LayoutDashboard,
  LoaderCircle,
  Plus,
  RefreshCw,
  Settings,
  ShieldCheck,
  Trash2,
  Server,
  ChartNoAxesCombined,
} from "lucide-react";
import {
  deleteWebsite,
  getMonitoringDashboard,
  getWebsiteDetails,
  registerWebsite,
  getWebsiteHistory,
} from "./services/websiteMonitoringApi.js";
import {
  resolveMonitoringStatus,
  statusClass,
  statusLabel,
} from "./websiteMonitoringStatus.js";
const BrowserMonitoring = lazy(() => import("./BrowserMonitoring.jsx"));

const EMPTY_FORM = {
  name: "",
  url: "",
  environment: "production",
  application_id: "",
  service_name: "",
  interval_seconds: "300",
};

function formatTime(value) {
  if (!value) return "—";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? "—" : parsed.toLocaleString();
}

function checkErrorLabel(errorCode) {
  const labels = {
    connection_timeout: "Connection timed out",
    connection_refused: "Connection refused",
    connection_reset: "Connection reset",
    connection_aborted: "Connection aborted",
    network_unreachable: "Network route unavailable",
    outbound_access_denied: "Outbound connection blocked",
    tls_certificate_time_invalid: "TLS certificate is expired or not yet valid",
    tls_hostname_mismatch: "TLS certificate hostname mismatch",
    tls_certificate_untrusted: "TLS certificate chain is not trusted",
    tls_certificate_validation_failed: "TLS certificate validation failed",
    tls_handshake_failed: "TLS handshake failed",
    http_protocol_error: "Invalid HTTP response",
    dns_failure: "DNS lookup failed",
    unsafe_target: "Target rejected by safety checks",
    http_server_error: "HTTP server error",
    connection_failed: "Network connection failed",
  };
  return labels[errorCode] || "Check failed";
}

function apiError(error, fallback) {
  return (
    error.response?.data?.detail ||
    error.response?.data?.error?.message ||
    error.message ||
    fallback
  );
}

function WebsiteMonitoring({ activeTab, onNavigate }) {
  const [view, setView] = useState("dashboard");
  const [websites, setWebsites] = useState([]);
  const [summary, setSummary] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [dashboardLoading, setDashboardLoading] = useState(true);
  const [dashboardError, setDashboardError] = useState("");
  const [dashboardRevision, setDashboardRevision] = useState(0);
  const [form, setForm] = useState(EMPTY_FORM);
  const [saving, setSaving] = useState(false);
  const [selectedWebsiteId, setSelectedWebsiteId] = useState("");
  const [selectedWebsite, setSelectedWebsite] = useState(null);
  const [websiteHistory, setWebsiteHistory] = useState([]);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState("");
  const [deletingWebsiteId, setDeletingWebsiteId] = useState("");

  useEffect(() => {
    if (view !== "dashboard") return undefined;

    let active = true;
    const loadDashboard = async () => {
      try {
        const [websiteResponse, alertResponse] = await getMonitoringDashboard();
        if (
          !Array.isArray(websiteResponse.data?.websites) ||
          !Array.isArray(alertResponse.data?.alerts)
        ) {
          throw new Error("The monitoring response was invalid.");
        }
        if (active) {
          setWebsites(websiteResponse.data.websites);
          setSummary(websiteResponse.data.summary);
          setAlerts(alertResponse.data.alerts);
          setDashboardError("");
        }
      } catch (error) {
        if (active) {
          setDashboardError(
            apiError(error, "Unable to load website monitoring data."),
          );
        }
      } finally {
        if (active) setDashboardLoading(false);
      }
    };

    loadDashboard();
    const refreshTimer = window.setInterval(loadDashboard, 15000);
    return () => {
      active = false;
      window.clearInterval(refreshTimer);
    };
  }, [view, dashboardRevision]);

  useEffect(() => {
    if (!selectedWebsiteId || !["details", "history"].includes(view)) {
      return undefined;
    }

    let active = true;
    const loadWebsite = async () => {
      try {
        const [websiteResponse, historyResponse] = await Promise.all([
          getWebsiteDetails(selectedWebsiteId),
          getWebsiteHistory(selectedWebsiteId),
        ]);
        if (!Array.isArray(historyResponse.data?.history)) {
          throw new Error("The website history response was invalid.");
        }
        if (active) {
          setSelectedWebsite(websiteResponse.data?.website ?? null);
          setWebsiteHistory(historyResponse.data.history);
          setDetailError("");
        }
      } catch (error) {
        if (active) {
          setDetailError(
            apiError(error, "Unable to load website details."),
          );
        }
      } finally {
        if (active) setDetailLoading(false);
      }
    };

    loadWebsite();
    return () => {
      active = false;
    };
  }, [selectedWebsiteId, view]);

  const refreshDashboard = () => {
    setDashboardLoading(true);
    setDashboardError("");
    setDashboardRevision((revision) => revision + 1);
  };

  const openWebsite = (websiteId, nextView) => {
    setSelectedWebsiteId(websiteId);
    setSelectedWebsite(null);
    setWebsiteHistory([]);
    setDetailLoading(true);
    setDetailError("");
    setView(nextView);
  };

  const returnToDashboard = () => {
    setDashboardLoading(true);
    setDashboardError("");
    setView("dashboard");
    setDashboardRevision((revision) => revision + 1);
  };

  const submitWebsite = async (event) => {
    event.preventDefault();
    const applicationId = form.application_id.trim();
    const serviceName = form.service_name.trim();
    if (Boolean(applicationId) !== Boolean(serviceName)) {
      setDashboardError(
        "Enter both an application ID and a service name to correlate incidents.",
      );
      return;
    }
    setSaving(true);
    setDashboardError("");
    try {
      await registerWebsite({
        name: form.name,
        url: form.url,
        environment: form.environment,
        interval_seconds: Number(form.interval_seconds),
        ...(applicationId
          ? {
              application_id: applicationId,
              service_name: serviceName,
            }
          : {}),
      });
      setForm(EMPTY_FORM);
      refreshDashboard();
    } catch (error) {
      setDashboardError(
        apiError(error, "Unable to register this website."),
      );
    } finally {
      setSaving(false);
    }
  };

  const removeWebsite = async (websiteId) => {
    setDeletingWebsiteId(websiteId);
    setDashboardError("");
    try {
      await deleteWebsite(websiteId);
      setWebsites((items) =>
        items.filter((website) => website.website_id !== websiteId),
      );
      refreshDashboard();
    } catch (error) {
      setDashboardError(
        apiError(error, "Unable to remove this monitored website."),
      );
    } finally {
      setDeletingWebsiteId("");
    }
  };

  const sidebarItems = [
    { name: "Overview", icon: LayoutDashboard },
    { name: "Log Analyzer", icon: FileSearch },
    { name: "Anomalies", icon: AlertTriangle },
    { name: "Error Clusters", icon: Bug },
    { name: "Root Cause", icon: BrainCircuit },
    { name: "Analysis History", icon: History },
    { name: "Website Monitoring", icon: Globe },
    { name: "Incident Intelligence", icon: BellRing },
    { name: "Agent Management", icon: Server },
    { name: "Agent Analysis", icon: ChartNoAxesCombined },
    { name: "Settings", icon: Settings },
  ];

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <Activity size={25} />
          </div>
          <div>
            <h2>
              TraceMind<span> AI</span>
            </h2>
            <p>INTELLIGENT DEBUGGING</p>
          </div>
        </div>
        <p className="menu-label">WORKSPACE</p>
        <nav>
          {sidebarItems.map(({ name, icon: Icon }) => (
            <button
              key={name}
              aria-label={name}
              title={name}
              className={activeTab === name ? "nav-item active" : "nav-item"}
              onClick={() => onNavigate(name)}
            >
              <Icon size={19} />
              {name}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <ShieldCheck size={18} />
          <div>
            <strong>Authorized targets only</strong>
            <p>Public HTTP/HTTPS checks</p>
          </div>
        </div>
      </aside>

      <main className="main monitoring-main">
        <header className="topbar">
          <div>
            <p className="breadcrumb">
              Workspace / Website Monitoring
              {view !== "dashboard" && selectedWebsite
                ? ` / ${selectedWebsite.name}`
                : ""}
            </p>
            <h1>
              {view === "dashboard"
                ? "Website Monitoring"
                : view === "details"
                  ? "Website Details"
                  : "Monitoring History"}
            </h1>
          </div>
          {view === "dashboard" ? (
            <button
              className="monitor-secondary-btn"
              onClick={refreshDashboard}
              disabled={dashboardLoading}
            >
              {dashboardLoading ? (
                <LoaderCircle size={16} className="monitor-spinner" />
              ) : (
                <RefreshCw size={16} />
              )}
              Refresh
            </button>
          ) : (
            <button className="monitor-secondary-btn" onClick={returnToDashboard}>
              <ArrowLeft size={16} />
              All websites
            </button>
          )}
        </header>

        {view === "dashboard" ? (
          <>
            <section className="welcome monitoring-welcome">
              <div>
                <p className="eyebrow">AUTHORIZED ENDPOINT CHECKS</p>
                <h2>Know when your websites need attention.</h2>
                <p>
                  Public HTTP/HTTPS endpoints are checked on your schedule.
                  Redirects are not followed, and private network targets are
                  blocked.
                </p>
              </div>
              <Globe size={58} />
            </section>

            {dashboardError && (
              <p className="error-message" role="alert">
                {dashboardError}
              </p>
            )}

            <section className="stats monitoring-stats">
              {[
                ["Websites", summary?.total_websites],
                ["Reachable", summary?.reachable ?? summary?.online],
                ["Offline", summary?.offline],
                ["Avg. response", summary?.average_response_time_ms == null
                  ? null
                  : `${summary.average_response_time_ms} ms`],
                ["Avg. uptime", summary?.average_uptime_percentage == null
                  ? null
                  : `${summary.average_uptime_percentage}%`],
              ].map(([label, value]) => (
                <div className="stat-card" key={label}>
                  <div className="stat-top">
                    <span>{label}</span>
                    <Activity size={18} />
                  </div>
                  <h2>{dashboardLoading ? "…" : value ?? "—"}</h2>
                </div>
              ))}
            </section>

            <section className="content-grid monitoring-grid">
              <div className="panel">
                <div className="panel-heading">
                  <div>
                    <h3>Monitored websites</h3>
                    <p>Only checks performed by the worker appear here.</p>
                  </div>
                  <Globe size={21} />
                </div>

                {dashboardLoading && websites.length === 0 ? (
                  <div className="empty-state" role="status">
                    <LoaderCircle
                      size={28}
                      className="monitor-spinner"
                    />
                    <p>Loading monitoring data...</p>
                  </div>
                ) : dashboardError && websites.length === 0 ? (
                  <div className="monitor-empty-state">
                    <p>Website data is unavailable.</p>
                    <button
                      className="monitor-secondary-btn"
                      onClick={refreshDashboard}
                    >
                      Retry
                    </button>
                  </div>
                ) : websites.length === 0 ? (
                  <div className="monitor-empty-state">
                    <Globe size={34} />
                    <strong>No websites registered</strong>
                    <span>
                      Add an authorized public website to start real checks.
                    </span>
                  </div>
                ) : (
                  <div className="monitor-site-list">
                    {websites.map((website) => (
                      <article
                        className="monitor-site-row"
                        key={website.website_id}
                      >
                        <div className="monitor-site-info">
                          <span className={`monitor-status ${statusClass(
                            resolveMonitoringStatus(
                              website.health_status,
                              website.last_status_code,
                              website.is_reachable ?? website.is_online,
                            ),
                          )}`}>
                            <span />
                            {statusLabel(resolveMonitoringStatus(
                              website.health_status,
                              website.last_status_code,
                              website.is_reachable ?? website.is_online,
                            ))}
                          </span>
                          <strong>{website.name}</strong>
                          <span className="monitor-url">{website.url}</span>
                          <span className="monitor-environment">
                            {website.environment}
                          </span>
                        </div>
                        <div className="monitor-site-metrics">
                          <span>
                            {website.last_response_time_ms == null
                              ? "—"
                              : `${website.last_response_time_ms} ms`}
                          </span>
                          <small>
                            Status {website.last_status_code ?? "—"} · uptime{" "}
                            {website.uptime_percentage == null
                              ? "—"
                              : `${website.uptime_percentage}%`}
                          </small>
                          <small>
                            Last checked {formatTime(website.last_checked_at)}
                          </small>
                          {website.last_error_code && (
                            <small>
                              Check issue: {checkErrorLabel(website.last_error_code)}
                            </small>
                          )}
                        </div>
                        <div className="monitor-row-actions">
                          <button
                            className="monitor-secondary-btn"
                            onClick={() =>
                              openWebsite(website.website_id, "details")
                            }
                          >
                            Details
                          </button>
                          <button
                            className="monitor-icon-btn"
                            aria-label={`Remove ${website.name}`}
                            title="Remove website and monitoring history"
                            disabled={deletingWebsiteId === website.website_id}
                            onClick={() => removeWebsite(website.website_id)}
                          >
                            {deletingWebsiteId === website.website_id ? (
                              <LoaderCircle
                                size={16}
                                className="monitor-spinner"
                              />
                            ) : (
                              <Trash2 size={16} />
                            )}
                          </button>
                        </div>
                      </article>
                    ))}
                  </div>
                )}
              </div>

              <div className="panel">
                <div className="panel-heading">
                  <div>
                    <h3>Incident alerts</h3>
                    <p>One downtime and one recovery alert per incident.</p>
                  </div>
                  <BellRing size={21} />
                </div>
                {dashboardLoading && alerts.length === 0 ? (
                  <div className="empty-state" role="status">
                    <LoaderCircle
                      size={24}
                      className="monitor-spinner"
                    />
                    <p>Loading alerts...</p>
                  </div>
                ) : alerts.length === 0 ? (
                  <div className="monitor-empty-state">
                    <BellRing size={30} />
                    <span>No monitoring incidents recorded.</span>
                  </div>
                ) : (
                  <div className="monitor-alert-list">
                    {alerts.map((alert) => (
                      <article
                        className={`monitor-alert ${alert.kind}`}
                        key={alert.alert_id}
                      >
                        <strong>
                          {alert.kind === "recovery"
                            ? "Website recovered"
                            : "Website downtime"}
                        </strong>
                        <span>{alert.message}</span>
                        <small>{formatTime(alert.created_at)}</small>
                      </article>
                    ))}
                  </div>
                )}
              </div>
            </section>

            <section className="panel monitor-register-panel">
              <div className="panel-heading">
                <div>
                  <h3>Register an authorized website</h3>
                  <p>
                    Use a public HTTP/HTTPS URL on port 80 or 443. Query
                    strings, credentials, and redirects are not accepted.
                  </p>
                </div>
                <Plus size={21} />
              </div>
              <form className="monitor-form" onSubmit={submitWebsite}>
                <label>
                  Website name
                  <input
                    required
                    maxLength={100}
                    value={form.name}
                    onChange={(event) =>
                      setForm({ ...form, name: event.target.value })
                    }
                  />
                </label>
                <label>
                  Website URL
                  <input
                    required
                    type="url"
                    maxLength={2048}
                    placeholder="https://example.com/health"
                    value={form.url}
                    onChange={(event) =>
                      setForm({ ...form, url: event.target.value })
                    }
                  />
                </label>
                <label>
                  Environment
                  <input
                    required
                    maxLength={50}
                    value={form.environment}
                    onChange={(event) =>
                      setForm({ ...form, environment: event.target.value })
                    }
                  />
                </label>
                <label>
                  Application ID (optional)
                  <input
                    maxLength={64}
                    value={form.application_id}
                    onChange={(event) =>
                      setForm({ ...form, application_id: event.target.value })
                    }
                  />
                </label>
                <label>
                  Service name (required with application ID)
                  <input
                    maxLength={128}
                    value={form.service_name}
                    onChange={(event) =>
                      setForm({ ...form, service_name: event.target.value })
                    }
                  />
                </label>
                <label>
                  Check interval
                  <select
                    value={form.interval_seconds}
                    onChange={(event) =>
                      setForm({ ...form, interval_seconds: event.target.value })
                    }
                  >
                    <option value="60">Every minute</option>
                    <option value="300">Every 5 minutes</option>
                    <option value="900">Every 15 minutes</option>
                    <option value="3600">Every hour</option>
                  </select>
                </label>
                <button
                  className="primary-btn"
                  type="submit"
                  disabled={saving}
                >
                  {saving ? (
                    <>
                      <LoaderCircle
                        size={17}
                        className="monitor-spinner"
                      />
                      Registering...
                    </>
                  ) : (
                    <>
                      <Plus size={17} />
                      Add website
                    </>
                  )}
                </button>
              </form>
              <p className="monitor-safety-note">
                Checks send one bounded GET request at a time, never follow
                redirects, and reject private or non-public DNS results.
              </p>
            </section>
            <Suspense
              fallback={
                <div className="page-loading" role="status">
                  Loading browser monitoring…
                </div>
              }
            >
              <BrowserMonitoring />
            </Suspense>
          </>
        ) : (
          <section className="panel monitor-detail-panel">
            <div className="panel-heading">
              <div>
                <h3>
                  {view === "history"
                    ? "Recent monitoring checks"
                    : selectedWebsite?.name || "Website details"}
                </h3>
                <p>
                  {view === "history"
                    ? "Actual checks recorded by the background worker."
                    : "Latest status and monitoring configuration."}
                </p>
              </div>
              {view === "history" ? (
                <Clock3 size={21} />
              ) : (
                <Globe size={21} />
              )}
            </div>

            {detailError && (
              <p className="error-message" role="alert">
                {detailError}
              </p>
            )}
            {detailLoading ? (
              <div className="empty-state" role="status">
                <LoaderCircle size={28} className="monitor-spinner" />
                <p>Loading website data...</p>
              </div>
            ) : !selectedWebsite ? (
              <div className="monitor-empty-state">
                <span>Website data is unavailable.</span>
              </div>
            ) : (
              <>
                {view === "details" && (
                  <div className="monitor-detail-grid">
                    <div className="monitor-detail-status">
                      <span className={`monitor-status ${statusClass(
                        resolveMonitoringStatus(
                          selectedWebsite.health_status,
                          selectedWebsite.last_status_code,
                          selectedWebsite.is_reachable ??
                            selectedWebsite.is_online,
                        ),
                      )}`}>
                        <span />
                        {statusLabel(resolveMonitoringStatus(
                          selectedWebsite.health_status,
                          selectedWebsite.last_status_code,
                          selectedWebsite.is_reachable ??
                            selectedWebsite.is_online,
                        ))}
                      </span>
                      <h2>{selectedWebsite.name}</h2>
                      <a
                        href={selectedWebsite.url}
                        target="_blank"
                        rel="noreferrer"
                      >
                        {selectedWebsite.url}
                        <ExternalLink size={14} />
                      </a>
                    </div>
                    <dl>
                      <div>
                        <dt>Environment</dt>
                        <dd>{selectedWebsite.environment}</dd>
                      </div>
                      <div>
                        <dt>Check interval</dt>
                        <dd>{selectedWebsite.interval_seconds} seconds</dd>
                      </div>
                      {selectedWebsite.application_id && (
                        <div>
                          <dt>Application / service</dt>
                          <dd>
                            {selectedWebsite.application_id} /{" "}
                            {selectedWebsite.service_name}
                          </dd>
                        </div>
                      )}
                      <div>
                        <dt>Last HTTP status</dt>
                        <dd>{selectedWebsite.last_status_code ?? "—"}</dd>
                      </div>
                      <div>
                        <dt>Last response time</dt>
                        <dd>
                          {selectedWebsite.last_response_time_ms == null
                            ? "—"
                            : `${selectedWebsite.last_response_time_ms} ms`}
                        </dd>
                      </div>
                      {selectedWebsite.last_error_code && (
                        <div>
                          <dt>Last check issue</dt>
                          <dd>{checkErrorLabel(selectedWebsite.last_error_code)}</dd>
                        </div>
                      )}
                      <div>
                        <dt>Uptime (checks)</dt>
                        <dd>
                          {selectedWebsite.uptime_percentage == null
                            ? "No checks yet"
                            : `${selectedWebsite.uptime_percentage}%`}
                        </dd>
                      </div>
                      <div>
                        <dt>Created</dt>
                        <dd>{formatTime(selectedWebsite.created_at)}</dd>
                      </div>
                    </dl>
                    <button
                      className="primary-btn"
                      onClick={() => openWebsite(selectedWebsite.website_id, "history")}
                    >
                      <History size={17} />
                      View monitoring history
                    </button>
                  </div>
                )}
                {view === "history" &&
                  (websiteHistory.length === 0 ? (
                    <div className="monitor-empty-state">
                      <History size={32} />
                      <strong>No completed checks yet</strong>
                      <span>
                        History will appear after the background worker checks
                        this website.
                      </span>
                    </div>
                  ) : (
                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>Checked at</th>
                            <th>Status</th>
                            <th>HTTP code</th>
                            <th>Response time</th>
                            <th>Check result</th>
                          </tr>
                        </thead>
                        <tbody>
                          {websiteHistory.map((check) => (
                            <tr key={check.history_id}>
                              <td>{formatTime(check.checked_at)}</td>
                              <td>
                                <span className={`monitor-status ${statusClass(
                                  resolveMonitoringStatus(
                                    check.health_status,
                                    check.status_code,
                                    check.is_reachable ?? check.is_online,
                                  ),
                                )}`}>
                                  <span />
                                  {statusLabel(resolveMonitoringStatus(
                                    check.health_status,
                                    check.status_code,
                                    check.is_reachable ?? check.is_online,
                                  ))}
                                </span>
                              </td>
                              <td>{check.status_code ?? "—"}</td>
                              <td>
                                {check.response_time_ms == null
                                  ? "—"
                                  : `${check.response_time_ms} ms`}
                              </td>
                              <td>
                                {check.error_code
                                  ? checkErrorLabel(check.error_code)
                                  : "HTTP response"}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ))}
              </>
            )}
          </section>
        )}

        <footer>
          TraceMind AI · Website Monitoring · Authorized targets only
        </footer>
      </main>
    </div>
  );
}

export default WebsiteMonitoring;
