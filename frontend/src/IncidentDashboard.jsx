import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  BellRing,
  BrainCircuit,
  Bug,
  ChartNoAxesCombined,
  Check,
  Clock3,
  FileSearch,
  Globe,
  History,
  LayoutDashboard,
  LoaderCircle,
  RefreshCw,
  Search,
  Server,
  Settings,
  ShieldCheck,
  X,
} from "lucide-react";
import WorkspaceSidebar from "./WorkspaceSidebar";
import {
  acknowledgeIncident,
  getIncident,
  getIncidents,
  updateIncident,
} from "./services/incidentsApi.js";


const NAV_ITEMS = [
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
const PAGE_SIZE = 25;

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

function formatDuration(seconds = 0) {
  const totalMinutes = Math.max(0, Math.floor(seconds / 60));
  const days = Math.floor(totalMinutes / 1440);
  const hours = Math.floor((totalMinutes % 1440) / 60);
  const minutes = totalMinutes % 60;
  if (days) return `${days}d ${hours}h`;
  if (hours) return `${hours}h ${minutes}m`;
  return `${minutes}m`;
}

function errorText(error, fallback) {
  return (
    error.response?.data?.detail ||
    error.response?.data?.error?.message ||
    error.message ||
    fallback
  );
}

function historySummary(item) {
  if (item.summary) return item.summary;
  const changes = Object.entries(item.changes || {}).map(
    ([field, change]) =>
      `${field.replaceAll("_", " ")}: ${change.from ?? "—"} → ${change.to ?? "—"}`,
  );
  return changes.join(" · ") || item.action?.replaceAll("_", " ") || "Updated";
}

function Timeline({ events = [], history = [] }) {
  const entries = [
    ...events.map((event) => ({
      id: event.event_key,
      timestamp: event.timestamp,
      kind: event.kind,
      severity: event.severity,
      title: event.summary,
      detail: event.evidence?.join(" · "),
      service: event.service,
      source: event.source,
    })),
    ...history.map((item, index) => ({
      id: `history-${index}`,
      timestamp: item.at,
      kind: item.action,
      severity: "info",
      title: historySummary(item),
      source: item.actor === "system" ? "system" : `operator: ${item.actor}`,
    })),
  ].sort(
    (left, right) =>
      new Date(left.timestamp).getTime() - new Date(right.timestamp).getTime(),
  );

  if (!entries.length) {
    return <p className="incident-empty-inline">No timeline events recorded.</p>;
  }

  return (
    <ol className="incident-timeline">
      {entries.map((entry) => (
        <li
          className={`incident-timeline-item ${entry.kind === "recovery" ? "recovery" : ""}`}
          key={entry.id}
        >
          <span className={`incident-timeline-marker ${entry.severity}`} />
          <div className="incident-timeline-content">
            <div className="incident-timeline-meta">
              <span>{formatTime(entry.timestamp)}</span>
              <span>{entry.source}</span>
              {entry.service && <span>{entry.service}</span>}
            </div>
            <strong>{entry.title}</strong>
            {entry.detail && <p>{entry.detail}</p>}
          </div>
        </li>
      ))}
    </ol>
  );
}

function IncidentDashboard({ activeTab, onNavigate, operator, onLogout }) {
  const [incidents, setIncidents] = useState([]);
  const [summary, setSummary] = useState({});
  const [pagination, setPagination] = useState({
    page: 1,
    limit: PAGE_SIZE,
    total: 0,
    pages: 0,
  });
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [page, setPage] = useState(1);
  const [selectedId, setSelectedId] = useState("");
  const [selected, setSelected] = useState(null);
  const [edit, setEdit] = useState({
    status: "open",
    assigned_to: "",
    resolution_notes: "",
  });
  const [loading, setLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [detailError, setDetailError] = useState("");
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    const timer = window.setTimeout(
      () => setSearch(searchInput.trim()),
      250,
    );
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  const loadIncidents = useCallback(async () => {
    setLoading(true);
    try {
      const response = await getIncidents({
        page,
        limit: PAGE_SIZE,
        ...(search ? { search } : {}),
        ...(severity ? { severity } : {}),
        ...(status ? { status } : {}),
      });
      if (
        !Array.isArray(response.data?.incidents) ||
        !response.data?.summary ||
        !response.data?.pagination
      ) {
        throw new Error("The incident response was invalid.");
      }
      setIncidents(response.data.incidents);
      setSummary(response.data.summary);
      setPagination(response.data.pagination);
      setError("");
    } catch (requestError) {
      setError(errorText(requestError, "Unable to load incidents."));
    } finally {
      setLoading(false);
    }
  }, [page, search, severity, status]);

  useEffect(() => {
    const initialRequest = window.setTimeout(loadIncidents, 0);
    const refreshTimer = window.setInterval(loadIncidents, 30000);
    return () => {
      window.clearTimeout(initialRequest);
      window.clearInterval(refreshTimer);
    };
  }, [loadIncidents, revision]);

  const loadIncident = useCallback(async (incidentId) => {
    if (!incidentId) return;
    setDetailLoading(true);
    setDetailError("");
    try {
      const response = await getIncident(incidentId);
      if (!response.data?.incident?.incident_id) {
        throw new Error("The incident detail response was invalid.");
      }
      setSelected(response.data.incident);
      setEdit({
        status: response.data.incident.status,
        assigned_to: response.data.incident.assigned_to || "",
        resolution_notes: response.data.incident.resolution_notes || "",
      });
    } catch (requestError) {
      setDetailError(errorText(requestError, "Unable to load incident detail."));
    } finally {
      setDetailLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!selectedId) return undefined;
    const timer = window.setTimeout(() => loadIncident(selectedId), 0);
    return () => window.clearTimeout(timer);
  }, [loadIncident, selectedId, revision]);

  const cards = useMemo(
    () => [
      {
        label: "Active incidents",
        value:
          (summary.open ?? 0) +
          (summary.acknowledged ?? 0) +
          (summary.investigating ?? 0),
        icon: Activity,
      },
      { label: "Critical", value: summary.critical ?? 0, icon: AlertTriangle },
      {
        label: "Acknowledged",
        value: summary.acknowledged ?? 0,
        icon: Check,
      },
      { label: "Resolved", value: summary.resolved ?? 0, icon: ShieldCheck },
    ],
    [summary],
  );

  const refresh = () => setRevision((value) => value + 1);

  const saveChanges = async (event) => {
    event.preventDefault();
    if (!selectedId) return;
    setSaving(true);
    setDetailError("");
    try {
      const response = await updateIncident(selectedId, {
        status: edit.status,
        assigned_to: edit.assigned_to.trim() || null,
        resolution_notes: edit.resolution_notes,
      });
      setSelected((current) => ({
        ...current,
        ...response.data.incident,
      }));
      setRevision((value) => value + 1);
    } catch (requestError) {
      setDetailError(errorText(requestError, "Unable to update this incident."));
    } finally {
      setSaving(false);
    }
  };

  const acknowledge = async () => {
    if (!selectedId) return;
    setSaving(true);
    setDetailError("");
    try {
      await acknowledgeIncident(selectedId);
      setRevision((value) => value + 1);
    } catch (requestError) {
      setDetailError(errorText(requestError, "Unable to acknowledge this incident."));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="app incident-app">
      <WorkspaceSidebar
        items={NAV_ITEMS}
        activeTab={activeTab}
        onNavigate={onNavigate}
      >
        <div className="sidebar-bottom">
          <ShieldCheck size={18} />
          <div>
            <strong>{operator?.username || "Operator"}</strong>
            <button type="button" className="incident-logout" onClick={onLogout}>
              Sign out
            </button>
          </div>
        </div>
      </WorkspaceSidebar>
      <main className="main incident-main">
        <header className="topbar">
          <div>
            <p className="breadcrumb">Workspace / Incident Intelligence</p>
            <h1>Incident Intelligence</h1>
          </div>
          <div className="incident-live-status">
            <span />
            Correlating real signals
          </div>
        </header>

        <section className="incident-hero">
          <div>
            <p className="eyebrow">UNIFIED OPERATIONS</p>
            <h2>Understand the incident, not just the alert.</h2>
            <p>
              Related website checks, browser failures, agent logs and ML
              anomalies are grouped with their source evidence and timeline.
            </p>
          </div>
          <BellRing size={46} aria-hidden="true" />
        </section>

        <section className="incident-kpis" aria-label="Incident summary">
          {cards.map(({ label, value, icon: Icon }) => (
            <article className="incident-kpi" key={label}>
              <div>
                <span>{label}</span>
                <strong>{value}</strong>
              </div>
              <Icon size={20} aria-hidden="true" />
            </article>
          ))}
        </section>

        <section className="incident-workspace">
          <div className="incident-list-panel">
            <div className="incident-panel-heading">
              <div>
                <h2>Incidents</h2>
                <p>{summary.total ?? 0} correlated from persisted evidence</p>
              </div>
              <button
                type="button"
                className="incident-icon-button"
                onClick={refresh}
                aria-label="Refresh incidents"
                title="Refresh incidents"
              >
                <RefreshCw size={17} />
              </button>
            </div>

            <div className="incident-filters">
              <label className="incident-search">
                <span className="sr-only">Search incidents</span>
                <Search size={17} aria-hidden="true" />
                <input
                  type="search"
                  placeholder="Search title, service, URL..."
                  value={searchInput}
                  onChange={(event) => {
                    setSearchInput(event.target.value);
                    setPage(1);
                  }}
                />
              </label>
              <label>
                <span className="sr-only">Filter by severity</span>
                <select
                  value={severity}
                  onChange={(event) => {
                    setSeverity(event.target.value);
                    setPage(1);
                  }}
                >
                  <option value="">All severities</option>
                  <option value="critical">Critical</option>
                  <option value="error">Error</option>
                  <option value="warning">Warning</option>
                </select>
              </label>
              <label>
                <span className="sr-only">Filter by status</span>
                <select
                  value={status}
                  onChange={(event) => {
                    setStatus(event.target.value);
                    setPage(1);
                  }}
                >
                  <option value="">All statuses</option>
                  <option value="open">Open</option>
                  <option value="acknowledged">Acknowledged</option>
                  <option value="investigating">Investigating</option>
                  <option value="resolved">Resolved</option>
                </select>
              </label>
            </div>

            {error && (
              <div className="incident-error" role="alert">
                <p>{error}</p>
                <button type="button" onClick={refresh}>Retry</button>
              </div>
            )}

            {loading ? (
              <div className="incident-empty" role="status">
                <LoaderCircle size={25} className="incident-spinner" />
                <span>Loading correlated incidents…</span>
              </div>
            ) : incidents.length === 0 ? (
              <div className="incident-empty">
                <Activity size={30} aria-hidden="true" />
                <strong>No incidents match these filters</strong>
                <span>
                  Only incidents derived from persisted monitoring and log
                  evidence appear here.
                </span>
              </div>
            ) : (
              <div className="incident-table-wrap" aria-busy={loading}>
                <table className="incident-table">
                  <thead>
                    <tr>
                      <th>Incident</th>
                      <th>Severity</th>
                      <th>Status</th>
                      <th>Services</th>
                      <th>Last seen</th>
                    </tr>
                  </thead>
                  <tbody>
                    {incidents.map((incident) => (
                      <tr
                        key={incident.incident_id}
                        className={
                          selectedId === incident.incident_id ? "selected" : ""
                        }
                      >
                        <td>
                          <button
                            type="button"
                            className="incident-select"
                            onClick={() => {
                              setSelected(null);
                              setSelectedId(incident.incident_id);
                            }}
                          >
                            <strong>{incident.title}</strong>
                            <small>
                              {incident.application_id || incident.hosts?.[0] || "Unscoped"}{" "}
                              · {incident.event_count} events
                            </small>
                          </button>
                        </td>
                        <td>
                          <span className={`incident-badge ${incident.severity}`}>
                            {incident.severity}
                          </span>
                        </td>
                        <td>
                          <span className={`incident-status ${incident.status}`}>
                            {incident.status}
                          </span>
                        </td>
                        <td>{incident.affected_services?.join(", ") || "—"}</td>
                        <td>{formatTime(incident.last_seen_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            <div className="incident-pagination">
              <span>
                {pagination.total} incidents · Page {pagination.page} of{" "}
                {Math.max(pagination.pages, 1)}
              </span>
              <div>
                <button
                  type="button"
                  disabled={page <= 1 || loading}
                  onClick={() => setPage((value) => Math.max(1, value - 1))}
                >
                  Previous
                </button>
                <button
                  type="button"
                  disabled={page >= pagination.pages || loading}
                  onClick={() => setPage((value) => value + 1)}
                >
                  Next
                </button>
              </div>
            </div>
          </div>

          <aside className="incident-detail-panel" aria-live="polite">
            {!selectedId ? (
              <div className="incident-empty detail-placeholder">
                <Clock3 size={28} aria-hidden="true" />
                <strong>Select an incident</strong>
                <span>Its evidence, timeline and management controls appear here.</span>
              </div>
            ) : detailLoading ? (
              <div className="incident-empty" role="status">
                <LoaderCircle size={25} className="incident-spinner" />
                <span>Loading incident details…</span>
              </div>
            ) : detailError && !selected ? (
              <div className="incident-error" role="alert">{detailError}</div>
            ) : selected ? (
              <>
                <div className="incident-detail-heading">
                  <div>
                    <span className={`incident-badge ${selected.severity}`}>
                      {selected.severity}
                    </span>
                    <h2>{selected.title}</h2>
                    <p>
                      {selected.application_id || selected.hosts?.[0] || "Unscoped"}
                      {selected.environment ? ` · ${selected.environment}` : ""}
                    </p>
                  </div>
                  <button
                    type="button"
                    className="incident-icon-button"
                    onClick={() => {
                      setSelectedId("");
                      setSelected(null);
                    }}
                    aria-label="Close incident details"
                  >
                    <X size={18} />
                  </button>
                </div>

                <div className="incident-detail-metrics">
                  <div><span>Duration</span><strong>{formatDuration(selected.duration_seconds)}</strong></div>
                  <div><span>Evidence events</span><strong>{selected.event_count}</strong></div>
                  <div><span>Affected services</span><strong>{selected.affected_services?.length || 0}</strong></div>
                </div>

                <section className="incident-detail-section">
                  <h3>Service impact</h3>
                  <div className="incident-tags">
                    {[...(selected.affected_services || []), ...(selected.urls || [])].map(
                      (value) => <span key={value}>{value}</span>,
                    )}
                    {!selected.affected_services?.length && !selected.urls?.length && (
                      <span>Service scope not reported by the source.</span>
                    )}
                  </div>
                </section>

                <section className="incident-detail-section">
                  <h3>Evidence-based investigation</h3>
                  {selected.investigation?.status === "hypothesis_available" ? (
                    <div className="incident-investigation">
                      <span className="incident-hypothesis-label">
                        Hypothesis · not a confirmed cause
                      </span>
                      <strong>
                        {selected.investigation.root_cause?.root_cause || "Possible cause"}
                      </strong>
                      <p>{selected.investigation.summary}</p>
                      <small>
                        Existing local ML analysis used{" "}
                        {selected.investigation.evidence_count} real correlated log
                        records. No confidence score is shown.
                      </small>
                      {selected.investigation.recommendations?.length > 0 && (
                        <ul>
                          {selected.investigation.recommendations.map((item) => (
                            <li key={item}>{item}</li>
                          ))}
                        </ul>
                      )}
                    </div>
                  ) : (
                    <p className="incident-investigation-note">
                      {selected.investigation?.message ||
                        "No supported root-cause hypothesis is available yet."}
                    </p>
                  )}
                </section>

                <section className="incident-detail-section">
                  <h3>Timeline</h3>
                  <div className="incident-time-range">
                    <span>First seen {formatTime(selected.first_seen_at)}</span>
                    <span>
                      {selected.resolved_at
                        ? `Resolved ${formatTime(selected.resolved_at)}`
                        : `Last seen ${formatTime(selected.last_seen_at)}`}
                    </span>
                  </div>
                  <Timeline events={selected.events} history={selected.history} />
                </section>

                <section className="incident-detail-section">
                  <h3>Manage incident</h3>
                  <form className="incident-management-form" onSubmit={saveChanges}>
                    <label>
                      Status
                      <select
                        value={edit.status}
                        onChange={(event) =>
                          setEdit({ ...edit, status: event.target.value })
                        }
                      >
                        <option value="open">Open</option>
                        <option value="acknowledged">Acknowledged</option>
                        <option value="investigating">Investigating</option>
                        <option value="resolved">Resolved</option>
                      </select>
                    </label>
                    <label>
                      Assigned to
                      <input
                        maxLength={100}
                        value={edit.assigned_to}
                        onChange={(event) =>
                          setEdit({ ...edit, assigned_to: event.target.value })
                        }
                        placeholder="Operator or team"
                      />
                    </label>
                    <label>
                      Resolution notes
                      <textarea
                        maxLength={5000}
                        value={edit.resolution_notes}
                        onChange={(event) =>
                          setEdit({ ...edit, resolution_notes: event.target.value })
                        }
                        placeholder="Required when resolving an incident"
                        rows={3}
                      />
                    </label>
                    {detailError && (
                      <p className="incident-error" role="alert">{detailError}</p>
                    )}
                    <div className="incident-form-actions">
                      {selected.status === "open" && (
                        <button
                          className="incident-secondary-button"
                          type="button"
                          disabled={saving}
                          onClick={acknowledge}
                        >
                          Acknowledge
                        </button>
                      )}
                      <button
                        className="incident-primary-button"
                        type="submit"
                        disabled={saving}
                      >
                        {saving ? <LoaderCircle size={16} className="incident-spinner" /> : <Check size={16} />}
                        Save updates
                      </button>
                    </div>
                  </form>
                </section>
              </>
            ) : null}
          </aside>
        </section>
        <footer>TraceMind AI · Incident Intelligence</footer>
      </main>
    </div>
  );
}

export default IncidentDashboard;
