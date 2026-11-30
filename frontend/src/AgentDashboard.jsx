import { Fragment, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  BrainCircuit,
  Bug,
  ChartNoAxesCombined,
  FileSearch,
  Globe,
  History,
  LayoutDashboard,
  LoaderCircle,
  LockKeyhole,
  LogOut,
  RefreshCw,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  AgentApiError,
  getAgentAnalysis,
  getAgentAnalysisStatus,
  listAgentAnalyses,
  listAgents,
  revokeAgent,
  startAgentAnalysis,
} from "./services/agentApi";
import "./AgentDashboard.css";

const NAV_ITEMS = [
  { name: "Overview", icon: LayoutDashboard },
  { name: "Log Analyzer", icon: FileSearch },
  { name: "Anomalies", icon: AlertTriangle },
  { name: "Error Clusters", icon: Bug },
  { name: "Root Cause", icon: BrainCircuit },
  { name: "Analysis History", icon: History },
  { name: "Website Monitoring", icon: Globe },
  { name: "Agent Management", icon: Server },
  { name: "Agent Analysis", icon: ChartNoAxesCombined },
  { name: "Settings", icon: Settings },
];

const CHART_COLORS = ["#ff657a", "#42b8ff", "#f5b942", "#8c7bff", "#54d5a0"];
const PAGE_SIZE = 10;

function errorMessage(error) {
  if (error instanceof AgentApiError) return error.message;
  return "The agent service is unavailable. Try again later.";
}

function formatTime(value) {
  if (!value) return "—";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? "—" : parsed.toLocaleString();
}

function statusDetails(value) {
  const status = String(value || "").toLowerCase();
  if (status === "online") return { label: "Online", className: "online" };
  if (status === "offline") return { label: "Offline", className: "offline" };
  if (status === "revoked") return { label: "Revoked", className: "revoked" };
  return { label: "Unknown", className: "unknown" };
}

function analysisStatusDetails(value) {
  const status = String(value || "unknown").toLowerCase();
  const known = ["queued", "processing", "completed", "failed"];
  return {
    label: known.includes(status) ? status : "unknown",
    className: known.includes(status) ? status : "unknown",
  };
}

function Sidebar({ activeTab, onNavigate, operator, onLogout }) {
  return (
    <aside className="sidebar agent-sidebar">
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
        {NAV_ITEMS.map(({ name, icon: Icon }) => (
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
          <strong>{operator?.username || "Operator session"}</strong>
          <button type="button" className="agent-logout-btn" onClick={onLogout}>
            <LogOut size={14} />
            Sign out
          </button>
        </div>
      </div>
    </aside>
  );
}

function PageShell({ activeTab, onNavigate, operator, onLogout, children }) {
  return (
    <div className="app">
      <Sidebar
        activeTab={activeTab}
        onNavigate={onNavigate}
        operator={operator}
        onLogout={onLogout}
      />
      <main className="main agent-main">{children}</main>
    </div>
  );
}

function StatusBadge({ value }) {
  const status = statusDetails(value);
  return (
    <span className={`agent-status ${status.className}`}>
      <span className="agent-status-dot" />
      {status.label}
    </span>
  );
}

function AnalysisBadge({ value }) {
  const status = analysisStatusDetails(value);
  return <span className={`analysis-status ${status.className}`}>{status.label}</span>;
}

function AuthorizationNotice({ message, onRetry, loading }) {
  const authorizationError =
    message?.includes("authorized agent-management access") ||
    message?.includes("operator session") ||
    message?.includes("management is disabled");

  return (
    <div className="agent-access-notice" role={authorizationError ? "alert" : "status"}>
      <div className="agent-access-icon">
        {authorizationError ? <LockKeyhole size={23} /> : <ShieldAlert size={23} />}
      </div>
      <div className="agent-access-copy">
        <h3>
          {authorizationError
            ? "Secure management access is not configured"
            : "Agent data is unavailable"}
        </h3>
        <p>
          {message ||
            "The backend protects registered-agent and analysis data. This browser does not have a secure operator session."}
        </p>
        <p>
          The current UI does not accept, store, or transmit the operator
          bootstrap secret or an agent API token. Agent registration and
          one-time token rotation are intentionally not exposed here.
        </p>
        <button
          type="button"
          className="agent-refresh-btn"
          onClick={onRetry}
          disabled={loading}
        >
          {loading ? (
            <LoaderCircle size={16} className="agent-spinner" />
          ) : (
            <RefreshCw size={16} />
          )}
          {loading ? "Checking access..." : "Retry"}
        </button>
      </div>
    </div>
  );
}

function AgentManagement({ agents, loading, error, onRetry, onRevoke }) {
  const [query, setQuery] = useState("");
  const [environment, setEnvironment] = useState("all");
  const [status, setStatus] = useState("all");
  const [expandedAgent, setExpandedAgent] = useState("");

  const environments = useMemo(
    () => [...new Set(agents.map((agent) => agent.environment).filter(Boolean))].sort(),
    [agents],
  );
  const filteredAgents = useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase();
    return agents.filter((agent) => {
      const matchesQuery =
        !normalizedQuery ||
        [
          agent.service_name,
          agent.agent_id,
          agent.application_id,
        ].some((value) => String(value || "").toLowerCase().includes(normalizedQuery));
      const matchesEnvironment =
        environment === "all" || agent.environment === environment;
      const matchesStatus =
        status === "all" ||
        statusDetails(agent.status).label.toLowerCase() === status;
      return matchesQuery && matchesEnvironment && matchesStatus;
    });
  }, [agents, environment, query, status]);

  const counts = useMemo(
    () =>
      agents.reduce(
        (summary, agent) => {
          const label = statusDetails(agent.status).label.toLowerCase();
          summary[label] = (summary[label] || 0) + 1;
          return summary;
        },
        { online: 0, offline: 0, revoked: 0, unknown: 0 },
      ),
    [agents],
  );

  return (
    <>
      <header className="topbar">
        <div>
          <p className="breadcrumb">Workspace / Agent Management</p>
          <h1>Agent Management</h1>
        </div>
        <div className="agent-header-chip">
          <Server size={16} />
          Registered collectors
        </div>
      </header>

      {error ? (
        <AuthorizationNotice message={error} onRetry={onRetry} loading={loading} />
      ) : loading ? (
        <div className="agent-loading" role="status">
          <LoaderCircle size={24} className="agent-spinner" />
          Checking authorized agent access...
        </div>
      ) : (
        <>
          <section className="stats agent-stats">
            {[
              ["Online", counts.online, "online"],
              ["Offline", counts.offline, "offline"],
              ["Revoked", counts.revoked, "revoked"],
              ["Unknown", counts.unknown, "unknown"],
            ].map(([label, count, statusClass]) => (
              <div className="stat-card agent-stat-card" key={label}>
                <div className="stat-top">
                  <span>{label}</span>
                  <span className={`agent-status-dot ${statusClass}`} />
                </div>
                <h2>{count}</h2>
              </div>
            ))}
          </section>

          <section className="panel agent-panel">
            <div className="panel-heading">
              <div>
                <h3>Registered agents</h3>
                <p>Current status is derived from backend heartbeat data.</p>
              </div>
              <button
                type="button"
                className="agent-icon-btn"
                onClick={onRetry}
                disabled={loading}
                aria-label="Refresh agents"
              >
                <RefreshCw size={17} />
              </button>
            </div>
            <div className="agent-filters">
              <input
                aria-label="Search agents"
                placeholder="Search service, agent or application ID"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
              />
              <select
                aria-label="Filter by environment"
                value={environment}
                onChange={(event) => setEnvironment(event.target.value)}
              >
                <option value="all">All environments</option>
                {environments.map((value) => (
                  <option value={value} key={value}>{value}</option>
                ))}
              </select>
              <select
                aria-label="Filter by status"
                value={status}
                onChange={(event) => setStatus(event.target.value)}
              >
                <option value="all">All statuses</option>
                <option value="online">Online</option>
                <option value="offline">Offline</option>
                <option value="revoked">Revoked</option>
                <option value="unknown">Unknown</option>
              </select>
            </div>
            {filteredAgents.length === 0 ? (
              <div className="agent-empty-state">
                <Server size={28} />
                <h3>{agents.length ? "No agents match these filters" : "No registered agents"}</h3>
                <p>Agent counts and statuses are based only on backend responses.</p>
              </div>
            ) : (
              <div className="table-wrap">
                <table className="agent-table">
                  <thead>
                    <tr>
                      <th>Agent</th>
                      <th>Application ID</th>
                      <th>Environment</th>
                      <th>Status</th>
                      <th>Last heartbeat</th>
                      <th>Last batch received</th>
                      <th>Collected logs</th>
                      <th>Registered</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredAgents.map((agent) => (
                      <Fragment key={agent.agent_id}>
                        <tr key={agent.agent_id}>
                          <td>
                            <strong>{agent.service_name || "Unnamed service"}</strong>
                            <small>{agent.agent_id}</small>
                          </td>
                          <td>{agent.application_id || "—"}</td>
                          <td>{agent.environment || "—"}</td>
                          <td><StatusBadge value={agent.status} /></td>
                          <td>{formatTime(agent.last_heartbeat_at)}</td>
                          <td>{formatTime(agent.last_successful_ingestion_at)}</td>
                          <td>{agent.total_logs ?? "—"}</td>
                          <td>{formatTime(agent.registered_at)}</td>
                          <td>
                            <button
                              className="agent-link-btn"
                              onClick={() =>
                                setExpandedAgent((current) =>
                                  current === agent.agent_id ? "" : agent.agent_id,
                                )
                              }
                            >
                              {expandedAgent === agent.agent_id ? "Hide" : "View"}
                            </button>
                            {agent.status !== "revoked" && (
                              <button
                                className="agent-revoke-btn"
                                onClick={() => onRevoke(agent)}
                              >
                                Revoke
                              </button>
                            )}
                          </td>
                        </tr>
                        {expandedAgent === agent.agent_id && (
                          <tr key={`${agent.agent_id}-details`}>
                            <td colSpan="9">
                              <div className="agent-detail-strip">
                                <span><strong>Agent ID:</strong> {agent.agent_id}</span>
                                <span><strong>Total batches:</strong> {agent.total_batches ?? 0}</span>
                                <span><strong>Revoked at:</strong> {formatTime(agent.revoked_at)}</span>
                              </div>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <p className="agent-footnote">
              The backend returns at most 100 agents per request. Agent name is
              represented by the registered service name; the API does not
              provide a separate application display name or raw-batch
              retrieval endpoint. This view uses the latest successful
              ingestion timestamp as the last batch received time.
            </p>
          </section>
        </>
      )}
      <footer>TraceMind AI · Authorized agent operations</footer>
    </>
  );
}

function AnalysisDetail({ entry, result, loading, error }) {
  if (!entry) {
    return (
      <div className="agent-empty-state agent-detail-empty">
        <BarChart3 size={28} />
        <p>Select an analysis to view its detailed results.</p>
      </div>
    );
  }
  if (error) return <p className="agent-error" role="alert">{error}</p>;
  if (entry.status !== "completed") {
    return (
      <div className="agent-detail-message">
        <AnalysisBadge value={entry.status} />
        <p>
          {entry.status === "failed"
            ? `This analysis failed${entry.failure_code ? ` (${entry.failure_code})` : ""}. Original collected batches remain unchanged.`
            : "This analysis has not completed. Its status is checked only while this analysis is selected."}
        </p>
      </div>
    );
  }
  if (loading) {
    return <div className="agent-loading"><LoaderCircle size={20} className="agent-spinner" /> Loading analysis details...</div>;
  }
  if (!result?.result) {
    return <div className="agent-empty-state"><p>No analysis result was returned.</p></div>;
  }

  const analysis = result.result;
  const summary = analysis.summary || {};
  const anomalyRecords = Array.isArray(analysis.anomaly_detection)
    ? analysis.anomaly_detection
    : [];
  const flaggedAnomalies = anomalyRecords.filter(
    (record) => record.anomaly_status === "Anomaly",
  );
  const clusters = Array.isArray(analysis.error_clustering)
    ? analysis.error_clustering
    : [];
  const rootCause = analysis.root_cause_analysis || {};
  const explanation = analysis.ai_explanation || {};
  const anomalyCounts = [
    { name: "Anomalies", value: Number(summary.anomalies) || 0 },
    { name: "Normal", value: Number(summary.normal_logs) || 0 },
  ].filter((item) => item.value > 0);
  const clusterCounts = Object.entries(
    clusters.reduce((counts, record) => {
      const clusterId = Number.isFinite(Number(record.cluster))
        ? Number(record.cluster)
        : -1;
      counts[clusterId] = (counts[clusterId] || 0) + 1;
      return counts;
    }, {}),
  ).map(([cluster, count]) => ({
    cluster: cluster === "-1" ? "Noise (-1)" : `Cluster ${cluster}`,
    records: count,
  }));
  const evidence = Array.isArray(rootCause.evidence) ? rootCause.evidence : [];
  const recommendations = Array.isArray(explanation.recommendations)
    ? explanation.recommendations
    : [];

  return (
    <div className="agent-analysis-detail">
      <div className="agent-detail-meta">
        <div><span>Analysis ID</span><code>{result.analysis_id}</code></div>
        <div><span>Agent</span><code>{result.agent_id}</code></div>
        <div><span>Application / environment</span><strong>{result.application_id || "—"} / {result.environment || "—"}</strong></div>
        <div><span>Processing status</span><strong>{analysisStatusDetails(result.status).label}</strong></div>
        <div><span>Source batches</span><strong>{result.source_batch_ids?.length ?? 0}</strong></div>
        <div><span>Processed logs</span><strong>{summary.total_logs ?? "—"}</strong></div>
        <div><span>Anomalies / clusters</span><strong>{summary.anomalies ?? 0} / {summary.error_clusters ?? 0}</strong></div>
        <div><span>Created</span><strong>{formatTime(result.created_at)}</strong></div>
        <div><span>Started</span><strong>{formatTime(result.started_at)}</strong></div>
        <div><span>Completed</span><strong>{formatTime(result.completed_at)}</strong></div>
      </div>
      <div className="agent-source-batches">
        <strong>Source batch IDs</strong>
        <div>{(result.source_batch_ids || []).map((id) => <code key={id}>{id}</code>)}</div>
      </div>

      <div className="agent-chart-grid">
        <section className="panel agent-panel">
          <h3>Anomaly detection</h3>
          <p>
            Selected analysis only: {summary.total_logs ?? "—"} processed
            records. The chart shows its stored anomaly and normal counts.
          </p>
          {anomalyCounts.length ? (
            <div className="agent-chart">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={anomalyCounts} dataKey="value" nameKey="name" outerRadius="75%" label>
                    {anomalyCounts.map((item) => (
                      <Cell
                        key={item.name}
                        fill={
                          item.name === "Anomalies"
                            ? CHART_COLORS[0]
                            : CHART_COLORS[1]
                        }
                      />
                    ))}
                  </Pie>
                  <Tooltip />
                  <Legend />
                </PieChart>
              </ResponsiveContainer>
            </div>
          ) : <p className="agent-chart-empty">No anomaly records were returned.</p>}
          <p className="agent-footnote">Anomaly scores are Isolation Forest decision-function values, not probabilities.</p>
          {flaggedAnomalies.length ? (
            <div className="table-wrap">
              <table className="agent-table">
                <thead>
                  <tr>
                    <th>Service</th>
                    <th>Severity</th>
                    <th>Message</th>
                    <th>Anomaly score (not probability)</th>
                    <th>Detection reason</th>
                  </tr>
                </thead>
                <tbody>
                  {flaggedAnomalies.slice(0, 25).map((record, index) => (
                    <tr key={`${record.service}-${index}`}>
                      <td>{record.service || "—"}</td>
                      <td>{record.severity || "—"}</td>
                      <td>{record.message || "—"}</td>
                      <td>
                        {Number.isFinite(Number(record.anomaly_score))
                          ? Number(record.anomaly_score).toFixed(4)
                          : "—"}
                      </td>
                      <td>{record.anomaly_reason || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {flaggedAnomalies.length > 25 && (
                <p className="agent-footnote">
                  Showing 25 of {flaggedAnomalies.length} detected anomaly records.
                </p>
              )}
            </div>
          ) : (
            <p className="agent-chart-empty">No records were labeled as anomalies.</p>
          )}
        </section>
        <section className="panel agent-panel">
          <h3>Error clusters</h3>
          <p>DBSCAN cluster labels from the stored analysis result.</p>
          {clusterCounts.length ? (
            <div className="agent-chart">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={clusterCounts} margin={{ left: 0, right: 12, bottom: 8 }}>
                  <CartesianGrid stroke="#263246" strokeDasharray="3 3" />
                  <XAxis dataKey="cluster" tick={{ fill: "#9ba9bd", fontSize: 11 }} />
                  <YAxis allowDecimals={false} tick={{ fill: "#9ba9bd", fontSize: 11 }} />
                  <Tooltip />
                  <Bar dataKey="records" name="Error records" fill="#42b8ff" radius={[5, 5, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : <p className="agent-chart-empty">No error-clustering records were returned.</p>}
          {clusters.length > 0 && (
            <div className="table-wrap">
              <table className="agent-table">
                <thead>
                  <tr><th>Cluster</th><th>Service</th><th>Severity</th><th>Message</th></tr>
                </thead>
                <tbody>
                  {clusters.slice(0, 25).map((record, index) => (
                    <tr key={`${record.cluster}-${index}`}>
                      <td>{Number(record.cluster) === -1 ? "Noise (-1)" : `Cluster ${record.cluster}`}</td>
                      <td>{record.service || "—"}</td>
                      <td>{record.severity || "—"}</td>
                      <td>{record.message || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {clusters.length > 25 && (
                <p className="agent-footnote">
                  Showing 25 of {clusters.length} clustered error records.
                </p>
              )}
            </div>
          )}
        </section>
      </div>

      <section className="panel agent-panel">
        <div className="panel-heading">
          <div>
            <h3>Root cause hypothesis</h3>
            <p>Evidence-based classification; this is not a verified cause.</p>
          </div>
          <BrainCircuit size={21} />
        </div>
        <div className="agent-root-cause">
          <strong>{rootCause.root_cause || "No cause identified"}</strong>
          <span>
            Evidence coverage: {Number.isFinite(Number(rootCause.confidence))
              ? `${Math.round(Number(rootCause.confidence) * 100)}%`
              : "—"} (not a probability)
          </span>
        </div>
        <p>{rootCause.error_count ?? 0} related errors · Services: {(rootCause.affected_services || []).join(", ") || "—"}</p>
        <h4>Supporting evidence</h4>
        {evidence.length ? (
          <ul className="agent-evidence-list">{evidence.map((item, index) => <li key={`${index}-${item}`}>{item}</li>)}</ul>
        ) : <p>No supporting evidence was returned.</p>}
      </section>

      <section className="panel agent-panel">
        <div className="panel-heading">
          <div>
            <h3>Debugging recommendations</h3>
            <p>Rule-based explanation engine; not generative AI.</p>
          </div>
          <ShieldCheck size={21} />
        </div>
        <p>{explanation.summary || "No explanation summary was returned."}</p>
        {recommendations.length ? (
          <ol className="agent-recommendations">{recommendations.map((item, index) => <li key={`${index}-${item}`}>{item}</li>)}</ol>
        ) : <p>No recommendations were returned.</p>}
      </section>
    </div>
  );
}

function AgentAnalysis({ agents, agentError, loadingAgents, retryAgents }) {
  const [selectedAgent, setSelectedAgent] = useState("");
  const [applicationId, setApplicationId] = useState("all");
  const [environment, setEnvironment] = useState("all");
  const [analysisApplicationId, setAnalysisApplicationId] = useState("");
  const [analysisEnvironment, setAnalysisEnvironment] = useState("");
  const [batchLimit, setBatchLimit] = useState(5);
  const [batchOffset, setBatchOffset] = useState(0);
  const [submissionLoading, setSubmissionLoading] = useState(false);
  const [submissionError, setSubmissionError] = useState("");
  const [submissionNotice, setSubmissionNotice] = useState("");
  const [historyRevision, setHistoryRevision] = useState(0);
  const [historyResult, setHistoryResult] = useState({
    key: "",
    analyses: [],
    error: "",
  });
  const [selectedAnalysisId, setSelectedAnalysisId] = useState("");
  const [detail, setDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState("");
  const [page, setPage] = useState(0);

  const activeAgent = agents.some((agent) => agent.agent_id === selectedAgent)
    ? selectedAgent
    : agents[0]?.agent_id || "";
  const selectedAgentRecord = agents.find((agent) => agent.agent_id === activeAgent);
  const historyRequestKey = [
    activeAgent,
    applicationId,
    environment,
    historyRevision,
  ].join(":");

  useEffect(() => {
    if (!activeAgent || agentError) return undefined;
    const controller = new AbortController();
    const filters = {};
    if (applicationId !== "all") filters.application_id = applicationId;
    if (environment !== "all") filters.environment = environment;
    listAgentAnalyses(activeAgent, filters, controller.signal)
      .then((analyses) =>
        setHistoryResult({ key: historyRequestKey, analyses, error: "" }),
      )
      .catch((error) => {
        if (!controller.signal.aborted) {
          setHistoryResult({
            key: historyRequestKey,
            analyses: [],
            error: errorMessage(error),
          });
        }
      });
    return () => controller.abort();
  }, [activeAgent, agentError, applicationId, environment, historyRequestKey]);

  const historyIsCurrent = historyResult.key === historyRequestKey;
  const history = historyIsCurrent ? historyResult.analyses : [];
  const historyError = historyIsCurrent ? historyResult.error : "";
  const historyLoading =
    Boolean(activeAgent) && !agentError && !historyIsCurrent;
  const applicationOptions = useMemo(
    () => [...new Set(agents.map((agent) => agent.application_id).filter(Boolean))].sort(),
    [agents],
  );
  const environmentOptions = useMemo(
    () => [...new Set(agents.map((agent) => agent.environment).filter(Boolean))].sort(),
    [agents],
  );
  const completed = history.filter((item) => item.status === "completed");
  const pending = history.filter((item) => ["queued", "processing"].includes(item.status));
  const failed = history.filter((item) => item.status === "failed");
  const historyReady = historyIsCurrent && !historyError;
  const totals = completed.reduce(
    (summary, item) => {
      summary.logs += Number(item.source_record_count) || 0;
      summary.anomalies += Number(item.summary?.anomalies) || 0;
      return summary;
    },
    { logs: 0, anomalies: 0 },
  );
  const pageCount = Math.ceil(history.length / PAGE_SIZE);
  const visibleHistory = history.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);
  const selectedEntry = history.find((item) => item.analysis_id === selectedAnalysisId);
  const selectedAnalysisStatus = selectedEntry?.status;

  const submitAnalysis = async (event) => {
    event.preventDefault();
    if (!activeAgent || submissionLoading) return;
    setSubmissionLoading(true);
    setSubmissionError("");
    setSubmissionNotice("");
    try {
      const receipt = await startAgentAnalysis(activeAgent, {
        application_id: analysisApplicationId.trim() || undefined,
        environment: analysisEnvironment.trim() || undefined,
        batch_limit: Number(batchLimit),
        batch_offset: Number(batchOffset),
      });
      setSelectedAnalysisId(receipt.analysis_id);
      setDetail(null);
      setDetailError("");
      setDetailLoading(false);
      setHistoryRevision((revision) => revision + 1);
      setSubmissionNotice(
        receipt.duplicate
          ? `An analysis for these batches already exists (${receipt.status}); it has been selected.`
          : `Analysis queued for ${receipt.source_record_count} log record(s).`,
      );
      if (receipt.status === "completed") {
        setDetailLoading(true);
        try {
          setDetail(await getAgentAnalysis(activeAgent, receipt.analysis_id));
        } catch (error) {
          setDetailError(errorMessage(error));
        } finally {
          setDetailLoading(false);
        }
      }
    } catch (error) {
      setSubmissionError(errorMessage(error));
    } finally {
      setSubmissionLoading(false);
    }
  };

  const openAnalysis = async (entry) => {
    setSelectedAnalysisId(entry.analysis_id);
    setDetail(null);
    setDetailError("");
    if (entry.status !== "completed") return;
    setDetailLoading(true);
    try {
      const response = await getAgentAnalysis(activeAgent, entry.analysis_id);
      setDetail(response);
    } catch (error) {
      setDetailError(errorMessage(error));
    } finally {
      setDetailLoading(false);
    }
  };

  const resetSelection = () => {
    setSelectedAnalysisId("");
    setDetail(null);
    setDetailLoading(false);
    setDetailError("");
    setPage(0);
  };

  useEffect(() => {
    if (
      !selectedAnalysisId ||
      !["queued", "processing"].includes(selectedAnalysisStatus) ||
      !activeAgent
    ) return undefined;

    let active = true;
    let checking = false;
    const interval = setInterval(async () => {
      if (checking) return;
      checking = true;
      try {
        const latest = await getAgentAnalysisStatus(
          activeAgent,
          selectedAnalysisId,
        );
        if (!active) return;
        const completedResult = latest.status === "completed"
          ? await getAgentAnalysis(activeAgent, latest.analysis_id)
          : null;
        if (!active) return;
        setDetailError("");
        setHistoryResult((current) => ({
          ...current,
          analyses: current.analyses.map((item) =>
            item.analysis_id === latest.analysis_id ? latest : item,
          ),
        }));
        if (latest.status === "completed") {
          setDetail(completedResult);
          setSubmissionNotice("Analysis completed and history was refreshed.");
          setHistoryRevision((revision) => revision + 1);
        } else if (latest.status === "failed") {
          clearInterval(interval);
        }
      } catch (error) {
        if (active) {
          setDetailError(errorMessage(error));
          if (error instanceof AgentApiError && [401, 403, 404, 503].includes(error.status)) {
            clearInterval(interval);
          }
        }
      } finally {
        checking = false;
      }
    }, 5000);
    return () => {
      active = false;
      clearInterval(interval);
    };
  }, [activeAgent, selectedAnalysisId, selectedAnalysisStatus]);

  return (
    <>
      <header className="topbar">
        <div>
          <p className="breadcrumb">Workspace / Agent Analysis</p>
          <h1>Agent Analysis</h1>
        </div>
        <div className="agent-header-chip">
          <ChartNoAxesCombined size={16} />
          Existing ML pipeline results
        </div>
      </header>
      {agentError ? (
        <AuthorizationNotice
          message={agentError}
          onRetry={retryAgents}
          loading={loadingAgents}
        />
      ) : loadingAgents ? (
        <div className="agent-loading" role="status">
          <LoaderCircle size={24} className="agent-spinner" />
          Checking authorized agent access...
        </div>
      ) : agents.length === 0 ? (
        <div className="agent-empty-state">
          <Server size={28} />
          <h3>No registered agents</h3>
          <p>The backend returned an empty agent list.</p>
        </div>
      ) : (
        <>
          <section className="panel agent-panel agent-analysis-filters">
            <label>
              Agent
              <select
                value={activeAgent}
                onChange={(event) => {
                  resetSelection();
                  setSelectedAgent(event.target.value);
                  setAnalysisApplicationId("");
                  setAnalysisEnvironment("");
                  setBatchLimit(5);
                  setBatchOffset(0);
                  setSubmissionError("");
                  setSubmissionNotice("");
                }}
              >
                {agents.map((agent) => (
                  <option key={agent.agent_id} value={agent.agent_id}>
                    {agent.service_name} · {agent.agent_id.slice(0, 8)}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Application
              <select
                value={applicationId}
                onChange={(event) => {
                  resetSelection();
                  setApplicationId(event.target.value);
                }}
              >
                <option value="all">All applications</option>
                {applicationOptions.map((value) => <option key={value} value={value}>{value}</option>)}
              </select>
            </label>
            <label>
              Environment
              <select
                value={environment}
                onChange={(event) => {
                  resetSelection();
                  setEnvironment(event.target.value);
                }}
              >
                <option value="all">All environments</option>
                {environmentOptions.map((value) => <option key={value} value={value}>{value}</option>)}
              </select>
            </label>
          </section>

          <section className="panel agent-panel">
            <div className="panel-heading">
              <div>
                <h3>Start Analysis</h3>
                <p>Analyze newly uploaded batches for the selected agent.</p>
              </div>
              <ChartNoAxesCombined size={21} />
            </div>
            <form className="agent-analysis-form" onSubmit={submitAnalysis}>
              <div className="agent-analysis-form-fields">
                <label>
                  Application filter
                  <input
                    maxLength={64}
                    value={analysisApplicationId}
                    onChange={(event) => setAnalysisApplicationId(event.target.value)}
                    placeholder={`Default: ${selectedAgentRecord?.application_id || "agent application"}`}
                  />
                </label>
                <label>
                  Environment filter
                  <input
                    maxLength={50}
                    value={analysisEnvironment}
                    onChange={(event) => setAnalysisEnvironment(event.target.value)}
                    placeholder={`Default: ${selectedAgentRecord?.environment || "agent environment"}`}
                  />
                </label>
                <label>
                  Batch limit (1–10)
                  <input
                    type="number"
                    min="1"
                    max="10"
                    required
                    value={batchLimit}
                    onChange={(event) => setBatchLimit(event.target.value)}
                  />
                </label>
                <label>
                  Batch offset
                  <input
                    type="number"
                    min="0"
                    max="10000"
                    required
                    value={batchOffset}
                    onChange={(event) => setBatchOffset(event.target.value)}
                  />
                </label>
              </div>
              <p className="agent-footnote">
                Leave application or environment blank to use the selected agent's registered value.
                Batches are ordered newest first; offset counts matching batches from newest.
              </p>
              <button
                className="agent-start-btn"
                type="submit"
                disabled={submissionLoading || !activeAgent}
              >
                {submissionLoading ? (
                  <><LoaderCircle size={16} className="agent-spinner" /> Submitting...</>
                ) : "Start Analysis"}
              </button>
            </form>
            {submissionError && <p className="agent-error" role="alert">{submissionError}</p>}
            {submissionNotice && <p className="agent-submit-notice" role="status">{submissionNotice}</p>}
          </section>

          <p className="agent-history-scope">
            History totals aggregate completed analyses in this loaded result set
            (up to 100). Source-record and anomaly counts are summed per
            analysis, not deduplicated across runs; batches analyzed again
            contribute again. The detail chart applies only to its selected
            analysis.
          </p>
          <section className="stats agent-stats agent-analysis-stats">
            {[
              ["Loaded analyses", historyReady ? history.length : "—"],
              ["Completed", historyReady ? completed.length : "—"],
              ["Pending", historyReady ? pending.length : "—"],
              ["Failed", historyReady ? failed.length : "—"],
              ["Source records across completed runs", historyReady ? totals.logs : "—"],
              ["Anomalies across completed runs", historyReady ? totals.anomalies : "—"],
            ].map(([label, count]) => (
              <div className="stat-card agent-stat-card" key={label}>
                <div className="stat-top"><span>{label}</span><BarChart3 size={16} /></div>
                <h2>{count}</h2>
              </div>
            ))}
          </section>

          <section className="panel agent-panel">
            <div className="panel-heading">
              <div>
                <h3>Analysis history</h3>
                <p>{selectedAgentRecord?.service_name || "Selected agent"} · newest first</p>
              </div>
              <History size={21} />
            </div>
            {historyLoading ? (
              <div className="agent-loading"><LoaderCircle size={20} className="agent-spinner" /> Loading analysis history...</div>
            ) : historyError ? (
              <p className="agent-error" role="alert">{historyError}</p>
            ) : history.length === 0 ? (
              <div className="agent-empty-state">
                <History size={28} />
                <h3>No agent analyses</h3>
                <p>No analysis history matches the selected agent and filters.</p>
              </div>
            ) : (
              <>
                <div className="table-wrap">
                  <table className="agent-table">
                    <thead>
                      <tr>
                        <th>Created</th>
                        <th>Application</th>
                        <th>Environment</th>
                        <th>Status</th>
                        <th>Source batches</th>
                        <th>Logs</th>
                        <th>Anomalies</th>
                        <th>Details</th>
                      </tr>
                    </thead>
                    <tbody>
                      {visibleHistory.map((entry) => (
                        <tr key={entry.analysis_id}>
                          <td>{formatTime(entry.created_at)}</td>
                          <td>{entry.application_id || "—"}</td>
                          <td>{entry.environment || "—"}</td>
                          <td><AnalysisBadge value={entry.status} /></td>
                          <td>{entry.source_batch_ids?.length ?? "—"}</td>
                          <td>{entry.source_record_count ?? "—"}</td>
                          <td>{entry.summary?.anomalies ?? "—"}</td>
                          <td>
                            <button className="agent-link-btn" onClick={() => openAnalysis(entry)}>
                              Open
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                {pageCount > 1 && (
                  <div className="agent-pagination">
                    <span>Page {page + 1} of {pageCount} · client pages within the latest 100 results</span>
                    <div>
                      <button disabled={page === 0} onClick={() => setPage((value) => value - 1)}>Previous</button>
                      <button disabled={page + 1 >= pageCount} onClick={() => setPage((value) => value + 1)}>Next</button>
                    </div>
                  </div>
                )}
              </>
            )}
          </section>
          <section className="panel agent-panel">
            <div className="panel-heading">
              <div>
                <h3>Analysis details</h3>
                <p>Source metadata, anomalies, clusters, evidence and recommendations.</p>
              </div>
              <BrainCircuit size={21} />
            </div>
            <AnalysisDetail
              entry={selectedEntry}
              result={detail}
              loading={detailLoading}
              error={detailError}
            />
          </section>
        </>
      )}
      <footer>TraceMind AI · Agent log analysis</footer>
    </>
  );
}

export default function AgentDashboard({
  activeTab,
  onNavigate,
  operator,
  onLogout,
}) {
  const [revision, setRevision] = useState(0);
  const [agentResult, setAgentResult] = useState({
    key: "",
    agents: [],
    error: "",
  });
  const requestKey = String(revision);

  useEffect(() => {
    const controller = new AbortController();
    listAgents(100, controller.signal)
      .then((agents) =>
        setAgentResult({ key: requestKey, agents, error: "" }),
      )
      .catch((requestError) => {
        if (!controller.signal.aborted) {
          setAgentResult({
            key: requestKey,
            agents: [],
            error: errorMessage(requestError),
          });
        }
      });
    return () => controller.abort();
  }, [requestKey]);

  const resultIsCurrent = agentResult.key === requestKey;
  const agents = resultIsCurrent ? agentResult.agents : [];
  const error = resultIsCurrent ? agentResult.error : "";
  const loading = !resultIsCurrent;
  const retryAgents = () => setRevision((value) => value + 1);
  const handleRevoke = async (agent) => {
    if (
      agent.status === "revoked" ||
      !window.confirm(`Revoke access for ${agent.service_name} (${agent.agent_id})?`)
    ) return;
    try {
      await revokeAgent(agent.agent_id);
      retryAgents();
    } catch (requestError) {
      setAgentResult({
        key: requestKey,
        agents,
        error: errorMessage(requestError),
      });
    }
  };

  return (
    <PageShell
      activeTab={activeTab}
      onNavigate={onNavigate}
      operator={operator}
      onLogout={onLogout}
    >
      {activeTab === "Agent Analysis" ? (
        <AgentAnalysis
          agents={agents}
          agentError={error}
          loadingAgents={loading}
          retryAgents={retryAgents}
        />
      ) : (
        <AgentManagement
          agents={agents}
          loading={loading}
          error={error}
          onRetry={retryAgents}
          onRevoke={handleRevoke}
        />
      )}
    </PageShell>
  );
}
