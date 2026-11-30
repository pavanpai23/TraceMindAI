import { useRef, useState, useEffect } from "react";
import axios from "axios";

import {
  Activity,
  AlertTriangle,
  BrainCircuit,
  Bug,
  FileSearch,
  LayoutDashboard,
  Settings,
  ShieldCheck,
  Upload,
  Zap,
  LoaderCircle,
  History,
  Trash2,
  Globe,
  Server,
  ChartNoAxesCombined,
} from "lucide-react";

import {
  PieChart,
  Pie,
  Cell,
  Tooltip,
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Legend,
} from "recharts";

import "./App.css";
import WebsiteMonitoring from "./WebsiteMonitoring";
import AgentDashboard from "./AgentDashboard";
import { API_BASE_URL } from "./apiConfig";
import OperatorLogin from "./OperatorLogin";
import { useOperatorAuth } from "./operatorAuthContext";

const API = API_BASE_URL;

const CHART_COLORS = {
  INFO: "#42b8ff",
  ERROR: "#ff657a",
  CRITICAL: "#d93a52",
  WARNING: "#f5b942",
};

function App() {
  const operatorAuth = useOperatorAuth();
  const [activeTab, setActiveTab] = useState("Overview");
  const [backendStatus, setBackendStatus] = useState("Checking...");
  const [lastChecked, setLastChecked] = useState(null);
  const [file, setFile] = useState(null);
  const [pastedLogs, setPastedLogs] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [persistenceError, setPersistenceError] = useState("");
  const [analysisHistory, setAnalysisHistory] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyLoaded, setHistoryLoaded] = useState(false);
  const [historyError, setHistoryError] = useState("");
  const [openingAnalysis, setOpeningAnalysis] = useState("");
  const [deletingAnalysis, setDeletingAnalysis] = useState("");
  const [historyRevision, setHistoryRevision] = useState(0);
  const [searchTerm, setSearchTerm] = useState("");
  const [severityFilter, setSeverityFilter] = useState("All");

  const fileRef = useRef(null);

  useEffect(() => {
    const checkBackend = async () => {
      try {
        const response = await axios.get(`${API}/health`);

        if (response.status === 200) {
          setBackendStatus("Connected");
          setLastChecked(new Date().toLocaleTimeString());
        }
      } catch {
        setBackendStatus("Disconnected");
      }
    };

    checkBackend();

    const interval = setInterval(checkBackend, 30000);

    return () => clearInterval(interval);
  }, []);

  // Sidebar navigation
  const menu = [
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

  useEffect(() => {
    if (activeTab !== "Analysis History") return undefined;

    let active = true;

    axios
      .get(`${API}/analyses`)
      .then((response) => {
        if (active) {
          if (!Array.isArray(response.data?.analyses)) {
            throw new Error("The history response was invalid.");
          }
          setAnalysisHistory(response.data.analyses);
        }
      })
      .catch((err) => {
        if (active) {
          setHistoryError(
            err.response?.data?.detail ||
              err.response?.data?.error?.message ||
              err.message ||
              "Unable to load saved analysis history.",
          );
        }
      })
      .finally(() => {
        if (active) {
          setHistoryLoading(false);
          setHistoryLoaded(true);
        }
      });

    return () => {
      active = false;
    };
  }, [activeTab, historyRevision]);

  const navigateToTab = (tab) => {
    if (tab === "Analysis History") {
      setHistoryLoading(true);
      setHistoryLoaded(false);
      setHistoryError("");
      setHistoryRevision((revision) => revision + 1);
    }
    setActiveTab(tab);
  };

  const saveAnalysis = async (analysisResult, source) => {
    setResult(analysisResult);
    setActiveTab("Overview");
    setPersistenceError("");

    try {
      await axios.post(`${API}/analyses`, {
        source,
        result: analysisResult,
      });
      setHistoryRevision((revision) => revision + 1);
    } catch (err) {
      setPersistenceError(
        `Analysis completed, but it could not be saved to history. ${
          err.response?.data?.detail ||
          err.response?.data?.error?.message ||
          err.message ||
          "Check the database connection and try again."
        }`,
      );
    }
  };

  const openSavedAnalysis = async (analysisId) => {
    setOpeningAnalysis(analysisId);
    setHistoryError("");
    try {
      const response = await axios.get(`${API}/analyses/${analysisId}`);
      setResult(response.data.result);
      setPersistenceError("");
      setActiveTab("Overview");
    } catch (err) {
      setHistoryError(
        err.response?.data?.detail ||
          err.response?.data?.error?.message ||
          err.message ||
          "Unable to open this saved analysis.",
      );
    } finally {
      setOpeningAnalysis("");
    }
  };

  const removeSavedAnalysis = async (analysisId) => {
    setDeletingAnalysis(analysisId);
    setHistoryError("");
    try {
      await axios.delete(`${API}/analyses/${analysisId}`);
      setAnalysisHistory((items) =>
        items.filter((item) => item.analysis_id !== analysisId),
      );
    } catch (err) {
      setHistoryError(
        err.response?.data?.detail ||
          err.response?.data?.error?.message ||
          err.message ||
          "Unable to delete this saved analysis.",
      );
    } finally {
      setDeletingAnalysis("");
    }
  };

  // Get ML results safely
  const anomalies = Array.isArray(result?.anomaly_detection)
    ? result.anomaly_detection
    : [];
  const filteredAnomalies = anomalies.filter((item) => {
    const matchesSearch =
      item.service?.toLowerCase().includes(searchTerm.toLowerCase()) ||
      item.message?.toLowerCase().includes(searchTerm.toLowerCase());

    const matchesSeverity =
      severityFilter === "All" || item.severity === severityFilter;

    return (
      item.anomaly_status === "Anomaly" && matchesSearch && matchesSeverity
    );
  });

  const clusters = Array.isArray(result?.error_clustering)
    ? result.error_clustering
    : [];

  const rootCause = result?.root_cause_analysis;
  const explanation = result?.ai_explanation;

  // Root Cause Analysis - Correct API Mapping

  const rootCauseName = rootCause?.root_cause || "Not identified";

  const rootCauseEvidence = rootCause?.evidence || [];

  const affectedServices = rootCause?.affected_services || [];

  const evidenceCoverage = (rootCause?.confidence ?? 0) * 100;

  const relatedErrorCount =
    rootCause?.error_count ?? explanation?.evidence_count ?? 0;

  const recommendations = explanation?.recommendations || [];

  // File selection
  const chooseFile = (event) => {
    const selected = event.target.files?.[0];

    if (!selected) return;

    if (!selected.name.toLowerCase().endsWith(".txt")) {
      setError("Please select a .txt log file.");
      setFile(null);
      event.target.value = "";
      return;
    }

    if (selected.size > 5 * 1024 * 1024) {
      setError("File size must be below 5 MB.");
      setFile(null);
      event.target.value = "";
      return;
    }

    setFile(selected);
    setError("");
    setResult(null);
  };

  // Send logs to FastAPI
  const analyzeLogs = async () => {
    if (!file) {
      setError("Please select a log file first.");
      return;
    }

    setLoading(true);
    setError("");

    const formData = new FormData();
    formData.append("file", file);

    try {
      const response = await axios.post(`${API}/analyze`, formData, {
        timeout: 60000,
      });

      await saveAnalysis(response.data, "upload");
    } catch (err) {
      setError(
        err.response?.data?.error?.message ||
          err.response?.data?.detail ||
          err.message ||
          "Unable to analyse logs. Check your backend.",
      );
    } finally {
      setLoading(false);
    }
  };

  const analyzePastedLogs = async () => {
    if (!pastedLogs.trim()) {
      setError("Paste application logs before starting analysis.");
      return;
    }

    setLoading(true);
    setError("");

    try {
      const response = await axios.post(`${API}/analyze-text`, pastedLogs, {
        headers: { "Content-Type": "text/plain; charset=utf-8" },
        timeout: 60000,
      });

      await saveAnalysis(response.data, "paste");
    } catch (err) {
      setError(
        err.response?.data?.error?.message ||
          err.response?.data?.detail ||
          err.message ||
          "Unable to analyse logs. Check your backend.",
      );
    } finally {
      setLoading(false);
    }
  };

  // Severity distribution chart
  const severityData = Object.entries(
    anomalies.reduce((acc, item) => {
      const severity = item.severity || "UNKNOWN";
      acc[severity] = (acc[severity] || 0) + 1;
      return acc;
    }, {}),
  ).map(([name, value]) => ({
    name,
    value,
  }));

  // Anomaly distribution chart
  const anomalyData = [
    {
      name: "Normal",
      count: anomalies.filter((item) => item.anomaly_status === "Normal")
        .length,
    },
    {
      name: "Anomaly",
      count: anomalies.filter((item) => item.anomaly_status === "Anomaly")
        .length,
    },
  ];

  // Dashboard statistics
  const stats = [
    {
      label: "Total Log Records",
      value: result?.summary?.total_logs ?? "—",
      icon: FileSearch,
    },
    {
      label: "Detected Anomalies",
      value: result?.summary?.anomalies ?? "—",
      icon: AlertTriangle,
    },
    {
      label: "Error Clusters",
      value: result?.summary?.error_clusters ?? "—",
      icon: Bug,
    },
    {
      label: "Analysis Engine",
      value: result ? "Complete" : "Ready",
      icon: Zap,
    },
  ];

  // Group errors by cluster ID
  const groupedClusters = clusters.reduce((groups, item) => {
    const clusterId = item.cluster ?? -1;

    if (!groups[clusterId]) {
      groups[clusterId] = [];
    }

    groups[clusterId].push(item);
    return groups;
  }, {});
  // Error cluster statistics
  const clusterCount = Object.keys(groupedClusters).filter(
    (id) => Number(id) !== -1,
  ).length;

  const noiseCount = groupedClusters[-1]?.length || 0;

  const totalClusterErrors = clusters.length;

  const clusterServiceCount = new Set(clusters.map((item) => item.service))
    .size;
  const historyIsLoading = historyLoading || !historyLoaded;

  if (
    activeTab === "Website Monitoring" ||
    activeTab === "Agent Management" ||
    activeTab === "Agent Analysis"
  ) {
    if (operatorAuth.status !== "authenticated") {
      return (
        <OperatorLogin
          activeTab={activeTab}
          onNavigate={navigateToTab}
        />
      );
    }
    if (activeTab === "Website Monitoring") {
      return (
        <WebsiteMonitoring
          activeTab={activeTab}
          onNavigate={navigateToTab}
        />
      );
    }
    return (
      <AgentDashboard
        activeTab={activeTab}
        onNavigate={navigateToTab}
        operator={operatorAuth.operator}
        onLogout={operatorAuth.logout}
      />
    );
  }

  if (activeTab === "Analysis History") {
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
            {menu.map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.name}
                  aria-label={item.name}
                  title={item.name}
                  className={
                    activeTab === item.name ? "nav-item active" : "nav-item"
                  }
                  onClick={() => navigateToTab(item.name)}
                >
                  <Icon size={19} />
                  {item.name}
                </button>
              );
            })}
          </nav>

          <div className="sidebar-bottom">
            <ShieldCheck size={18} />
            <div>
              <strong>Analysis Engine</strong>
              <p>{result ? "Analysis completed" : "Ready to analyse"}</p>
            </div>
          </div>
        </aside>

        <main className="main">
          <header className="topbar">
            <div>
              <p className="breadcrumb">Workspace / Analysis History</p>
              <h1>Analysis History</h1>
            </div>
            <div className="status">
              <span className="status-dot"></span>
              Saved analyses
            </div>
          </header>

          <section className="panel activity-panel">
            <div className="panel-heading">
              <div>
                <h3>Previous analyses</h3>
                <p>Open a saved result or remove it from history.</p>
              </div>
              <History size={22} />
            </div>

            {historyIsLoading ? (
              <div className="empty-state" role="status">
                <LoaderCircle size={28} className="loading-icon" />
                <p>Loading saved analysis history...</p>
              </div>
            ) : historyError ? (
              <div>
                <p className="error-message" role="alert">
                  {historyError}
                </p>
                <button
                  className="primary-btn"
                  onClick={() => {
                    setHistoryLoading(true);
                    setHistoryLoaded(false);
                    setHistoryRevision((revision) => revision + 1);
                  }}
                >
                  Retry loading history
                </button>
              </div>
            ) : analysisHistory.length === 0 ? (
              <div className="empty-state">
                <History size={38} />
                <h3>No saved analyses yet</h3>
                <p>Completed upload and pasted-log analyses will appear here.</p>
              </div>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Date</th>
                      <th>Source</th>
                      <th>Log records</th>
                      <th>Anomalies</th>
                      <th>Error clusters</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {analysisHistory.map((analysis) => (
                      <tr key={analysis.analysis_id}>
                        <td>
                          {new Date(analysis.created_at).toLocaleString()}
                        </td>
                        <td>
                          {analysis.source === "upload"
                            ? "Uploaded file"
                            : "Pasted logs"}
                        </td>
                        <td>{analysis.summary?.total_logs ?? "—"}</td>
                        <td>{analysis.summary?.anomalies ?? "—"}</td>
                        <td>{analysis.summary?.error_clusters ?? "—"}</td>
                        <td>
                          <div className="history-actions">
                            <button
                              className="history-open-btn"
                              onClick={() =>
                                openSavedAnalysis(analysis.analysis_id)
                              }
                              disabled={Boolean(
                                openingAnalysis || deletingAnalysis,
                              )}
                            >
                              {openingAnalysis === analysis.analysis_id
                                ? "Opening..."
                                : "Open"}
                            </button>
                            <button
                              className="history-delete-btn"
                              aria-label="Delete saved analysis"
                              title="Delete saved analysis"
                              onClick={() =>
                                removeSavedAnalysis(analysis.analysis_id)
                              }
                              disabled={Boolean(
                                openingAnalysis || deletingAnalysis,
                              )}
                            >
                              {deletingAnalysis === analysis.analysis_id ? (
                                <LoaderCircle size={16} />
                              ) : (
                                <Trash2 size={16} />
                              )}
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <footer>
            TraceMind AI · Intelligent Software Debugging Platform
          </footer>
        </main>
      </div>
    );
  }

  if (activeTab === "Anomalies") {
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
            {menu.map((item) => {
              const Icon = item.icon;

              return (
                <button
                  key={item.name}
                  aria-label={item.name}
                  title={item.name}
                  className={
                    activeTab === item.name ? "nav-item active" : "nav-item"
                  }
                  onClick={() => navigateToTab(item.name)}
                >
                  <Icon size={19} />
                  {item.name}
                </button>
              );
            })}
          </nav>

          <div className="sidebar-bottom">
            <ShieldCheck size={18} />
            <div>
              <strong>Analysis Engine</strong>
              <p>{result ? "Analysis completed" : "Ready to analyse"}</p>
            </div>
          </div>
        </aside>

        <main className="main">
          <header className="topbar">
            <div>
              <p className="breadcrumb">Workspace / Anomalies</p>
              <h1>Anomaly Detection</h1>
            </div>

            <div className="status">
              <span className="status-dot"></span>
              ML Analysis
            </div>
          </header>

          <section className="welcome">
            <div>
              <p className="eyebrow">HYBRID ANOMALY DETECTION</p>
              <h2>Discover unusual application behaviour.</h2>
              <p>
                Investigate suspicious log records identified by the machine
                learning anomaly detection model.
              </p>
            </div>
            <AlertTriangle size={60} />
          </section>

          <section className="stats">
            <div className="stat-card">
              <div className="stat-top">
                <span>Total Records</span>
                <FileSearch size={20} />
              </div>
              <h2>{anomalies.length}</h2>
            </div>

            <div className="stat-card">
              <div className="stat-top">
                <span>Detected Anomalies</span>
                <AlertTriangle size={20} />
              </div>
              <h2>
                {
                  anomalies.filter((item) => item.anomaly_status === "Anomaly")
                    .length
                }
              </h2>
            </div>

            <div className="stat-card">
              <div className="stat-top">
                <span>Normal Records</span>
                <ShieldCheck size={20} />
              </div>
              <h2>
                {
                  anomalies.filter((item) => item.anomaly_status === "Normal")
                    .length
                }
              </h2>
            </div>
          </section>

          <section className="panel activity-panel">
            <div className="panel-heading">
              <div>
                <h3>Detected Anomalies</h3>
                <p>Hybrid anomaly detection results</p>
              </div>
              <BrainCircuit size={22} />
            </div>

            <div className="anomaly-filters">
              <input
                type="text"
                placeholder="Search service or error message..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
              />

              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
              >
                <option value="All">All Severities</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="ERROR">ERROR</option>
                <option value="WARNING">WARNING</option>
                <option value="INFO">INFO</option>
              </select>
            </div>

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Service</th>
                    <th>Severity</th>
                    <th>Error Message</th>
                    <th>Detection Reason</th>
                    <th>Status</th>
                    <th>Anomaly Score</th>
                  </tr>
                </thead>

                <tbody>
                  {filteredAnomalies.map((item, index) => (
                    <tr key={index}>
                      <td>{item.service}</td>
                      <td>{item.severity}</td>
                      <td>{item.message}</td>
                      <td>
                        {item.anomaly_reason || "No explanation available"}
                      </td>
                      <td>
                        <span className="result-badge anomaly">
                          {item.anomaly_status}
                        </span>
                      </td>
                      <td>{Number(item.anomaly_score).toFixed(4)}</td>
                    </tr>
                  ))}

                  {filteredAnomalies.length === 0 && (
                    <tr>
                      <td colSpan="6" className="no-results">
                        {result
                          ? "No matching anomalies found."
                          : "Upload a log file and run ML analysis first."}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            <p className="results-count">
              Showing {filteredAnomalies.length} of{" "}
              {
                anomalies.filter((item) => item.anomaly_status === "Anomaly")
                  .length
              }{" "}
              detected anomalies
            </p>
          </section>

          <footer>
            TraceMind AI · Intelligent Software Debugging Platform
          </footer>
        </main>
      </div>
    );
  }

  if (activeTab === "Root Cause") {
    return (
      <div className="app">
        {/* SIDEBAR */}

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
            {menu.map((item) => {
              const Icon = item.icon;

              return (
                <button
                  key={item.name}
                  aria-label={item.name}
                  title={item.name}
                  className={
                    activeTab === item.name ? "nav-item active" : "nav-item"
                  }
                  onClick={() => navigateToTab(item.name)}
                >
                  <Icon size={19} />
                  {item.name}
                </button>
              );
            })}
          </nav>

          <div className="sidebar-bottom">
            <ShieldCheck size={18} />
            <div>
              <strong>Analysis Engine</strong>
              <p>{result ? "Analysis completed" : "Ready to analyse"}</p>
            </div>
          </div>
        </aside>

        {/* MAIN CONTENT */}

        <main className="main">
          <header className="topbar">
            <div>
              <p className="breadcrumb">Workspace / Root Cause</p>
              <h1>Root Cause Analysis</h1>
            </div>

            <div className="status">
              <span className="status-dot"></span>
              Investigation Engine
            </div>
          </header>

          <section className="welcome">
            <div>
              <p className="eyebrow">INTELLIGENT ROOT CAUSE INVESTIGATION</p>

              <h2>Find the reason behind system failures.</h2>

              <p>
                Investigate related errors, identify suspicious services and
                understand possible causes using machine learning and AI
                explanations.
              </p>
            </div>

            <BrainCircuit size={60} />
          </section>

          {!result ? (
            <div className="panel empty-state">
              <BrainCircuit size={45} />
              <h3>No investigation available</h3>
              <p>
                Upload application logs and run ML analysis to generate a root
                cause investigation.
              </p>
              <button
                className="primary-btn"
                onClick={() => setActiveTab("Log Analyzer")}
              >
                Open Log Analyzer
              </button>
            </div>
          ) : (
            <>
              {/* ROOT CAUSE SUMMARY */}

              <section className="root-cause-highlight">
                <div className="root-cause-icon">
                  <BrainCircuit size={32} />
                </div>

                <div className="root-cause-main">
                  <span className="eyebrow">LIKELY ROOT CAUSE</span>

                  <h2>{rootCauseName}</h2>

                  <p>
                    {explanation?.summary ||
                      "Root cause identified from related application errors."}
                  </p>
                </div>

                <div className="root-cause-status">
                  <span>Evidence Coverage</span>
                  <strong>{Number(evidenceCoverage).toFixed(1)}%</strong>
                </div>
              </section>

              {/* INVESTIGATION STATISTICS */}

              <section className="stats">
                <div className="stat-card">
                  <div className="stat-top">
                    <span>Related Errors</span>
                    <AlertTriangle size={20} />
                  </div>
                  <h2>{relatedErrorCount}</h2>
                </div>

                <div className="stat-card">
                  <div className="stat-top">
                    <span>Affected Services</span>
                    <Activity size={20} />
                  </div>
                  <h2>{affectedServices.length}</h2>
                </div>

                <div className="stat-card">
                  <div className="stat-top">
                    <span>Supporting Evidence</span>
                    <FileSearch size={20} />
                  </div>
                  <h2>{rootCauseEvidence.length}</h2>
                </div>
              </section>

              {/* EVIDENCE COVERAGE */}

              <section className="panel evidence-panel">
                <div className="panel-heading">
                  <div>
                    <h3>Evidence Coverage</h3>
                    <p>Coverage reported by the root cause engine</p>
                  </div>

                  <ShieldCheck size={22} />
                </div>

                <div className="coverage-track">
                  <div
                    className="coverage-fill"
                    style={{
                      width: `${Math.max(
                        0,
                        Math.min(100, Number(evidenceCoverage) || 0),
                      )}%`,
                    }}
                  />
                </div>

                <div className="coverage-labels">
                  <span>Investigation evidence</span>
                  <strong>{Number(evidenceCoverage).toFixed(1)}%</strong>
                </div>
              </section>

              {/* SUPPORTING EVIDENCE */}

              <section className="panel">
                <div className="panel-heading">
                  <div>
                    <h3>Supporting Evidence</h3>
                    <p>Error records associated with the suspected cause</p>
                  </div>

                  <FileSearch size={22} />
                </div>

                <div className="evidence-list">
                  {rootCauseEvidence.map((item, index) => (
                    <div className="evidence-item" key={index}>
                      <div className="evidence-number">{index + 1}</div>

                      <div>
                        <strong>
                          {typeof item === "string"
                            ? item
                            : item.message || "Related error"}
                        </strong>

                        {typeof item === "object" && (
                          <p>{item.service || "Unknown service"}</p>
                        )}
                      </div>

                      <AlertTriangle size={18} />
                    </div>
                  ))}

                  {rootCauseEvidence.length === 0 && (
                    <p className="empty-message">
                      No supporting evidence returned.
                    </p>
                  )}
                </div>
              </section>

              {/* AFFECTED SERVICES */}

              <section className="panel">
                <div className="panel-heading">
                  <div>
                    <h3>Affected Services</h3>
                    <p>Services reporting related errors</p>
                  </div>

                  <Activity size={22} />
                </div>

                <div className="affected-services">
                  {affectedServices.map((service, index) => (
                    <div className="affected-service" key={index}>
                      <div className="service-icon">
                        <Activity size={20} />
                      </div>

                      <div>
                        <strong>{service}</strong>
                        <p>Reporting related errors</p>
                      </div>

                      <span className="result-badge anomaly">Affected</span>
                    </div>
                  ))}

                  {affectedServices.length === 0 && (
                    <p className="empty-message">
                      No affected service information available.
                    </p>
                  )}
                </div>
              </section>

              {/* AI EXPLANATION */}

              <section className="panel explanation-panel">
                <div className="panel-heading">
                  <div>
                    <h3>AI Investigation Explanation</h3>
                    <p>Interpretation of the detected failure pattern</p>
                  </div>

                  <BrainCircuit size={22} />
                </div>

                <div className="explanation-content">
                  {explanation?.summary || "No AI explanation available."}
                </div>
              </section>

              {/* RECOMMENDATIONS */}

              <section className="panel">
                <div className="panel-heading">
                  <div>
                    <h3>Recommended Actions</h3>
                    <p>Suggested debugging and investigation steps</p>
                  </div>

                  <Zap size={22} />
                </div>

                <div className="recommendation-list">
                  {recommendations.map((item, index) => (
                    <div className="recommendation-item" key={index}>
                      <div className="recommendation-number">{index + 1}</div>

                      <p>{item}</p>
                    </div>
                  ))}

                  {recommendations.length === 0 && (
                    <p className="empty-message">
                      No recommendations available.
                    </p>
                  )}
                </div>
              </section>
            </>
          )}

          <footer>
            TraceMind AI · Intelligent Software Debugging Platform
          </footer>
        </main>
      </div>
    );
  }

  if (activeTab === "Error Clusters") {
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
            {menu.map((item) => {
              const Icon = item.icon;

              return (
                <button
                  key={item.name}
                  aria-label={item.name}
                  title={item.name}
                  className={
                    activeTab === item.name ? "nav-item active" : "nav-item"
                  }
                  onClick={() => navigateToTab(item.name)}
                >
                  <Icon size={19} />
                  {item.name}
                </button>
              );
            })}
          </nav>

          <div className="sidebar-bottom">
            <ShieldCheck size={18} />
            <div>
              <strong>Analysis Engine</strong>
              <p>{result ? "Analysis completed" : "Ready to analyse"}</p>
            </div>
          </div>
        </aside>

        <main className="main">
          <header className="topbar">
            <div>
              <p className="breadcrumb">Workspace / Error Clusters</p>
              <h1>Error Clusters</h1>
            </div>

            <div className="status">
              <span className="status-dot"></span>
              DBSCAN Intelligence
            </div>
          </header>

          <section className="welcome">
            <div>
              <p className="eyebrow">INTELLIGENT ERROR GROUPING</p>
              <h2>Discover related failures automatically.</h2>
              <p>
                Group similar application errors, identify recurring patterns
                and understand which services are affected.
              </p>
            </div>

            <Bug size={60} />
          </section>

          {/* CLUSTER STATISTICS */}

          <section className="stats">
            <div className="stat-card">
              <div className="stat-top">
                <span>Total Clusters</span>
                <Bug size={20} />
              </div>
              <h2>{clusterCount}</h2>
            </div>

            <div className="stat-card">
              <div className="stat-top">
                <span>Total Error Records</span>
                <FileSearch size={20} />
              </div>
              <h2>{totalClusterErrors}</h2>
            </div>

            <div className="stat-card">
              <div className="stat-top">
                <span>Affected Services</span>
                <Activity size={20} />
              </div>
              <h2>{clusterServiceCount}</h2>
            </div>

            <div className="stat-card">
              <div className="stat-top">
                <span>Unclustered Errors</span>
                <AlertTriangle size={20} />
              </div>
              <h2>{noiseCount}</h2>
            </div>
          </section>

          {/* ERROR CLUSTER CARDS */}

          <section className="panel">
            <div className="panel-heading">
              <div>
                <h3>Cluster Analysis</h3>
                <p>Similar errors grouped by DBSCAN</p>
              </div>
              <BrainCircuit size={22} />
            </div>

            {clusters.length > 0 ? (
              <div className="cluster-grid">
                {Object.entries(groupedClusters).map(([clusterId, items]) => {
                  const services = [
                    ...new Set(items.map((item) => item.service)),
                  ];

                  const messages = [
                    ...new Set(items.map((item) => item.message)),
                  ];

                  return (
                    <div className="cluster-detail-card" key={clusterId}>
                      <div className="cluster-detail-header">
                        <div>
                          <span className="eyebrow">
                            {Number(clusterId) === -1
                              ? "NOISE GROUP"
                              : "DBSCAN GROUP"}
                          </span>

                          <h3>
                            {Number(clusterId) === -1
                              ? "Unclustered Errors"
                              : `Cluster ${clusterId}`}
                          </h3>
                        </div>

                        <span
                          className={
                            Number(clusterId) === -1
                              ? "cluster-tag noise"
                              : "cluster-tag"
                          }
                        >
                          {items.length} records
                        </span>
                      </div>

                      <div className="cluster-detail-stats">
                        <div>
                          <strong>{services.length}</strong>
                          <span>Services</span>
                        </div>

                        <div>
                          <strong>{messages.length}</strong>
                          <span>Unique Messages</span>
                        </div>
                      </div>

                      <div className="cluster-services">
                        <h4>Affected Services</h4>

                        <div className="service-tags">
                          {services.map((service) => (
                            <span key={service}>{service}</span>
                          ))}
                        </div>
                      </div>

                      <div className="cluster-messages">
                        <h4>Error Patterns</h4>

                        {messages.map((message, index) => (
                          <div className="cluster-message" key={index}>
                            <AlertTriangle size={15} />
                            <span>{message}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="empty-state">
                <Bug size={35} />
                <p>
                  {result
                    ? "No error clusters found in this analysis."
                    : "Upload application logs to view error clusters."}
                </p>
              </div>
            )}
          </section>

          <footer>
            TraceMind AI · Intelligent Software Debugging Platform
          </footer>
        </main>
      </div>
    );
  }

  // Settings page
  if (activeTab === "Settings") {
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
            {menu.map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.name}
                  aria-label={item.name}
                  title={item.name}
                  className={
                    activeTab === item.name ? "nav-item active" : "nav-item"
                  }
                  onClick={() => navigateToTab(item.name)}
                >
                  <Icon size={19} />
                  {item.name}
                </button>
              );
            })}
          </nav>

          <div className="sidebar-bottom">
            <ShieldCheck size={18} />
            <div>
              <strong>Analysis Engine</strong>
              <p>{result ? "Analysis completed" : "Ready to analyse"}</p>
            </div>
          </div>
        </aside>

        <main className="main">
          <header className="topbar">
            <div>
              <p className="breadcrumb">Workspace / Settings</p>
              <h1>Settings</h1>
            </div>
            <div className="status">
              <span
                className="status-dot"
                style={{
                  background:
                    backendStatus === "Connected"
                      ? "#22c55e"
                      : backendStatus === "Disconnected"
                        ? "#ef4444"
                        : "#f5b942",
                }}
              />
              {backendStatus === "Connected"
                ? "Backend connected"
                : backendStatus === "Disconnected"
                  ? "Backend disconnected"
                  : "Checking backend"}
            </div>
          </header>

          <section className="welcome">
            <div>
              <p className="eyebrow">APPLICATION CONFIGURATION</p>
              <h2>Manage your TraceMind AI workspace.</h2>
              <p>
                Check service connectivity and review application information.
              </p>
            </div>
            <Settings size={60} />
          </section>

          <section className="content-grid">
            <div className="panel">
              <div className="panel-heading">
                <div>
                  <h3>Backend Connection</h3>
                  <p>Live health status from the FastAPI backend</p>
                </div>
                <Activity size={22} />
              </div>
              <div className="insight">
                <span className="insight-tag">CONNECTION STATUS</span>
                <h2
                  style={{
                    color:
                      backendStatus === "Connected"
                        ? "#22c55e"
                        : backendStatus === "Disconnected"
                          ? "#ff657a"
                          : "#f5b942",
                  }}
                >
                  {backendStatus}
                </h2>
                <p>API endpoint: {API}</p>
                <p>Last successful check: {lastChecked || "Not checked yet"}</p>
              </div>
              <button
                className="primary-btn"
                onClick={async () => {
                  setBackendStatus("Checking...");
                  try {
                    const response = await axios.get(`${API}/health`);
                    if (response.status === 200) {
                      setBackendStatus("Connected");
                      setLastChecked(new Date().toLocaleTimeString());
                    }
                  } catch {
                    setBackendStatus("Disconnected");
                  }
                }}
              >
                Check Connection
              </button>
            </div>

            <div className="panel">
              <div className="panel-heading">
                <div>
                  <h3>Application Information</h3>
                  <p>Current project technology stack</p>
                </div>
                <BrainCircuit size={22} />
              </div>
              <div className="evidence-list">
                <div className="evidence-item">
                  <strong>Application</strong>
                  <span>TraceMind AI</span>
                </div>
                <div className="evidence-item">
                  <strong>Frontend</strong>
                  <span>React + Vite</span>
                </div>
                <div className="evidence-item">
                  <strong>Backend</strong>
                  <span>Python + FastAPI</span>
                </div>
                <div className="evidence-item">
                  <strong>Anomaly Detection</strong>
                  <span>Isolation Forest</span>
                </div>
                <div className="evidence-item">
                  <strong>Error Clustering</strong>
                  <span>DBSCAN</span>
                </div>
              </div>
            </div>
          </section>

          <section className="panel">
            <div className="panel-heading">
              <div>
                <h3>Analysis Settings</h3>
                <p>Clear the current analysis from this browser session</p>
              </div>
              <ShieldCheck size={22} />
            </div>
            <p className="explanation-content">
              Clearing the analysis removes the displayed results and selected
              file from the frontend. It does not delete any files from your
              computer or database.
            </p>
            <button
              className="primary-btn"
              onClick={() => {
                setResult(null);
                setFile(null);
                setPastedLogs("");
                setError("");
                setSearchTerm("");
                setSeverityFilter("All");
                if (fileRef.current) fileRef.current.value = "";
              }}
            >
              Clear Current Analysis
            </button>
          </section>

          <footer>
            TraceMind AI · Intelligent Software Debugging Platform
          </footer>
        </main>
      </div>
    );
  }

  return (
    <div className="app">
      {/* SIDEBAR */}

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
          {menu.map((item) => {
            const Icon = item.icon;

            return (
              <button
                key={item.name}
                aria-label={item.name}
                title={item.name}
                className={
                  activeTab === item.name ? "nav-item active" : "nav-item"
                }
                onClick={() => navigateToTab(item.name)}
              >
                <Icon size={19} />
                {item.name}
              </button>
            );
          })}
        </nav>

        <div className="sidebar-bottom">
          <ShieldCheck size={18} />

          <div>
            <strong>Analysis Engine</strong>
            <p>{result ? "Analysis completed" : "Ready to analyse"}</p>
          </div>
        </div>
      </aside>

      {/* MAIN DASHBOARD */}

      <main className="main">
        {/* HEADER */}

        <header className="topbar">
          <div>
            <p className="breadcrumb">Workspace / {activeTab}</p>

            <h1>{activeTab}</h1>
          </div>

          <div className="status">
            <span className="status-dot"></span>
            Backend configured
          </div>
        </header>

        {persistenceError && (
          <p className="error-message persistence-error" role="alert">
            {persistenceError}
          </p>
        )}

        {/* WELCOME SECTION */}

        <section className="welcome">
          <div>
            <p className="eyebrow">INTELLIGENT SOFTWARE OBSERVABILITY</p>

            <h2>Understand failures before they grow.</h2>

            <p>
              Analyse application logs, discover anomalies and investigate
              possible root causes using machine learning.
            </p>
          </div>

          <BrainCircuit size={65} />
        </section>

        {/* STATISTICS */}

        <section className="stats">
          {stats.map((stat) => {
            const Icon = stat.icon;

            return (
              <div className="stat-card" key={stat.label}>
                <div className="stat-top">
                  <span>{stat.label}</span>
                  <Icon size={20} />
                </div>

                <h2>{stat.value}</h2>
              </div>
            );
          })}
        </section>

        {/* ANALYTICS CHARTS */}

        {result && (
          <section className="content-grid analytics-grid">
            {/* SEVERITY PIE CHART */}

            <div className="panel">
              <div className="panel-heading">
                <div>
                  <h3>Log Severity Distribution</h3>
                  <p>Breakdown of processed log records</p>
                </div>
              </div>

              <div className="chart-container">
                {severityData.length > 0 ? (
                  <ResponsiveContainer width="100%" height={280}>
                    <PieChart>
                      <Pie
                        data={severityData}
                        dataKey="value"
                        nameKey="name"
                        cx="50%"
                        cy="50%"
                        outerRadius={95}
                        innerRadius={55}
                        paddingAngle={4}
                        label
                      >
                        {severityData.map((entry) => (
                          <Cell
                            key={entry.name}
                            fill={CHART_COLORS[entry.name] || "#9b8cff"}
                          />
                        ))}
                      </Pie>

                      <Tooltip
                        contentStyle={{
                          background: "#172234",
                          border: "1px solid #34445d",
                          borderRadius: "8px",
                          color: "#ffffff",
                        }}
                      />

                      <Legend />
                    </PieChart>
                  </ResponsiveContainer>
                ) : (
                  <div className="empty-state">No severity data available.</div>
                )}
              </div>
            </div>

            {/* ANOMALY BAR CHART */}

            <div className="panel">
              <div className="panel-heading">
                <div>
                  <h3>Anomaly Distribution</h3>
                  <p>Isolation Forest predictions</p>
                </div>
              </div>

              <div className="chart-container">
                <ResponsiveContainer width="100%" height={280}>
                  <BarChart data={anomalyData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#29384d" />

                    <XAxis dataKey="name" stroke="#9aabc0" />

                    <YAxis stroke="#9aabc0" allowDecimals={false} />

                    <Tooltip
                      contentStyle={{
                        background: "#172234",
                        border: "1px solid #34445d",
                        borderRadius: "8px",
                        color: "#ffffff",
                      }}
                    />

                    <Legend />

                    <Bar
                      dataKey="count"
                      name="Log Records"
                      fill="#42b8ff"
                      radius={[7, 7, 0, 0]}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </section>
        )}

        {/* UPLOAD AND ROOT CAUSE */}

        <section className="content-grid">
          {/* LOG UPLOAD */}

          <div className="panel upload-panel">
            <div className="panel-heading">
              <div>
                <h3>Log Intelligence</h3>
                <p>Upload application logs for analysis</p>
              </div>

              <Upload size={22} />
            </div>

            <div className="upload-area">
              <Upload size={35} />

              <h3>Upload your log files</h3>

              <p>Select a text file containing application logs.</p>

              <input
                ref={fileRef}
                type="file"
                accept=".txt,text/plain"
                onChange={chooseFile}
                hidden
              />

              <button
                className="primary-btn"
                onClick={() => fileRef.current?.click()}
                disabled={loading}
              >
                <Upload size={17} />
                Choose Log File
              </button>

              {file && <p className="selected-file">Selected: {file.name}</p>}

              <button
                className="primary-btn"
                onClick={analyzeLogs}
                disabled={!file || loading}
              >
                {loading ? (
                  <>
                    <LoaderCircle size={17} />
                    Analysing...
                  </>
                ) : (
                  "Run ML Analysis"
                )}
              </button>

              <p className="upload-divider">Or paste logs</p>
              <textarea
                className="log-textarea"
                aria-label="Paste application logs"
                placeholder="Paste logs in YYYY-MM-DD HH:MM:SS LEVEL SERVICE MESSAGE format"
                value={pastedLogs}
                onChange={(event) => setPastedLogs(event.target.value)}
                disabled={loading}
              />
              <button
                className="primary-btn"
                onClick={analyzePastedLogs}
                disabled={!pastedLogs.trim() || loading}
              >
                {loading ? "Analysing..." : "Analyse Pasted Logs"}
              </button>

              <small>Supported format: .txt · Maximum size: 5 MB</small>
            </div>

            {error && <p className="error-message">{error}</p>}
          </div>

          {/* ROOT CAUSE INSIGHT */}

          <div className="panel insight-panel">
            <div className="panel-heading">
              <div>
                <h3>Latest Intelligence</h3>
                <p>Root cause analysis</p>
              </div>

              <BrainCircuit size={22} />
            </div>

            {result ? (
              <>
                <div className="insight">
                  <span className="insight-tag">LIKELY ROOT CAUSE</span>

                  <h2>{rootCause?.root_cause || "Unknown"}</h2>

                  <p>{explanation?.summary || "No explanation available."}</p>
                </div>

                <div className="insight-footer">
                  <span>Evidence coverage</span>

                  <strong>
                    {rootCause?.confidence != null
                      ? `${(rootCause.confidence * 100).toFixed(1)}%`
                      : "N/A"}
                  </strong>
                </div>
              </>
            ) : (
              <div className="empty-state">
                <BrainCircuit size={35} />

                <p>Upload a log file to view root cause insights.</p>
              </div>
            )}
          </div>
        </section>

        {/* ML RESULTS */}

        {result && (
          <>
            {/* ANOMALY DETECTION TABLE */}

            <section className="panel activity-panel">
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Service</th>
                      <th>Message</th>
                      <th>Detection Reason</th>
                      <th>Status</th>
                      <th>Score</th>
                    </tr>
                  </thead>

                  <tbody>
                    {anomalies.map((item, index) => (
                      <tr key={index}>
                        <td>{item.severity}</td>
                        <td>{item.service}</td>
                        <td>{item.message}</td>
                        <td>
                          {item.anomaly_reason || "No explanation available"}
                        </td>
                        <td>
                          <span
                            className={
                              item.anomaly_status === "Anomaly"
                                ? "result-badge anomaly"
                                : "result-badge normal"
                            }
                          >
                            {item.anomaly_status}
                          </span>
                        </td>
                        <td>{Number(item.anomaly_score).toFixed(4)}</td>
                      </tr>
                    ))}

                    {anomalies.length === 0 && (
                      <tr>
                        <td colSpan="6" className="no-results">
                          No analysis results available.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </section>

            {/* ERROR CLUSTERS AND RECOMMENDATIONS */}

            <section className="content-grid">
              {/* GROUPED ERROR CLUSTERS */}

              <div className="panel">
                <div className="panel-heading">
                  <div>
                    <h3>Error Clusters</h3>
                    <p>DBSCAN grouping results</p>
                  </div>

                  <Bug size={22} />
                </div>

                <div className="cluster-list">
                  {Object.entries(groupedClusters).map(([clusterId, items]) => (
                    <div className="cluster-card" key={clusterId}>
                      <div className="cluster-heading">
                        <strong>
                          {Number(clusterId) === -1
                            ? "Unclustered / Noise"
                            : `Cluster ${clusterId}`}
                        </strong>

                        <span>{items.length} errors</span>
                      </div>

                      {items.map((item, index) => (
                        <div className="cluster-item" key={index}>
                          <span className="cluster-service">
                            {item.service}
                          </span>

                          <p>{item.message}</p>
                        </div>
                      ))}
                    </div>
                  ))}

                  {clusters.length === 0 && <p>No error clusters found.</p>}
                </div>
              </div>

              {/* RECOMMENDATIONS */}

              <div className="panel">
                <div className="panel-heading">
                  <div>
                    <h3>Debugging Recommendations</h3>
                    <p>Suggested investigation steps</p>
                  </div>

                  <BrainCircuit size={22} />
                </div>

                <ul className="recommendations">
                  {(explanation?.recommendations || []).map((item, index) => (
                    <li key={index}>{item}</li>
                  ))}
                </ul>
              </div>
            </section>
          </>
        )}

        {/* FOOTER */}

        <footer>TraceMind AI · Intelligent Software Debugging Platform</footer>
      </main>
    </div>
  );
}

export default App;
