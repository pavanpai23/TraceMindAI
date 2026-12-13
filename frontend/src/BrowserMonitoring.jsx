import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Camera,
  Clock3,
  Globe,
  LoaderCircle,
  Play,
  Plus,
  Trash2,
} from "lucide-react";
import {
  deleteBrowserTarget,
  getBrowserMonitoringDashboard,
  getBrowserResult,
  getBrowserScreenshot,
  getBrowserTargetHistory,
  queueBrowserCheck,
  registerBrowserTarget,
  updateBrowserTarget,
} from "./services/websiteMonitoringApi.js";
import { statusClass, statusLabel } from "./websiteMonitoringStatus.js";

const EMPTY_BROWSER_FORM = {
  name: "",
  url: "",
  environment: "production",
  application_id: "",
  service_name: "",
  timeout_ms: "10000",
  interval_seconds: "300",
  expected_text: "",
  expected_selector: "",
  steps: [],
  enabled: true,
  authorized: false,
};

const BROWSER_STEP_ACTIONS = [
  ["click", "Click element"],
  ["fill", "Fill form field"],
  ["navigate", "Navigate to same-origin path"],
  ["assert_visible", "Assert element is visible"],
  ["assert_text", "Assert text is visible"],
  ["assert_url", "Assert current path"],
];

function formatBrowserTime(value) {
  if (!value) return "—";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? "—" : parsed.toLocaleString();
}

function browserApiError(error, fallback) {
  return (
    error.response?.data?.detail ||
    error.response?.data?.error?.message ||
    error.message ||
    fallback
  );
}

export default function BrowserMonitoring() {
  const [targets, setTargets] = useState([]);
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [historyError, setHistoryError] = useState("");
  const [saving, setSaving] = useState(false);
  const [editingTargetId, setEditingTargetId] = useState("");
  const [error, setError] = useState("");
  const [form, setForm] = useState(EMPTY_BROWSER_FORM);
  const [expandedTargetId, setExpandedTargetId] = useState("");
  const [history, setHistory] = useState([]);
  const [historyPage, setHistoryPage] = useState(1);
  const [historyHasMore, setHistoryHasMore] = useState(false);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [busyTargetId, setBusyTargetId] = useState("");
  const [selectedResult, setSelectedResult] = useState(null);
  const [screenshotUrl, setScreenshotUrl] = useState("");
  const [searchTerm, setSearchTerm] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const refreshInFlight = useRef(false);

  const refresh = useCallback(async (signal) => {
    if (refreshInFlight.current) return;
    refreshInFlight.current = true;
    try {
      const response = await getBrowserMonitoringDashboard(signal);
      if (signal?.aborted) return;
      if (!Array.isArray(response.data?.targets)) {
        throw new Error("The browser monitoring response was invalid.");
      }
      setTargets(response.data.targets);
      setSummary(response.data.summary);
      setError("");
    } catch (requestError) {
      if (signal?.aborted) return;
      setError(
        browserApiError(
          requestError,
          "Unable to load browser monitoring data.",
        ),
      );
    } finally {
      refreshInFlight.current = false;
      if (!signal?.aborted) setLoading(false);
    }
  }, []);

  const loadHistory = async (targetId, page, append = false) => {
    setHistoryLoading(true);
    setHistoryError("");
    try {
      const response = await getBrowserTargetHistory(targetId, page);
      const pageItems = Array.isArray(response.data?.history)
        ? response.data.history
        : [];
      setHistory((current) => append ? [...current, ...pageItems] : pageItems);
      setHistoryPage(page);
      setHistoryHasMore(pageItems.length === 20);
    } catch (requestError) {
      setHistoryError(
        browserApiError(
          requestError,
          append
            ? "Unable to load more browser check history."
            : "Unable to load browser check history.",
        ),
      );
    } finally {
      setHistoryLoading(false);
    }
  };

  useEffect(() => {
    const controller = new AbortController();
    const initialLoad = window.setTimeout(() => refresh(controller.signal), 0);
    const timer = window.setInterval(
      () => refresh(controller.signal),
      15000,
    );
    return () => {
      controller.abort();
      window.clearTimeout(initialLoad);
      window.clearInterval(timer);
    };
  }, [refresh]);

  const toggleHistory = async (targetId) => {
    if (expandedTargetId === targetId) {
      setExpandedTargetId("");
      setHistory([]);
      setHistoryPage(1);
      setHistoryHasMore(false);
      setHistoryError("");
      return;
    }
    setExpandedTargetId(targetId);
    setHistory([]);
    setHistoryPage(1);
    setHistoryHasMore(false);
    setHistoryError("");
    setError("");
    await loadHistory(targetId, 1);
  };

  const loadMoreHistory = async (targetId) => {
    await loadHistory(targetId, historyPage + 1, true);
  };

  useEffect(() => {
    if (!screenshotUrl) return undefined;
    return () => URL.revokeObjectURL(screenshotUrl);
  }, [screenshotUrl]);

  const submitTarget = async (event) => {
    event.preventDefault();
    setSaving(true);
    setError("");
    try {
      const targetInput = {
        ...form,
        timeout_ms: Number(form.timeout_ms),
        interval_seconds: Number(form.interval_seconds),
        application_id: form.application_id.trim() || null,
        service_name: form.service_name.trim() || null,
        expected_text: form.expected_text.trim() || null,
        expected_selector: form.expected_selector.trim() || null,
        steps: form.steps.map((step) => ({
          ...step,
          selector: step.selector?.trim() || null,
        })),
        authorized: form.authorized,
      };
      if (editingTargetId) {
        await updateBrowserTarget(editingTargetId, targetInput);
        setEditingTargetId("");
      } else {
        await registerBrowserTarget(targetInput);
      }
      setForm(EMPTY_BROWSER_FORM);
      await refresh();
    } catch (requestError) {
      setError(
        browserApiError(requestError, "Unable to add this browser target."),
      );
    } finally {
      setSaving(false);
    }
  };

  const editTarget = (target) => {
    setEditingTargetId(target.target_id);
    setForm({
      name: target.name,
      url: target.url,
      environment: target.environment,
      application_id: target.application_id || "",
      service_name: target.service_name || "",
      timeout_ms: String(target.timeout_ms),
      interval_seconds: String(target.interval_seconds),
      expected_text: target.expected_text || "",
      expected_selector: target.expected_selector || "",
      steps: Array.isArray(target.steps) ? target.steps : [],
      enabled: target.enabled,
      authorized: true,
    });
  };

  const updateStep = (index, updates) => {
    setForm((current) => ({
      ...current,
      steps: current.steps.map((step, stepIndex) =>
        stepIndex === index ? { ...step, ...updates } : step,
      ),
    }));
  };

  const runCheck = async (targetId) => {
    setBusyTargetId(targetId);
    setError("");
    try {
      await queueBrowserCheck(targetId);
      await refresh();
    } catch (requestError) {
      setError(browserApiError(requestError, "Unable to queue a browser check."));
    } finally {
      setBusyTargetId("");
    }
  };

  const removeTarget = async (target) => {
    if (!window.confirm(`Delete ${target.name} and its browser history?`)) {
      return;
    }
    setBusyTargetId(target.target_id);
    setError("");
    try {
      await deleteBrowserTarget(target.target_id);
      if (expandedTargetId === target.target_id) {
        setExpandedTargetId("");
        setHistory([]);
      }
      await refresh();
    } catch (requestError) {
      setError(
        browserApiError(requestError, "Unable to delete this browser target."),
      );
    } finally {
      setBusyTargetId("");
    }
  };

  const openResult = async (resultId) => {
    setSelectedResult(null);
    setScreenshotUrl("");
    setError("");
    try {
      const response = await getBrowserResult(resultId);
      const result = response.data?.result ?? null;
      if (result?.screenshot_available) {
        const screenshotResponse = await getBrowserScreenshot(result.result_id);
        setScreenshotUrl(URL.createObjectURL(screenshotResponse.data));
      }
      setSelectedResult(result);
    } catch (requestError) {
      setError(browserApiError(requestError, "Unable to load this check result."));
    }
  };

  const counts = summary?.status_counts || {};
  const filteredTargets = targets.filter((target) => {
    const query = searchTerm.trim().toLowerCase();
    const matchesText =
      !query ||
      [target.name, target.url, target.environment]
        .some((value) => value.toLowerCase().includes(query));
    return (
      matchesText &&
      (statusFilter === "all" || target.last_status === statusFilter)
    );
  });

  return (
    <section className="panel browser-monitor-panel" aria-labelledby="browser-monitor-heading">
      <div className="panel-heading">
        <div>
          <h3 id="browser-monitor-heading">Browser monitoring</h3>
          <p>Real Chromium checks run in the background, separately from HTTP reachability.</p>
        </div>
        <Globe size={21} />
      </div>

      {error && (
        <div className="monitor-empty-state" role="alert">
          <p className="error-message">{error}</p>
          <button
            type="button"
            className="monitor-secondary-btn"
            onClick={() => {
              setLoading(true);
              void refresh();
            }}
          >
            Retry
          </button>
        </div>
      )}

      <div
        className="browser-summary"
        aria-label="Browser monitoring summary"
        aria-live="polite"
      >
        {[
          ["Targets", summary?.total_targets],
          ["Healthy", counts.healthy],
          ["Warning", counts.warning],
          ["Critical", counts.critical],
          ["Offline", counts.offline],
          ["Pending", counts.pending],
          ["Avg. load", summary?.average_page_load_ms == null
            ? "—"
            : `${summary.average_page_load_ms} ms`],
        ].map(([label, value]) => (
          <div className="browser-summary-card" key={label}>
            <span>{label}</span>
            <strong>{loading ? "…" : value ?? 0}</strong>
          </div>
        ))}
      </div>

      <div className="browser-filters">
        <label>
          Search targets
          <input
            type="search"
            aria-label="Search browser targets"
            placeholder="Name, URL, or environment"
            value={searchTerm}
            onChange={(event) => setSearchTerm(event.target.value)}
          />
        </label>
        <label>
          Status
          <select
            aria-label="Filter browser targets by status"
            value={statusFilter}
            onChange={(event) => setStatusFilter(event.target.value)}
          >
            <option value="all">All statuses</option>
            {["pending", "healthy", "warning", "critical", "offline"].map(
              (status) => (
                <option key={status} value={status}>
                  {statusLabel(status)}
                </option>
              ),
            )}
          </select>
        </label>
      </div>

      <div className="browser-target-list">
        {loading && targets.length === 0 ? (
          <div className="monitor-empty-state" role="status">
            <LoaderCircle size={25} className="monitor-spinner" />
            <span>Loading browser targets...</span>
          </div>
        ) : error && targets.length === 0 ? (
          <div className="monitor-empty-state">
            <AlertTriangle size={28} />
            <strong>Browser target data is unavailable</strong>
          </div>
        ) : targets.length === 0 ? (
          <div className="monitor-empty-state">
            <Globe size={28} />
            <strong>No browser targets yet</strong>
            <span>Add a public HTTP/HTTPS website to inspect real page behavior.</span>
          </div>
        ) : filteredTargets.length === 0 ? (
          <div className="monitor-empty-state">
            <Globe size={28} />
            <strong>No matching targets</strong>
            <span>Adjust the search or status filter.</span>
          </div>
        ) : filteredTargets.map((target) => (
          <article className="browser-target-card" key={target.target_id}>
            <div className="browser-target-main">
              <span className={`monitor-status ${statusClass(target.last_status)}`}>
                <span />
                {statusLabel(target.last_status)}
              </span>
              <strong>{target.name}</strong>
              <span className="monitor-url">{target.url}</span>
              <small>
                Score {target.last_health_score == null ? "—" : `${target.last_health_score}/100`} · HTTP {target.last_http_status ?? "—"} · {target.last_javascript_error_count} JS errors ·{" "}
                {target.last_failed_request_count} failed requests ·{" "}
                {target.last_page_load_ms == null ? "—" : `${target.last_page_load_ms} ms`}
              </small>
              <small>Last checked {formatBrowserTime(target.last_checked_at)}</small>
              {target.check_state === "queued" && (
                <small>Check queued; waiting for a browser worker.</small>
              )}
              {target.check_state === "running" && (
                <small>Browser check is running.</small>
              )}
              {target.check_state === "failed" && (
                <small className="browser-result-error">
                  {target.check_error || "The last browser job failed."}
                </small>
              )}
            </div>
            <div className="monitor-row-actions">
              <button
                type="button"
                className="monitor-secondary-btn"
                onClick={() => editTarget(target)}
              >
                Edit
              </button>
              <button
                type="button"
                className="monitor-secondary-btn"
                onClick={() => toggleHistory(target.target_id)}
              >
                <Clock3 size={15} />
                {expandedTargetId === target.target_id ? "Hide history" : "History"}
              </button>
              <button
                type="button"
                className="monitor-secondary-btn"
                disabled={
                  !target.enabled ||
                  busyTargetId === target.target_id ||
                  target.check_running ||
                  ["queued", "running"].includes(target.check_state)
                }
                onClick={() => runCheck(target.target_id)}
              >
                {busyTargetId === target.target_id ||
                target.check_running ||
                ["queued", "running"].includes(target.check_state)
                  ? <LoaderCircle size={15} className="monitor-spinner" />
                  : <Play size={15} />}
                {target.check_state === "queued"
                  ? "Queued"
                  : target.check_state === "running" || target.check_running
                    ? "Running"
                    : "Run now"}
              </button>
              <button
                type="button"
                className="monitor-icon-btn"
                aria-label={`Delete browser target ${target.name}`}
                disabled={busyTargetId === target.target_id}
                onClick={() => removeTarget(target)}
              >
                <Trash2 size={15} />
              </button>
            </div>
            {expandedTargetId === target.target_id && (
              <div className="browser-history">
                <strong>Recent browser checks</strong>
                {historyLoading ? (
                  <p role="status">Loading check history...</p>
                ) : historyError ? (
                  <div className="monitor-empty-state">
                    <p className="error-message" role="alert">{historyError}</p>
                    <button
                      type="button"
                      className="monitor-secondary-btn"
                      onClick={() =>
                        loadHistory(
                          target.target_id,
                          history.length ? historyPage + 1 : 1,
                          history.length > 0,
                        )
                      }
                    >
                      Retry history
                    </button>
                  </div>
                ) : history.length === 0 ? (
                  <p>No completed browser checks yet.</p>
                ) : history.map((check) => (
                  <button
                    type="button"
                    className="browser-history-item"
                    key={check.result_id}
                    onClick={() => openResult(check.result_id)}
                  >
                    <span className={`monitor-status ${statusClass(check.status)}`}>
                      <span />
                      {statusLabel(check.status)}
                    </span>
                    <span>{formatBrowserTime(check.checked_at)}</span>
                    <span>HTTP {check.http_status ?? "—"}</span>
                    <span>{check.page_load_ms == null ? "—" : `${check.page_load_ms} ms`}</span>
                    {check.screenshot_available && <Camera size={15} aria-label="Screenshot available" />}
                  </button>
                ))}
                {historyHasMore && (
                  <button
                    type="button"
                    className="monitor-secondary-btn"
                    disabled={historyLoading}
                    onClick={() => loadMoreHistory(target.target_id)}
                  >
                    {historyLoading ? "Loading..." : "Load more history"}
                  </button>
                )}
              </div>
            )}
          </article>
        ))}
      </div>

      {targets.some((target) => ["warning", "critical", "offline"].includes(target.last_status)) && (
        <div className="browser-recent-failures">
          <h4>Recent browser failures</h4>
          {targets
            .filter((target) => ["warning", "critical", "offline"].includes(target.last_status))
            .slice(0, 5)
            .map((target) => (
              <button
                type="button"
                key={target.target_id}
                onClick={() => toggleHistory(target.target_id)}
              >
                <span className={`monitor-status ${statusClass(target.last_status)}`}>
                  <span />
                  {statusLabel(target.last_status)}
                </span>
                <strong>{target.name}</strong>
                <span>{formatBrowserTime(target.last_checked_at)}</span>
              </button>
            ))}
        </div>
      )}

      {selectedResult && (
        <section className="browser-result" aria-label="Browser check details">
          <div className="browser-result-heading">
            <h4>Check details · {formatBrowserTime(selectedResult.checked_at)}</h4>
            <button type="button" className="monitor-secondary-btn" onClick={() => setSelectedResult(null)}>
              Close
            </button>
          </div>
          {selectedResult.navigation_error && (
            <p className="browser-result-error"><AlertTriangle size={16} />{selectedResult.navigation_error}</p>
          )}
          {selectedResult.navigation_error_detail && (
            <p className="browser-result-error">{selectedResult.navigation_error_detail}</p>
          )}
          <p>
            Page: {selectedResult.page_title || "Untitled"} · HTTP{" "}
            {selectedResult.http_status ?? "—"} · Page load{" "}
            {selectedResult.page_load_ms ?? "—"} ms · Check{" "}
            {selectedResult.check_duration_ms ?? "—"} ms
          </p>
          {selectedResult.failure_reason && (
            <p className="browser-result-error">
              Failure reason: {selectedResult.failure_reason}
            </p>
          )}
          <p className="browser-result-url">
            Final URL: {selectedResult.final_url || "Not available"}
          </p>
          {selectedResult.javascript_errors.length > 0 && (
            <div><strong>JavaScript runtime errors</strong><ul>{selectedResult.javascript_errors.map((item, index) => <li key={index}>{item}</li>)}</ul></div>
          )}
          {selectedResult.console_errors.length > 0 && (
            <div><strong>Console errors</strong><ul>{selectedResult.console_errors.map((item, index) => <li key={index}>{item}</li>)}</ul></div>
          )}
          {selectedResult.failed_requests.length > 0 && (
            <div><strong>Failed requests</strong><ul>{selectedResult.failed_requests.map((item, index) => <li key={index}>{item.method} {item.url} · {item.status ?? item.failure_reason}</li>)}</ul></div>
          )}
          {selectedResult.failed_assertions.length > 0 && (
            <div><strong>Failed checks</strong><ul>{selectedResult.failed_assertions.map((item, index) => <li key={index}>{item.kind}: {item.value}</li>)}</ul></div>
          )}
          {!selectedResult.javascript_errors.length &&
            !selectedResult.console_errors.length &&
            !selectedResult.failed_requests.length &&
            !selectedResult.failed_assertions.length &&
            !selectedResult.navigation_error && (
              <p>No browser errors or failed assertions were recorded.</p>
            )}
          {selectedResult.incident_intelligence && (
            <section
              className="browser-intelligence"
              aria-label="Incident intelligence"
            >
              <h5>Correlated log evidence and root-cause hypothesis</h5>
              {selectedResult.incident_intelligence.status === "not_applicable" ? (
                <p>Correlation is not applicable to a healthy browser check.</p>
              ) : selectedResult.incident_intelligence.status === "correlation_unavailable" ? (
                <p>
                  Incident correlation failed
                  {selectedResult.incident_intelligence.reason
                    ? ` (${selectedResult.incident_intelligence.reason})`
                    : ""}.
                </p>
              ) : selectedResult.incident_intelligence.status === "not_configured" ? (
                <p>Configure an application ID and service name to correlate logs.</p>
              ) : selectedResult.incident_intelligence.status === "hypothesis_available" ? (
                <>
                  <strong>
                    {selectedResult.incident_intelligence.root_cause_hypothesis?.root_cause || "No specific pattern found"}
                    {" — hypothesis, not a confirmed cause"}
                  </strong>
                  <p>{selectedResult.incident_intelligence.explanation?.summary}</p>
                  <small>
                    Matched: {selectedResult.incident_intelligence.matched_dimensions.join(", ")}
                  </small>
                </>
              ) : (
                <p>
                  {selectedResult.incident_intelligence.status === "insufficient_evidence"
                    ? `Not enough matching logs for a hypothesis (${selectedResult.incident_intelligence.correlated_log_count || 0} correlated).`
                    : `Correlation unavailable (${selectedResult.incident_intelligence.status}).`}
                </p>
              )}
              {selectedResult.incident_intelligence.correlated_logs?.length > 0 && (
                <ul className="browser-correlated-logs">
                  {selectedResult.incident_intelligence.correlated_logs.map((item, index) => (
                    <li key={`${item.timestamp}-${index}`}>
                      <time dateTime={item.timestamp}>
                        {formatBrowserTime(item.timestamp)}
                      </time>
                      {" · "}{item.severity} {item.service}: {item.message}
                      {item.url_match && <span className="browser-url-match">URL match</span>}
                    </li>
                  ))}
                </ul>
              )}
            </section>
          )}
          {selectedResult.screenshot_available && (
            screenshotUrl
              ? <img className="browser-screenshot" src={screenshotUrl} alt={`Browser screenshot for ${selectedResult.checked_at}`} />
              : <p role="status">Loading private screenshot...</p>
          )}
        </section>
      )}

      <form className="monitor-form browser-target-form" onSubmit={submitTarget}>
        <h4>{editingTargetId ? "Update browser target" : "Add a browser target"}</h4>
        <label>
          Website name
          <input required maxLength={100} value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} />
        </label>
        <label>
          Public website URL
          <input required type="url" maxLength={2048} placeholder="https://example.com/" value={form.url} onChange={(event) => setForm({ ...form, url: event.target.value })} />
        </label>
        <label>
          Environment
          <input required maxLength={50} value={form.environment} onChange={(event) => setForm({ ...form, environment: event.target.value })} />
        </label>
        <label>
          Application ID (optional log correlation)
          <input
            maxLength={64}
            pattern="[A-Za-z0-9][A-Za-z0-9_-]{0,63}"
            required={Boolean(form.service_name)}
            value={form.application_id}
            onChange={(event) => setForm({ ...form, application_id: event.target.value })}
          />
        </label>
        <label>
          Service name (required with application ID)
          <input
            maxLength={128}
            pattern="[A-Za-z0-9][A-Za-z0-9_.-]{0,127}"
            required={Boolean(form.application_id)}
            value={form.service_name}
            onChange={(event) => setForm({ ...form, service_name: event.target.value })}
          />
        </label>
        <label>
          Navigation timeout
          <select value={form.timeout_ms} onChange={(event) => setForm({ ...form, timeout_ms: event.target.value })}>
            <option value="5000">5 seconds</option>
            <option value="10000">10 seconds</option>
            <option value="20000">20 seconds</option>
            <option value="30000">30 seconds</option>
          </select>
        </label>
        <label>
          Check interval
          <select value={form.interval_seconds} onChange={(event) => setForm({ ...form, interval_seconds: event.target.value })}>
            <option value="60">Every minute</option>
            <option value="300">Every 5 minutes</option>
            <option value="900">Every 15 minutes</option>
            <option value="3600">Every hour</option>
          </select>
        </label>
        <label>
          Expected visible text (optional)
          <input maxLength={500} value={form.expected_text} onChange={(event) => setForm({ ...form, expected_text: event.target.value })} />
        </label>
        <label>
          Expected visible CSS selector (optional)
          <input maxLength={200} placeholder="#main-content" value={form.expected_selector} onChange={(event) => setForm({ ...form, expected_selector: event.target.value })} />
        </label>
        <fieldset className="browser-steps">
          <legend>Interaction steps (up to 20)</legend>
          {form.steps.map((step, index) => (
            <div className="browser-step" key={`${index}-${step.action}`}>
              <label>
                Step {index + 1}
                <select
                  value={step.action}
                  onChange={(event) =>
                    updateStep(index, {
                      action: event.target.value,
                      selector: "",
                      value: "",
                    })
                  }
                >
                  {BROWSER_STEP_ACTIONS.map(([value, label]) => (
                    <option key={value} value={value}>{label}</option>
                  ))}
                </select>
              </label>
              {["click", "fill", "assert_visible"].includes(step.action) && (
                <label>
                  CSS selector
                  <input
                    required
                    maxLength={200}
                    value={step.selector || ""}
                    placeholder="#submit"
                    onChange={(event) =>
                      updateStep(index, { selector: event.target.value })
                    }
                  />
                </label>
              )}
              {["fill", "navigate", "assert_text", "assert_url"].includes(step.action) && (
                <label>
                  {step.action === "fill" ? "Form value (never use secrets)" :
                    step.action === "navigate" ? "Same-origin path" :
                      step.action === "assert_url" ? "Expected path" : "Expected text"}
                  <input
                    required={step.action !== "fill"}
                    maxLength={step.action === "fill" ? 500 : 2048}
                    autoComplete="off"
                    value={step.value || ""}
                    placeholder={
                      step.action === "navigate" || step.action === "assert_url"
                        ? "/checkout"
                        : step.action === "fill"
                          ? "Non-sensitive test value"
                          : "Ready"
                    }
                    onChange={(event) =>
                      updateStep(index, { value: event.target.value })
                    }
                  />
                </label>
              )}
              <button
                type="button"
                className="monitor-icon-btn"
                aria-label={`Remove step ${index + 1}`}
                onClick={() =>
                  setForm((current) => ({
                    ...current,
                    steps: current.steps.filter((_, stepIndex) => stepIndex !== index),
                  }))
                }
              >
                <Trash2 size={15} />
              </button>
            </div>
          ))}
          <button
            type="button"
            className="monitor-secondary-btn"
            disabled={form.steps.length >= 20}
            onClick={() =>
              setForm((current) => ({
                ...current,
                steps: [...current.steps, { action: "click", selector: "" }],
              }))
            }
          >
            <Plus size={15} />
            Add step
          </button>
          <small>
            Steps use CSS selectors and fixed browser actions only. Password
            fields are blocked; fill values are saved with this target, so use
            non-sensitive test data only.
          </small>
        </fieldset>
        <label className="monitor-consent">
          <input type="checkbox" checked={form.enabled} onChange={(event) => setForm({ ...form, enabled: event.target.checked })} />
          Enable scheduled browser checks
        </label>
        <label className="monitor-consent">
          <input required type="checkbox" checked={form.authorized} onChange={(event) => setForm({ ...form, authorized: event.target.checked })} />
          I own or am authorized to monitor this website
        </label>
        <button className="primary-btn" type="submit" disabled={saving}>
          {saving ? <LoaderCircle size={17} className="monitor-spinner" /> : <Plus size={17} />}
          {saving ? "Saving target..." : editingTargetId ? "Save changes" : "Add browser target"}
        </button>
        {editingTargetId && (
          <button
            type="button"
            className="monitor-secondary-btn"
            onClick={() => {
              setEditingTargetId("");
              setForm(EMPTY_BROWSER_FORM);
            }}
          >
            Cancel edit
          </button>
        )}
      </form>
      <p className="monitor-safety-note">
        Chromium checks are queued and limited to two concurrent sessions. Only public HTTP/HTTPS destinations are allowed. Browser errors are evidence, not confirmed root causes.
      </p>
    </section>
  );
}
