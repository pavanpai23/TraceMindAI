import { useState } from "react";
import {
  Activity,
  ArrowLeft,
  LoaderCircle,
  LockKeyhole,
  ShieldCheck,
} from "lucide-react";
import { useOperatorAuth } from "./operatorAuthContext";
import "./OperatorLogin.css";

export default function OperatorLogin({ activeTab, onNavigate }) {
  const { status, error, login, refreshSession } = useOperatorAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const protectedFeature = {
    "Analysis History": "analysis history",
    "Website Monitoring": "website monitoring",
    "Agent Analysis": "agent analysis",
    "Agent Management": "agent management",
  }[activeTab] || "protected features";

  const submit = async (event) => {
    event.preventDefault();
    setSubmitting(true);
    try {
      await login(username, password);
      setPassword("");
    } catch {
      setPassword("");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <main className="operator-login-page">
      <section className="operator-login-card">
        <div className="operator-login-brand">
          <Activity size={25} />
          <span>TraceMind AI</span>
        </div>
        <button
          type="button"
          className="operator-login-back"
          onClick={() => onNavigate("Overview")}
        >
          <ArrowLeft size={15} />
          Back to dashboard
        </button>
        <div className="operator-login-icon">
          <LockKeyhole size={23} />
        </div>
        <h1>Operator sign in</h1>
        <p className="operator-login-description">
          Authenticate to view protected {protectedFeature} information.
        </p>
        {error && <p className="operator-login-error" role="alert">{error}</p>}
        {status === "unavailable" ? (
          <button
            type="button"
            className="operator-login-submit"
            onClick={refreshSession}
          >
            Check service again
          </button>
        ) : (
          <form onSubmit={submit}>
            <label>
              Username
              <input
                autoComplete="username"
                required
                maxLength={100}
                value={username}
                onChange={(event) => setUsername(event.target.value)}
              />
            </label>
            <label>
              Password
              <input
                autoComplete="current-password"
                required
                type="password"
                maxLength={1024}
                value={password}
                onChange={(event) => setPassword(event.target.value)}
              />
            </label>
            <button
              type="submit"
              className="operator-login-submit"
              disabled={submitting || status === "checking"}
            >
              {submitting || status === "checking" ? (
                <LoaderCircle size={17} className="operator-login-spinner" />
              ) : (
                <ShieldCheck size={17} />
              )}
              {submitting ? "Signing in..." : "Sign in"}
            </button>
          </form>
        )}
        <p className="operator-login-footnote">
          <ShieldCheck size={15} />
          Session credentials are handled by the backend and are not saved in
          browser storage.
        </p>
      </section>
    </main>
  );
}
