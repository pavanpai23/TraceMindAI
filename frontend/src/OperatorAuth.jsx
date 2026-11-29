import {
  useCallback,
  useEffect,
  useMemo,
  useState,
} from "react";
import {
  getOperatorSession,
  loginOperator,
  logoutOperator,
  OperatorApiError,
} from "./services/operatorApi";
import { setCsrfToken } from "./services/apiClient";
import { OperatorAuthContext } from "./operatorAuthContext";

export function OperatorAuthProvider({ children }) {
  const [status, setStatus] = useState("checking");
  const [operator, setOperator] = useState(null);
  const [error, setError] = useState("");

  const refreshSession = useCallback(async () => {
    setStatus("checking");
    setError("");
    try {
      const session = await getOperatorSession();
      setOperator(session.operator);
      setStatus("authenticated");
    } catch (requestError) {
      setOperator(null);
      if (requestError instanceof OperatorApiError && requestError.status === 401) {
        setStatus("anonymous");
      } else {
        setStatus("unavailable");
        setError(requestError.message);
      }
    }
  }, []);

  const login = useCallback(async (username, password) => {
    setError("");
    try {
      const session = await loginOperator(username, password);
      setOperator(session.operator);
      setStatus("authenticated");
    } catch (requestError) {
      setOperator(null);
      setStatus("anonymous");
      setError(requestError.message);
      throw requestError;
    }
  }, []);

  const logout = useCallback(async () => {
    let failed = false;
    try {
      await logoutOperator();
      setError("");
    } catch (requestError) {
      failed = true;
      setError(requestError.message);
    } finally {
      setCsrfToken("");
      setOperator(null);
      setStatus(failed ? "unavailable" : "anonymous");
    }
  }, []);

  useEffect(() => {
    let active = true;
    getOperatorSession()
      .then((session) => {
        if (active) {
          setOperator(session.operator);
          setStatus("authenticated");
        }
      })
      .catch((requestError) => {
        if (!active) return;
        setOperator(null);
        if (
          requestError instanceof OperatorApiError &&
          requestError.status === 401
        ) {
          setStatus("anonymous");
        } else {
          setStatus("unavailable");
          setError(requestError.message);
        }
      });
    const expireSession = () => {
      setCsrfToken("");
      setOperator(null);
      setStatus("anonymous");
      setError("Your operator session expired. Sign in again.");
    };
    window.addEventListener("operator-session-expired", expireSession);
    return () => {
      active = false;
      window.removeEventListener("operator-session-expired", expireSession);
    };
  }, []);

  const value = useMemo(
    () => ({ status, operator, error, login, logout, refreshSession }),
    [status, operator, error, login, logout, refreshSession],
  );
  return (
    <OperatorAuthContext.Provider value={value}>
      {children}
    </OperatorAuthContext.Provider>
  );
}
