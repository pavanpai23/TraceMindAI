import { createContext, useContext } from "react";

export const OperatorAuthContext = createContext(null);

export function useOperatorAuth() {
  const context = useContext(OperatorAuthContext);
  if (!context) {
    throw new Error("useOperatorAuth must be used within OperatorAuthProvider.");
  }
  return context;
}
