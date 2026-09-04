/**
 * Entry point: mount React into the single div in index.html.
 *
 * The ErrorBoundary wraps App rather than living inside it, so it still
 * catches a throw from App's own top level - a boundary cannot catch its own
 * children's errors if it IS one of them. See C7.2 for why this app needs one.
 */
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App.tsx";
import ErrorBoundary from "./client/07-screens/ErrorBoundary.tsx";
import "./index.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </StrictMode>,
);
