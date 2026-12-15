import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles.css";
import { App } from "./App";
import { AppProvider } from "./state/app";
import { createBackend } from "./lib/backend";

// Show start-up failures instead of an empty window.
function showFatal(message: string) {
  const root = document.getElementById("root");
  if (!root || root.childElementCount > 0) return;
  const box = document.createElement("pre");
  box.setAttribute("role", "alert");
  box.style.cssText = "margin:24px;padding:12px;white-space:pre-wrap;color:#f0727a;font:13px monospace";
  box.textContent = `TermQuorum could not start its window.\n\n${message}`;
  root.appendChild(box);
}
window.addEventListener("error", (e) => showFatal(String(e.error?.stack ?? e.message)));
window.addEventListener("unhandledrejection", (e) => showFatal(String(e.reason?.stack ?? e.reason)));

createBackend().then((backend) => {
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <AppProvider backend={backend}>
        <App />
      </AppProvider>
    </StrictMode>,
  );
});
