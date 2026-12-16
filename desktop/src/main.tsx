import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import { applyTheme, loadTheme } from "./settings";

async function main() {
  // Dev-only scripted backend for checking the UI in a browser (see demo.ts).
  if (import.meta.env.DEV && new URLSearchParams(location.search).has("demo")) {
    await import("./demo");
  }
  applyTheme(loadTheme());
  ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
    <React.StrictMode>
      <App />
    </React.StrictMode>,
  );
}

void main();
