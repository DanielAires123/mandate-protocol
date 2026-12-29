import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles/wallet.css";
import { App } from "./App";

if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("./sw.js").catch(() => {
      // Service worker registration may fail on non-HTTPS origins; app continues cleanly.
    });
  });
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>
);
