import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles/tokens.css";
import "./styles/app.css";
import "./styles/v06.css";
import { App } from "./App";
import { UxProvider } from "./context/UxContext";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <UxProvider>
      <App />
    </UxProvider>
  </StrictMode>
);
