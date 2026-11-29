import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { ArsApiClient, loadBffSession } from "../api/client";
import App from "./App";
import { applicationId } from "./delivery";
import type { AppServices } from "./services";

document.documentElement.dataset.arsApp = applicationId;
document.body.classList.add("ars-standalone-body");

const services: AppServices = {
  loadSession: () => loadBffSession(),
  createApi: (caller) => new ArsApiClient(caller),
};

const container = document.getElementById("root");
if (!container) {
  throw new Error("Missing application root");
}

createRoot(container).render(
  <StrictMode>
    <App services={services} />
  </StrictMode>,
);
