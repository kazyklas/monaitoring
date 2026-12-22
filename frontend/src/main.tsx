import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Route, Routes } from "react-router";
import "./index.css";
import { Layout } from "./components/layout";
import { DigestPage } from "./pages/digest";
import { ImagesPage } from "./pages/images";
import { IncidentPage } from "./pages/incident";
import { IncidentsPage } from "./pages/incidents";
import { OverviewPage } from "./pages/overview";
import { ServicePage } from "./pages/service";
import { SettingsPage } from "./pages/settings";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <BrowserRouter>
      <Routes>
        <Route element={<Layout />}>
          <Route index element={<OverviewPage />} />
          <Route path="incidents" element={<IncidentsPage />} />
          <Route path="incidents/:id" element={<IncidentPage />} />
          <Route path="services/*" element={<ServicePage />} />
          <Route path="digest" element={<DigestPage />} />
          <Route path="images" element={<ImagesPage />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="*" element={<p className="p-6 text-fg-2">Not found.</p>} />
        </Route>
      </Routes>
    </BrowserRouter>
  </StrictMode>,
);
