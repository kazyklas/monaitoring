import type { RouteObject } from "react-router";
import { NotFound, RouteError } from "./components/errors";
import { Layout } from "./components/layout";
import { ChecksPage } from "./pages/checks";
import { DigestPage } from "./pages/digest";
import { ImagesPage } from "./pages/images";
import { IncidentPage } from "./pages/incident";
import { IncidentsPage } from "./pages/incidents";
import { OverviewPage } from "./pages/overview";
import { ServicePage } from "./pages/service";
import { SettingsPage } from "./pages/settings";

export const routes: RouteObject[] = [
  {
    element: <Layout />,
    errorElement: <RouteError />,
    children: [
      { index: true, element: <OverviewPage /> },
      { path: "incidents", element: <IncidentsPage /> },
      { path: "incidents/:id", element: <IncidentPage /> },
      { path: "services/*", element: <ServicePage /> },
      { path: "checks", element: <ChecksPage /> },
      { path: "digest", element: <DigestPage /> },
      { path: "images", element: <ImagesPage /> },
      { path: "settings", element: <SettingsPage /> },
      { path: "*", element: <NotFound title="Page not found" /> },
    ],
  },
];
