import { lazy, Suspense } from "react";
import { Route, Routes } from "react-router-dom";
import { AppShell } from "./components/layout/AppShell";
import { ProtectedRoute } from "./components/layout/guards";
import { EmptyState, Spinner } from "./components/ui/primitives";
import { LoginPage, RegisterPage } from "./pages/Auth";
import DashboardPage from "./pages/Dashboard";

const IngestionPage = lazy(() => import("./pages/Ingestion"));
const EventsPage = lazy(() => import("./pages/Events"));
const AnomaliesPage = lazy(() => import("./pages/Anomalies"));
const KnowledgePage = lazy(() => import("./pages/Knowledge"));
const InvestigationsPage = lazy(() => import("./pages/Investigations"));
const WorkspacePage = lazy(() => import("./pages/Workspace"));
const GraphPage = lazy(() => import("./pages/EvidenceGraph"));
const HypothesesPage = lazy(() => import("./pages/Hypotheses"));
const CounterfactualPage = lazy(() => import("./pages/Counterfactual"));
const TimelinePage = lazy(() => import("./pages/Timeline"));
const AssistantPage = lazy(() => import("./pages/Assistant"));
const ReportsPage = lazy(() => import("./pages/Reports"));
const AdminPage = lazy(() => import("./pages/Admin"));
const ProfilePage = lazy(() => import("./pages/Profile"));

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />
      <Route element={<ProtectedRoute><AppShell /></ProtectedRoute>}>
        <Route index element={<DashboardPage />} />
        <Route path="ingestion" element={<Lazy><IngestionPage /></Lazy>} />
        <Route path="events" element={<Lazy><EventsPage /></Lazy>} />
        <Route path="anomalies" element={<Lazy><AnomaliesPage /></Lazy>} />
        <Route path="knowledge" element={<Lazy><KnowledgePage /></Lazy>} />
        <Route path="investigations" element={<Lazy><InvestigationsPage /></Lazy>} />
        <Route path="investigations/:id" element={<Lazy><WorkspacePage /></Lazy>} />
        <Route path="investigations/:id/graph" element={<Lazy><GraphPage /></Lazy>} />
        <Route path="investigations/:id/hypotheses" element={<Lazy><HypothesesPage /></Lazy>} />
        <Route path="investigations/:id/counterfactual" element={<Lazy><CounterfactualPage /></Lazy>} />
        <Route path="investigations/:id/timeline" element={<Lazy><TimelinePage /></Lazy>} />
        <Route path="assistant" element={<Lazy><AssistantPage /></Lazy>} />
        <Route path="reports" element={<Lazy><ReportsPage /></Lazy>} />
        <Route path="admin" element={<ProtectedRoute role="admin"><Lazy><AdminPage /></Lazy></ProtectedRoute>} />
        <Route path="profile" element={<Lazy><ProfilePage /></Lazy>} />
        <Route path="*" element={<EmptyState title="Page not found" description="The page you requested does not exist." />} />
      </Route>
    </Routes>
  );
}

function Lazy({ children }: { children: React.ReactNode }) {
  return <Suspense fallback={<Spinner />}>{children}</Suspense>;
}
