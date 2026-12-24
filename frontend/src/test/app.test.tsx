import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { axiosError, renderWithProviders, user } from "./utils";

const get = vi.fn();
const post = vi.fn();
const patch = vi.fn();
const del = vi.fn();

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return {
    ...actual,
    api: { get: (...a: unknown[]) => get(...a), post: (...a: unknown[]) => post(...a), patch: (...a: unknown[]) => patch(...a), delete: (...a: unknown[]) => del(...a) },
    getToken: () => sessionStorage.getItem("ct.token"),
    setToken: (t: string | null) => (t ? sessionStorage.setItem("ct.token", t) : sessionStorage.removeItem("ct.token")),
  };
});
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() }, Toaster: () => null }));

// recharts' ResponsiveContainer needs a measurable box in jsdom
vi.mock("recharts", async (orig) => {
  const actual = await orig<typeof import("recharts")>();
  return { ...actual, ResponsiveContainer: ({ children }: { children: React.ReactNode }) => <div style={{ width: 800, height: 300 }}>{children}</div> };
});

import { toast } from "sonner";
import { LoginPage, RegisterPage } from "@/pages/Auth";
import DashboardPage from "@/pages/Dashboard";
import EventsPage, { CreateInvestigationDialog } from "@/pages/Events";
import IngestionPage from "@/pages/Ingestion";
import { Badge, ErrorState, SeverityBadge } from "@/components/ui/primitives";
import { Button } from "@/components/ui/button";
import { errorMessage } from "@/lib/api";
import { render } from "@testing-library/react";

function signedIn() {
  sessionStorage.setItem("ct.token", "tok");
}

beforeEach(() => {
  vi.clearAllMocks();
  sessionStorage.clear();
  localStorage.clear();
  get.mockImplementation((url: string) => {
    if (url === "/auth/me") return Promise.resolve({ data: user });
    return Promise.resolve({ data: [] });
  });
});

describe("UI primitives", () => {
  it("renders severity badges and buttons", () => {
    render(<><SeverityBadge severity="critical" /><Badge tone="benign">benign</Badge><Button loading>Save</Button></>);
    expect(screen.getByText("critical")).toBeInTheDocument();
    expect(screen.getByText("benign")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /save/i })).toBeDisabled();
  });

  it("error state offers retry", async () => {
    const retry = vi.fn();
    render(<ErrorState message="boom" onRetry={retry} />);
    expect(screen.getByRole("alert")).toHaveTextContent("boom");
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(retry).toHaveBeenCalled();
  });
});

describe("API error handling", () => {
  it("formats validation, detail, rate-limit and network errors", () => {
    expect(errorMessage(axiosError(422, { errors: [{ loc: ["body", "email"], msg: "invalid" }] }))).toBe("email: invalid");
    expect(errorMessage(axiosError(409, { detail: "exists" }))).toBe("exists");
    expect(errorMessage(axiosError(429, {}))).toMatch(/Too many requests/);
    expect(errorMessage(Object.assign(new Error("x"), { isAxiosError: true, config: {} }))).toMatch(/Cannot reach/);
  });
});

describe("Login", () => {
  it("signs in and redirects", async () => {
    post.mockResolvedValueOnce({ data: { access_token: "abc", user } });
    renderWithProviders(<LoginPage />, { route: "/login-form", path: "/login-form" });
    await userEvent.type(screen.getByLabelText("E-mail"), "analyst@example.org");
    await userEvent.type(screen.getByLabelText("Password"), "Secret12345A");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(screen.getByText("HOME PAGE")).toBeInTheDocument());
    expect(post).toHaveBeenCalledWith("/auth/login", { email: "analyst@example.org", password: "Secret12345A" });
    expect(sessionStorage.getItem("ct.token")).toBe("abc");
  });

  it("shows the server error on failure", async () => {
    post.mockRejectedValueOnce(axiosError(401, { detail: "Invalid e-mail or password" }));
    renderWithProviders(<LoginPage />, { route: "/login-form", path: "/login-form" });
    await userEvent.type(screen.getByLabelText("E-mail"), "x@example.org");
    await userEvent.type(screen.getByLabelText("Password"), "wrong");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Invalid e-mail or password");
    expect(sessionStorage.getItem("ct.token")).toBeNull();
  });
});

describe("Registration", () => {
  it("validates password strength and confirmation client-side", async () => {
    renderWithProviders(<RegisterPage />, { route: "/register", path: "/register" });
    await userEvent.type(screen.getByLabelText("E-mail"), "new@example.org");
    await userEvent.type(screen.getByLabelText("Password"), "weakpass");
    await userEvent.type(screen.getByLabelText("Confirm password"), "weakpass");
    await userEvent.click(screen.getByRole("button", { name: "Create account" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/10\+ characters/);
    expect(post).not.toHaveBeenCalled();
  });

  it("registers then logs in", async () => {
    post.mockResolvedValueOnce({ data: user }).mockResolvedValueOnce({ data: { access_token: "t1", user } });
    renderWithProviders(<RegisterPage />, { route: "/register", path: "/register" });
    await userEvent.type(screen.getByLabelText("Full name"), "New Person");
    await userEvent.type(screen.getByLabelText("E-mail"), "new@example.org");
    await userEvent.type(screen.getByLabelText("Password"), "Str0ngPassw0rd");
    await userEvent.type(screen.getByLabelText("Confirm password"), "Str0ngPassw0rd");
    await userEvent.click(screen.getByRole("button", { name: "Create account" }));
    await waitFor(() => expect(screen.getByText("HOME PAGE")).toBeInTheDocument());
    expect(post.mock.calls[0]).toEqual(["/auth/register", { email: "new@example.org", password: "Str0ngPassw0rd", full_name: "New Person" }]);
  });
});

const SUMMARY = {
  totals: { events: 1406, anomalies: 71, critical_alerts: 4, active_investigations: 2, critical_incidents: 1, evidence_correlations: 380, datasets: 3 },
  model: { id: 1, name: "isolation-forest", version: "v1" },
  risk_distribution: { critical: 4, high: 40, medium: 27 }, event_types: { login_failure: 50, login_success: 200 },
  severity_distribution: { high: 12, info: 1300 }, trend: [{ hour: "2026-11-03 01:00", events: 40, anomalies: 30 }],
  suspicious_ips: [{ ip: "203.0.113.45", count: 30, max_score: 0.97 }], correlation_levels: { mechanistic: 10, associational: 5, temporal_only: 90 },
  confidence_distribution: Array.from({ length: 10 }, (_, i) => ({ bin: `${i}`, count: i })), threat_distribution: { multi_stage_intrusion: 1 },
  recent_investigations: [{ id: 7, title: "VPN case", status: "in_progress", priority: "high", n_events: 40, updated_at: "2026-11-03T00:00:00Z",
    top_hypothesis: { title: "Multi-stage intrusion", confidence: 0.97, is_benign: false } }],
};

describe("Dashboard", () => {
  it("renders KPIs and recent investigations from the API", async () => {
    signedIn();
    get.mockImplementation((url: string) => Promise.resolve({ data: url === "/auth/me" ? user : SUMMARY }));
    renderWithProviders(<DashboardPage />);
    expect(await screen.findByText("1,406")).toBeInTheDocument();
    expect(screen.getByText("Detected anomalies")).toBeInTheDocument();
    expect(screen.getByText("203.0.113.45")).toBeInTheDocument();
    expect(screen.getByText("VPN case")).toBeInTheDocument();
    expect(get).toHaveBeenCalledWith("/dashboard/summary");
  });

  it("shows an error state when the API fails", async () => {
    signedIn();
    get.mockImplementation((url: string) => (url === "/auth/me" ? Promise.resolve({ data: user }) : Promise.reject(axiosError(500, { detail: "Internal server error" }))));
    renderWithProviders(<DashboardPage />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Internal server error");
  });
});

describe("Event upload", () => {
  it("uploads a file and shows the ingestion report", async () => {
    signedIn();
    const report = { accepted: 10, rejected: 1, duplicates: 2, warnings: 0, errors: ["row 3: no entity"], timestamp_quality: { exact: 10 }, event_types: { login_failure: 10 } };
    post.mockResolvedValueOnce({ data: { dataset: { id: 9, name: "vpn logs", status: "processing" }, job_id: 5 } });
    get.mockImplementation((url: string) => {
      if (url === "/auth/me") return Promise.resolve({ data: user });
      if (url === "/datasets/jobs/5") return Promise.resolve({ data: { status: "completed", error: null, progress: null, report, dataset: { id: 9 } } });
      return Promise.resolve({ data: [] });
    });
    renderWithProviders(<IngestionPage />);
    await screen.findByText("Upload security events");
    const file = new File(["timestamp,event_type,user\n"], "vpn.csv", { type: "text/csv" });
    await userEvent.upload(screen.getByTestId("file-input"), file);
    expect(screen.getByLabelText("Dataset name")).toHaveValue("vpn");
    await userEvent.click(screen.getByRole("button", { name: /Upload & ingest/ }));
    const shown = await screen.findByTestId("ingest-report", {}, { timeout: 3000 });
    expect(within(shown).getByText("row 3: no entity")).toBeInTheDocument();
    const [url, body] = post.mock.calls[0];
    expect(url).toBe("/datasets/upload");
    expect((body as FormData).get("file")).toBeInstanceOf(File);
    expect((body as FormData).get("background")).toBe("true");
    expect(get).toHaveBeenCalledWith("/datasets/jobs/5");
    expect(toast.success).toHaveBeenCalled();
  });

  it("rejects unsupported file types before uploading", async () => {
    signedIn();
    renderWithProviders(<IngestionPage />);
    await screen.findByText("Upload security events");
    fireEvent.change(screen.getByTestId("file-input"), { target: { files: [new File(["MZ"], "evil.exe")] } });
    expect(toast.error).toHaveBeenCalledWith(expect.stringMatching(/Only \.csv/));
    expect(post).not.toHaveBeenCalled();
  });
});

describe("Event filtering", () => {
  it("passes filters and sorting to the API", async () => {
    signedIn();
    get.mockImplementation((url: string) => {
      if (url === "/auth/me") return Promise.resolve({ data: user });
      if (url.startsWith("/events?")) return Promise.resolve({ data: { items: [{ id: 1, event_type: "login_failure", severity: "low", source: "auth", user: "bob", timestamp: "2026-11-03T01:00:00Z", timestamp_quality: "exact", is_duplicate: false, anomaly_score: 0.9, is_anomaly: true }], total: 1, page: 1, page_size: 50 } });
      if (url.startsWith("/events/facets")) return Promise.resolve({ data: { event_type: { login_failure: 1 }, source: { auth: 1 } } });
      return Promise.resolve({ data: [] });
    });
    renderWithProviders(<EventsPage />, { route: "/events?ip=203.0.113.45" });
    expect(await screen.findByTestId("event-row")).toBeInTheDocument();
    expect(get.mock.calls.some(([u]) => String(u).includes("ip=203.0.113.45"))).toBe(true);
    await userEvent.selectOptions(screen.getByLabelText("Severity"), "high");
    await waitFor(() => expect(get.mock.calls.some(([u]) => String(u).includes("severity=high"))).toBe(true));
    await userEvent.click(screen.getByRole("button", { name: /^User/ }));
    await waitFor(() => expect(get.mock.calls.some(([u]) => String(u).includes("sort=user"))).toBe(true));
  });
});

describe("Investigation creation", () => {
  it("creates an investigation with the selected events", async () => {
    signedIn();
    post.mockResolvedValueOnce({ data: { id: 42, title: "Case" } });
    renderWithProviders(<CreateInvestigationDialog open onOpenChange={() => {}} eventIds={[5, 6]} />);
    const create = await screen.findByRole("button", { name: "Create investigation" });
    expect(create).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Title"), "Suspicious VPN");
    await userEvent.selectOptions(screen.getByLabelText("Priority"), "high");
    await userEvent.click(create);
    await waitFor(() => expect(post).toHaveBeenCalledWith("/investigations", { title: "Suspicious VPN", description: "", priority: "high", event_ids: [5, 6] }));
    expect(localStorage.getItem("ct.currentInvestigation")).toBe("42");
    expect(await screen.findByText("WORKSPACE PAGE")).toBeInTheDocument();
  });
});
