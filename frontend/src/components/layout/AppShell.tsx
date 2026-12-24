import {
  Activity, BookOpen, Bot, ChevronsLeft, ChevronsRight, Clock3, Database, FileText, FlaskConical, FolderSearch,
  GitBranch, LayoutDashboard, LogOut, Network, Radar, Shield, Table2, UserRound,
} from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { useAuth } from "@/lib/auth";
import { useApi, useCurrentInvestigation } from "@/lib/hooks";
import type { Investigation } from "@/lib/types";
import { cn } from "@/lib/utils";
import { Badge } from "../ui/primitives";
import { ErrorBoundary } from "./ErrorBoundary";

interface Item { to: string; label: string; icon: ReactNode; inv?: boolean; admin?: boolean }

const NAV: { group: string; items: Item[] }[] = [
  { group: "Overview", items: [{ to: "/", label: "Executive Dashboard", icon: <LayoutDashboard /> }] },
  {
    group: "Data", items: [
      { to: "/ingestion", label: "Data Ingestion", icon: <Database /> },
      { to: "/events", label: "Event Explorer", icon: <Table2 /> },
      { to: "/anomalies", label: "Anomaly Detection", icon: <Radar /> },
      { to: "/knowledge", label: "Knowledge Base", icon: <BookOpen /> },
    ],
  },
  {
    group: "Investigate", items: [
      { to: "/investigations", label: "Investigations", icon: <FolderSearch /> },
      { to: "graph", label: "Evidence Graph", icon: <Network />, inv: true },
      { to: "hypotheses", label: "Hypothesis Explorer", icon: <GitBranch />, inv: true },
      { to: "counterfactual", label: "Counterfactual Lab", icon: <FlaskConical />, inv: true },
      { to: "timeline", label: "Incident Timeline", icon: <Clock3 />, inv: true },
      { to: "/assistant", label: "RAG Assistant", icon: <Bot /> },
    ],
  },
  {
    group: "Output", items: [
      { to: "/reports", label: "Reports", icon: <FileText /> },
      { to: "/admin", label: "Administration", icon: <Shield />, admin: true },
    ],
  },
];

export function AppShell() {
  const { user, logout, can } = useAuth();
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem("ct.sidebar") === "1");
  const current = useCurrentInvestigation();
  const nav = useNavigate();
  const loc = useLocation();
  const { data: inv } = useApi<Investigation>(current ? `/investigations/${current}` : null, [current]);

  useEffect(() => {
    localStorage.setItem("ct.sidebar", collapsed ? "1" : "0");
  }, [collapsed]);

  const resolve = (it: Item) => (it.inv ? (current ? `/investigations/${current}/${it.to}` : `/investigations?select=${it.to}`) : it.to);

  return (
    <div className="flex h-full min-h-screen">
      <aside className={cn("sticky top-0 flex h-screen shrink-0 flex-col border-r border-line bg-surface transition-[width] duration-200", collapsed ? "w-[64px]" : "w-[248px]")}>
        <div className="flex h-14 items-center gap-2.5 border-b border-line px-4">
          <img src="/favicon.svg" alt="" className="size-7 shrink-0" />
          {!collapsed && (
            <div className="leading-tight">
              <p className="text-sm font-semibold tracking-tight">CausalTrace <span className="text-accent">AI</span></p>
              <p className="text-[10px] uppercase tracking-[0.14em] text-faint">Evidence reconstruction</p>
            </div>
          )}
        </div>
        <nav className="flex-1 overflow-y-auto px-2 py-3" aria-label="Main navigation">
          {NAV.map((g) => (
            <div key={g.group} className="mb-4">
              {!collapsed && <p className="mb-1 px-2.5 text-[10px] font-semibold uppercase tracking-[0.14em] text-faint">{g.group}</p>}
              {g.items.filter((i) => !i.admin || can("admin")).map((it) => {
                const to = resolve(it);
                const active = it.inv ? loc.pathname.endsWith(`/${it.to}`)
                  : to === "/" ? loc.pathname === "/"
                  : to === "/investigations" ? /^\/investigations(\/\d+)?$/.test(loc.pathname)
                  : loc.pathname.startsWith(to);
                return (
                  <NavLink key={it.label} to={to} title={collapsed ? it.label : undefined}
                    className={cn("group mb-0.5 flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[13px] text-muted transition-colors hover:bg-hover hover:text-ink [&_svg]:size-4 [&_svg]:shrink-0",
                      active && "bg-accent-soft/60 text-ink [&_svg]:text-accent", collapsed && "justify-center")}>
                    {it.icon}
                    {!collapsed && <span className="truncate">{it.label}</span>}
                  </NavLink>
                );
              })}
            </div>
          ))}
        </nav>
        <button onClick={() => setCollapsed((c) => !c)} className="flex items-center gap-2 border-t border-line px-4 py-3 text-xs text-faint hover:text-ink" aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}>
          {collapsed ? <ChevronsRight className="size-4" /> : <><ChevronsLeft className="size-4" /> Collapse</>}
        </button>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-4 border-b border-line bg-bg/85 px-6 backdrop-blur">
          <div className="flex min-w-0 items-center gap-3 text-sm">
            <Activity className="size-4 text-accent" aria-hidden />
            {inv ? (
              <Link to={`/investigations/${inv.id}`} className="flex min-w-0 items-center gap-2 rounded-md border border-line bg-surface px-2.5 py-1 hover:border-line-strong">
                <span className="text-[11px] uppercase tracking-wider text-faint">Active case</span>
                <span className="truncate font-medium">#{inv.id} {inv.title}</span>
              </Link>
            ) : (
              <span className="text-muted">No active investigation — <Link to="/investigations" className="text-accent hover:underline">select one</Link></span>
            )}
          </div>
          <div className="flex items-center gap-3">
            <Link to="/profile" className="flex items-center gap-2 rounded-md px-2 py-1 hover:bg-hover">
              <UserRound className="size-4 text-muted" />
              <span className="hidden text-sm sm:inline">{user?.full_name || user?.email}</span>
              <Badge tone={user?.role === "admin" ? "accent" : "neutral"} className="capitalize">{user?.role}</Badge>
            </Link>
            <button
              onClick={async () => { await logout(); toast.success("Signed out"); nav("/login"); }}
              className="rounded-md p-2 text-muted hover:bg-hover hover:text-ink" aria-label="Sign out" title="Sign out">
              <LogOut className="size-4" />
            </button>
          </div>
        </header>
        <main className="min-w-0 flex-1 px-6 py-6">
          <ErrorBoundary resetKey={loc.pathname}><Outlet /></ErrorBoundary>
        </main>
      </div>
    </div>
  );
}

export function PageHeader({ title, description, actions, eyebrow }: { title: string; description?: ReactNode; actions?: ReactNode; eyebrow?: string }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        {eyebrow && <p className="mb-1 text-[11px] font-semibold uppercase tracking-[0.16em] text-accent">{eyebrow}</p>}
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        {description && <p className="mt-1 max-w-3xl text-sm text-muted">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}
