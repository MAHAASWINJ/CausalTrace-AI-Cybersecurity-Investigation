import { Bot, Clock3, FlaskConical, FolderSearch, GitBranch, Network } from "lucide-react";
import { useEffect } from "react";
import { NavLink } from "react-router-dom";
import { setCurrentInvestigation, useApi } from "@/lib/hooks";
import type { Investigation } from "@/lib/types";
import { cn } from "@/lib/utils";
import { Badge } from "./ui/primitives";

const TABS = [
  { to: "", label: "Workspace", icon: <FolderSearch /> },
  { to: "graph", label: "Evidence graph", icon: <Network /> },
  { to: "hypotheses", label: "Hypotheses", icon: <GitBranch /> },
  { to: "counterfactual", label: "Counterfactual lab", icon: <FlaskConical /> },
  { to: "timeline", label: "Timeline", icon: <Clock3 /> },
];

export function useInvestigation(id: string | undefined) {
  const res = useApi<Investigation>(id ? `/investigations/${id}` : null, [id]);
  useEffect(() => { if (id) setCurrentInvestigation(Number(id)); }, [id]);
  return res;
}

export function InvestigationNav({ inv }: { inv: Investigation }) {
  return (
    <div className="mb-6">
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <span className="font-mono text-xs text-faint">INVESTIGATION #{inv.id}</span>
        <Badge tone={inv.status === "closed" ? "neutral" : "accent"}>{inv.status.replace("_", " ")}</Badge>
        <Badge tone={inv.priority === "critical" ? "critical" : inv.priority === "high" ? "high" : "neutral"}>{inv.priority} priority</Badge>
        {!inv.last_reconstructed_at && <Badge tone="medium">not reconstructed</Badge>}
      </div>
      <nav className="flex flex-wrap gap-1 border-b border-line" aria-label="Investigation sections">
        {TABS.map((t) => (
          <NavLink key={t.label} end to={`/investigations/${inv.id}${t.to ? `/${t.to}` : ""}`}
            className={({ isActive }) => cn("-mb-px flex items-center gap-1.5 border-b-2 px-3 py-2 text-xs font-medium transition-colors [&_svg]:size-3.5",
              isActive ? "border-accent text-ink" : "border-transparent text-muted hover:text-ink")}>
            {t.icon}{t.label}
          </NavLink>
        ))}
        <NavLink to={`/assistant?investigation=${inv.id}`} className="-mb-px flex items-center gap-1.5 border-b-2 border-transparent px-3 py-2 text-xs font-medium text-muted hover:text-ink [&_svg]:size-3.5">
          <Bot />Ask the assistant
        </NavLink>
      </nav>
    </div>
  );
}
