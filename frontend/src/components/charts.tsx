import type { ReactNode } from "react";
import type { TooltipContentProps } from "recharts";
import { AXIS, GRID } from "@/lib/utils";

export const axisProps = {
  stroke: AXIS,
  tick: { fill: AXIS, fontSize: 11 },
  tickLine: false,
  axisLine: { stroke: GRID },
} as const;

export const gridProps = { stroke: GRID, strokeDasharray: "3 4", vertical: false } as const;

/** Tooltip body: text in ink tokens, a colour swatch carries series identity. */
export function ChartTooltip({ active, payload, label, labelFormatter }: Partial<TooltipContentProps<number, string>> & {
  labelFormatter?: (l: unknown) => ReactNode;
}) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-md border border-line-strong bg-elevated px-3 py-2 text-xs shadow-xl shadow-black/40">
      {label != null && <p className="mb-1 font-medium text-ink">{labelFormatter ? labelFormatter(label) : String(label)}</p>}
      {payload.map((p) => (
        <div key={String(p.dataKey ?? p.name)} className="flex items-center gap-2 text-muted">
          <span className="size-2 rounded-sm" style={{ background: (p.color ?? p.payload?.fill) as string }} />
          <span>{p.name}</span>
          <span className="ml-auto pl-3 font-medium tabular-nums text-ink">{typeof p.value === "number" ? p.value.toLocaleString() : String(p.value)}</span>
        </div>
      ))}
    </div>
  );
}

export function Legend({ items }: { items: { label: string; color: string }[] }) {
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-muted">
      {items.map((i) => (
        <span key={i.label} className="flex items-center gap-1.5">
          <span className="size-2.5 rounded-sm" style={{ background: i.color }} /> {i.label}
        </span>
      ))}
    </div>
  );
}
