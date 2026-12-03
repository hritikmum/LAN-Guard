import type { ReactNode } from "react";
import { ResponsiveContainer, type TooltipProps } from "recharts";

/** Shared chart styling: semantic tokens only. */
export const chartAxis = {
  stroke: "var(--muted-foreground)",
  tick: { fill: "var(--muted-foreground)", fontSize: 11 },
  tickLine: false,
  axisLine: { stroke: "var(--border)" },
} as const;

export const gridProps = { stroke: "var(--border)", strokeDasharray: "3 3", vertical: false } as const;

export function ChartBox({ height = 240, children }: { height?: number; children: ReactNode }) {
  return (
    <div style={{ height }} className="w-full min-w-0">
      <ResponsiveContainer width="100%" height="100%">
        {children as React.ReactElement}
      </ResponsiveContainer>
    </div>
  );
}

function TooltipBody({ active, payload, label, formatLabel }: TooltipProps<number, string> & { formatLabel?: (l: unknown) => string }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-md border bg-popover px-3 py-2 text-xs shadow-lg">
      {label !== undefined && <p className="mb-1 font-medium text-foreground">{formatLabel ? formatLabel(label) : String(label)}</p>}
      {payload.map((p) => (
        <div key={String(p.dataKey)} className="flex items-center justify-between gap-4">
          <span className="flex items-center gap-1.5 text-muted-foreground">
            <span className="size-2 rounded-sm" style={{ background: p.color }} />
            {p.name}
          </span>
          <span className="tabular font-medium text-foreground">{typeof p.value === "number" ? p.value.toLocaleString() : String(p.value ?? "—")}</span>
        </div>
      ))}
    </div>
  );
}

/** Use as <Tooltip {...tooltipProps()} /> — Recharts requires Tooltip to be a direct child. */
export function tooltipProps(labelFormatter?: (l: unknown) => string) {
  return {
    cursor: { fill: "var(--accent)", opacity: 0.4 },
    content: labelFormatter ? <TooltipBody formatLabel={labelFormatter} /> : <TooltipBody />,
  };
}

export const SEVERITY_COLORS = {
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
} as const;

export const ATTACK_COLORS = {
  mac_flooding: "var(--chart-1)",
  arp_spoofing: "var(--chart-4)",
  rogue_dhcp: "var(--chart-3)",
  stp_manipulation: "var(--chart-2)",
} as const;

export const PHASE_COLORS = {
  baseline: "var(--phase-baseline)",
  attack: "var(--phase-attack)",
  mitigation: "var(--phase-mitigation)",
} as const;
