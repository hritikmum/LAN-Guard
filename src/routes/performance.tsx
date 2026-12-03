import { useQueries } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, Legend, Tooltip, XAxis, YAxis } from "recharts";

import { Mono, Tag } from "@/components/lg/badges";
import { ChartBox, PHASE_COLORS, chartAxis, gridProps, tooltipProps } from "@/components/lg/charts";
import { DataTable, type Column } from "@/components/lg/data-table";
import { PageHeader, Panel } from "@/components/lg/panel";
import { EmptyState, QueryGate } from "@/components/lg/query-gate";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useExperiments } from "@/hooks/use-layerguard";
import { ATTACK_TYPES, EXPERIMENT_PHASES, type AttackType, type ExperimentPhase, type ExperimentResults, type PerformanceMetrics } from "@/lib/api/types";
import { ATTACK_LABEL, PHASE_LABEL, fmtNumber } from "@/lib/format";
import { useMode } from "@/lib/mode-context";

export const Route = createFileRoute("/performance")({
  head: () => ({
    meta: [
      { title: "Performance Analysis · LayerGuard" },
      { name: "description", content: "Empirical comparison of baseline, attack-condition and mitigation-enabled Layer 2 experiments." },
      { property: "og:title", content: "Performance Analysis · LayerGuard" },
      { property: "og:description", content: "Compare detection time, RTT, packet loss, connectivity, detection rate, false positives and mitigation response." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: PerformancePage,
});

interface ComparisonRow {
  id: string;
  name: string;
  category: AttackType;
  phase: ExperimentPhase;
  metrics: PerformanceMetrics;
}

const avg = (vals: (number | null)[]) => {
  const nums = vals.filter((v): v is number => v !== null && Number.isFinite(v));
  if (!nums.length) return null;
  return +(nums.reduce((a, b) => a + b, 0) / nums.length).toFixed(2);
};

const tableCols: Column<ComparisonRow>[] = [
  { key: "id", header: "Run", value: (r) => r.id, sortable: true, mono: true },
  { key: "cat", header: "Attack", value: (r) => ATTACK_LABEL[r.category], sortable: true },
  { key: "phase", header: "Phase", value: (r) => PHASE_LABEL[r.phase], sortable: true, cell: (r) => <Tag tone={r.phase === "attack" ? "critical" : r.phase === "mitigation" ? "success" : "primary"}>{PHASE_LABEL[r.phase]}</Tag> },
  { key: "detTime", header: "Detection (ms)", value: (r) => r.metrics.detection_time_ms, sortable: true, className: "text-right tabular", cell: (r) => <Mono>{fmtNumber(r.metrics.detection_time_ms, 0)}</Mono> },
  { key: "rtt", header: "RTT (ms)", value: (r) => r.metrics.rtt_ms, sortable: true, className: "text-right tabular", cell: (r) => <Mono>{fmtNumber(r.metrics.rtt_ms, 2)}</Mono> },
  { key: "loss", header: "Loss (%)", value: (r) => r.metrics.packet_loss_pct, sortable: true, className: "text-right tabular", cell: (r) => <Mono>{fmtNumber(r.metrics.packet_loss_pct, 2)}</Mono> },
  { key: "conn", header: "Connectivity (%)", value: (r) => r.metrics.connectivity_pct, sortable: true, className: "text-right tabular", cell: (r) => <Mono>{fmtNumber(r.metrics.connectivity_pct, 1)}</Mono> },
  { key: "rate", header: "Detection (%)", value: (r) => r.metrics.detection_rate_pct, sortable: true, className: "text-right tabular", cell: (r) => <Mono>{fmtNumber(r.metrics.detection_rate_pct, 1)}</Mono> },
  { key: "fp", header: "False pos.", value: (r) => r.metrics.false_positives, sortable: true, className: "text-right tabular", cell: (r) => <Mono>{fmtNumber(r.metrics.false_positives)}</Mono> },
  { key: "mitTime", header: "Mitigation (ms)", value: (r) => r.metrics.mitigation_response_ms, sortable: true, className: "text-right tabular", cell: (r) => <Mono>{fmtNumber(r.metrics.mitigation_response_ms, 0)}</Mono> },
];

function PerformancePage() {
  const { mode, source, connection, hydrated } = useMode();
  const experiments = useExperiments();
  const [category, setCategory] = useState<"all" | AttackType>("all");
  const [selectedIds, setSelectedIds] = useState<string[]>([]);

  const blocked = mode === "live" && connection !== "online";
  const completed = useMemo(() => (experiments.data ?? []).filter((e) => e.status === "completed" || e.status === "stopped"), [experiments.data]);

  const resultQueries = useQueries({
    queries: completed.map((e) => ({
      queryKey: ["lg", mode, source.id, "experiment-results", e.id],
      queryFn: () => source.getExperimentResults(e.id),
      enabled: hydrated && !blocked,
      staleTime: 30_000,
      retry: mode === "live" ? 1 : 0,
    })),
  });

  const allRows: ComparisonRow[] = useMemo(() => {
    const out: ComparisonRow[] = [];
    for (const q of resultQueries) {
      const res = q.data as ExperimentResults | undefined;
      if (res?.metrics) {
        out.push({ id: res.experiment.id, name: res.experiment.name, category: res.experiment.category, phase: res.experiment.phase, metrics: res.metrics });
      }
    }
    return out;
  }, [resultQueries]);

  const scopedRows = useMemo(() => {
    const byCat = category === "all" ? allRows : allRows.filter((r) => r.category === category);
    if (selectedIds.length === 0) return byCat;
    const set = new Set(selectedIds);
    const picked = byCat.filter((r) => set.has(r.id));
    return picked.length ? picked : byCat;
  }, [allRows, category, selectedIds]);

  const byCategoryChart = useMemo(() => {
    const cats = category === "all" ? ATTACK_TYPES : [category];
    return cats.map((cat) => {
      const forPhase = (p: ExperimentPhase) => scopedRows.filter((r) => r.category === cat && r.phase === p).map((r) => r.metrics);
      const b = forPhase("baseline");
      const a = forPhase("attack");
      const m = forPhase("mitigation");
      return {
        name: ATTACK_LABEL[cat],
        rtt_baseline: avg(b.map((x) => x.rtt_ms)) ?? 0,
        rtt_attack: avg(a.map((x) => x.rtt_ms)) ?? 0,
        rtt_mitigation: avg(m.map((x) => x.rtt_ms)) ?? 0,
        loss_baseline: avg(b.map((x) => x.packet_loss_pct)) ?? 0,
        loss_attack: avg(a.map((x) => x.packet_loss_pct)) ?? 0,
        loss_mitigation: avg(m.map((x) => x.packet_loss_pct)) ?? 0,
        conn_baseline: avg(b.map((x) => x.connectivity_pct)) ?? 0,
        conn_attack: avg(a.map((x) => x.connectivity_pct)) ?? 0,
        conn_mitigation: avg(m.map((x) => x.connectivity_pct)) ?? 0,
        det_time_attack: avg(a.map((x) => x.detection_time_ms)) ?? 0,
        det_time_mitigation: avg(m.map((x) => x.detection_time_ms)) ?? 0,
        mit_resp: avg(m.map((x) => x.mitigation_response_ms)) ?? 0,
        det_rate_attack: avg(a.map((x) => x.detection_rate_pct)) ?? 0,
        det_rate_mitigation: avg(m.map((x) => x.detection_rate_pct)) ?? 0,
        fp_baseline: avg(b.map((x) => x.false_positives)) ?? 0,
        fp_attack: avg(a.map((x) => x.false_positives)) ?? 0,
        fp_mitigation: avg(m.map((x) => x.false_positives)) ?? 0,
      };
    });
  }, [scopedRows, category]);

  const toggleId = (id: string) =>
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));

  const availableForPicker = category === "all" ? allRows : allRows.filter((r) => r.category === category);

  return (
    <>
      <PageHeader
        eyebrow="Evaluation"
        title="Performance Analysis"
        description="Compare Baseline, Attack condition and Mitigation enabled metrics across Layer 2 experiment runs."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Select value={category} onValueChange={(v) => { setCategory(v as typeof category); setSelectedIds([]); }}>
              <SelectTrigger className="h-8 w-[180px] text-xs" aria-label="Attack category filter">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All attack categories</SelectItem>
                {ATTACK_TYPES.map((t) => (
                  <SelectItem key={t} value={t}>{ATTACK_LABEL[t]}</SelectItem>
                ))}
              </SelectContent>
            </Select>
            {selectedIds.length > 0 && (
              <Button size="sm" variant="ghost" onClick={() => setSelectedIds([])}>
                Clear selection ({selectedIds.length})
              </Button>
            )}
          </div>
        }
      />

      <QueryGate query={experiments}>
        {() =>
          allRows.length === 0 ? (
            <Panel title="No performance data">
              <EmptyState>Complete at least one experiment in the Experiment Lab to view performance comparisons.</EmptyState>
            </Panel>
          ) : (
            <div className="space-y-4">
              <Panel title="Compare specific experiments" description="Leave unselected to average all runs in the chosen category, or toggle individual runs to compare directly">
                <div className="flex flex-wrap gap-1.5">
                  {availableForPicker.slice(0, 24).map((r) => {
                    const active = selectedIds.includes(r.id);
                    return (
                      <button
                        key={r.id}
                        type="button"
                        onClick={() => toggleId(r.id)}
                        className={`rounded border px-2 py-1 font-mono text-[11px] transition-colors ${
                          active ? "border-primary bg-primary/15 text-primary" : "border-border bg-surface text-muted-foreground hover:text-foreground"
                        }`}
                      >
                        {r.id} · {r.phase}
                      </button>
                    );
                  })}
                </div>
              </Panel>

              <div className="grid gap-4 lg:grid-cols-2">
                <Panel title="Round-trip time (RTT)" description="Mean latency in milliseconds (lower is better)">
                  <ChartBox height={240}>
                    <BarChart data={byCategoryChart} margin={{ left: -12, right: 8, top: 8 }}>
                      <CartesianGrid {...gridProps} />
                      <XAxis dataKey="name" {...chartAxis} />
                      <YAxis {...chartAxis} unit=" ms" width={54} />
                      <Tooltip {...tooltipProps()} />
                      <Legend wrapperStyle={{ fontSize: 11 }} />
                      {EXPERIMENT_PHASES.map((p) => (
                        <Bar key={p} dataKey={`rtt_${p}`} name={PHASE_LABEL[p]} fill={PHASE_COLORS[p]} radius={[2, 2, 0, 0]} isAnimationActive={false} />
                      ))}
                    </BarChart>
                  </ChartBox>
                </Panel>

                <Panel title="Packet loss (%)" description="Percentage of dropped probe packets during each phase">
                  <ChartBox height={240}>
                    <BarChart data={byCategoryChart} margin={{ left: -12, right: 8, top: 8 }}>
                      <CartesianGrid {...gridProps} />
                      <XAxis dataKey="name" {...chartAxis} />
                      <YAxis {...chartAxis} unit="%" width={48} />
                      <Tooltip {...tooltipProps()} />
                      <Legend wrapperStyle={{ fontSize: 11 }} />
                      {EXPERIMENT_PHASES.map((p) => (
                        <Bar key={p} dataKey={`loss_${p}`} name={PHASE_LABEL[p]} fill={PHASE_COLORS[p]} radius={[2, 2, 0, 0]} isAnimationActive={false} />
                      ))}
                    </BarChart>
                  </ChartBox>
                </Panel>

                <Panel title="Network connectivity (%)" description="Host reachability across baseline, attack and mitigation phases">
                  <ChartBox height={240}>
                    <BarChart data={byCategoryChart} margin={{ left: -12, right: 8, top: 8 }}>
                      <CartesianGrid {...gridProps} />
                      <XAxis dataKey="name" {...chartAxis} />
                      <YAxis {...chartAxis} domain={[0, 100]} unit="%" width={48} />
                      <Tooltip {...tooltipProps()} />
                      <Legend wrapperStyle={{ fontSize: 11 }} />
                      {EXPERIMENT_PHASES.map((p) => (
                        <Bar key={p} dataKey={`conn_${p}`} name={PHASE_LABEL[p]} fill={PHASE_COLORS[p]} radius={[2, 2, 0, 0]} isAnimationActive={false} />
                      ))}
                    </BarChart>
                  </ChartBox>
                </Panel>

                <Panel title="Detection & mitigation timing (ms)" description="Time from attack onset to alert and to backend-confirmed mitigation">
                  <ChartBox height={240}>
                    <BarChart data={byCategoryChart} margin={{ left: -8, right: 8, top: 8 }}>
                      <CartesianGrid {...gridProps} />
                      <XAxis dataKey="name" {...chartAxis} />
                      <YAxis {...chartAxis} unit=" ms" width={58} />
                      <Tooltip {...tooltipProps()} />
                      <Legend wrapperStyle={{ fontSize: 11 }} />
                      <Bar dataKey="det_time_attack" name="Detection (Attack)" fill={PHASE_COLORS.attack} radius={[2, 2, 0, 0]} isAnimationActive={false} />
                      <Bar dataKey="det_time_mitigation" name="Detection (Mitigation)" fill="var(--chart-1)" radius={[2, 2, 0, 0]} isAnimationActive={false} />
                      <Bar dataKey="mit_resp" name="Mitigation response" fill={PHASE_COLORS.mitigation} radius={[2, 2, 0, 0]} isAnimationActive={false} />
                    </BarChart>
                  </ChartBox>
                </Panel>

                <Panel title="Detection rate (%)" description="Percentage of injected attacks detected">
                  <ChartBox height={220}>
                    <BarChart data={byCategoryChart} margin={{ left: -12, right: 8, top: 8 }}>
                      <CartesianGrid {...gridProps} />
                      <XAxis dataKey="name" {...chartAxis} />
                      <YAxis {...chartAxis} domain={[0, 100]} unit="%" width={48} />
                      <Tooltip {...tooltipProps()} />
                      <Legend wrapperStyle={{ fontSize: 11 }} />
                      <Bar dataKey="det_rate_attack" name="Attack condition" fill={PHASE_COLORS.attack} radius={[2, 2, 0, 0]} isAnimationActive={false} />
                      <Bar dataKey="det_rate_mitigation" name="Mitigation enabled" fill={PHASE_COLORS.mitigation} radius={[2, 2, 0, 0]} isAnimationActive={false} />
                    </BarChart>
                  </ChartBox>
                </Panel>

                <Panel title="False positive count" description="Mean false positive alerts per experiment phase">
                  <ChartBox height={220}>
                    <BarChart data={byCategoryChart} margin={{ left: -16, right: 8, top: 8 }}>
                      <CartesianGrid {...gridProps} />
                      <XAxis dataKey="name" {...chartAxis} />
                      <YAxis {...chartAxis} allowDecimals={false} width={40} />
                      <Tooltip {...tooltipProps()} />
                      <Legend wrapperStyle={{ fontSize: 11 }} />
                      {EXPERIMENT_PHASES.map((p) => (
                        <Bar key={p} dataKey={`fp_${p}`} name={PHASE_LABEL[p]} fill={PHASE_COLORS[p]} radius={[2, 2, 0, 0]} isAnimationActive={false} />
                      ))}
                    </BarChart>
                  </ChartBox>
                </Panel>
              </div>

              <Panel title="Experiment metrics comparison table" description="All recorded metrics across selected experiment runs">
                <DataTable rows={scopedRows} columns={tableCols} rowId={(r) => r.id} pageSize={12} dense initialSort={{ key: "id", dir: "desc" }} />
              </Panel>
            </div>
          )
        }
      </QueryGate>
    </>
  );
}