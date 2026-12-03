import { createFileRoute, Link } from "@tanstack/react-router";
import { AlertTriangle, FileText, FlaskConical, GaugeCircle, Play, Square } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "sonner";

import { ExperimentStatusBadge, Mono, SeverityBadge, Tag } from "@/components/lg/badges";
import { DataTable, type Column } from "@/components/lg/data-table";
import { KeyValue, PageHeader, Panel } from "@/components/lg/panel";
import { EmptyState, QueryGate } from "@/components/lg/query-gate";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useExperimentResults, useExperiments, useStartExperiment, useStopExperiment } from "@/hooks/use-layerguard";
import { ATTACK_TYPES, EXPERIMENT_PHASES, type AttackType, type DetectionEvent, type Experiment, type ExperimentPhase } from "@/lib/api/types";
import { ATTACK_LABEL, PHASE_LABEL, fmtDateTime, fmtDuration, fmtNumber, fmtTime } from "@/lib/format";
import { useMode } from "@/lib/mode-context";

export const Route = createFileRoute("/experiments")({
  head: () => ({
    meta: [
      { title: "Experiment Lab · LayerGuard" },
      { name: "description", content: "Controlled Layer 2 baseline, attack and mitigation testing inside an isolated test network." },
      { property: "og:title", content: "Experiment Lab · LayerGuard" },
      { property: "og:description", content: "Run and inspect controlled academic Layer 2 security experiments." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: ExperimentsPage,
});

const expColumns: Column<Experiment>[] = [
  { key: "id", header: "ID", value: (e) => e.id, sortable: true, mono: true },
  { key: "name", header: "Experiment", value: (e) => e.name, sortable: true },
  { key: "cat", header: "Category", value: (e) => ATTACK_LABEL[e.category], sortable: true },
  { key: "phase", header: "Phase", value: (e) => PHASE_LABEL[e.phase], sortable: true },
  { key: "status", header: "Status", value: (e) => e.status, sortable: true, cell: (e) => <ExperimentStatusBadge status={e.status} /> },
  { key: "events", header: "Events", value: (e) => e.events_captured, sortable: true, className: "text-right tabular" },
  { key: "start", header: "Started", value: (e) => e.started_at, sortable: true, cell: (e) => <Mono>{fmtDateTime(e.started_at)}</Mono> },
];

const evColumns: Column<DetectionEvent>[] = [
  { key: "ts", header: "Time", value: (e) => e.timestamp, sortable: true, cell: (e) => <Mono>{fmtTime(e.timestamp)}</Mono> },
  { key: "sev", header: "Severity", value: (e) => e.severity, sortable: true, cell: (e) => <SeverityBadge severity={e.severity} /> },
  { key: "mac", header: "Source MAC", value: (e) => e.src_mac, mono: true },
  { key: "summary", header: "Captured event", value: (e) => e.summary, cell: (e) => <span className="block max-w-[380px] truncate">{e.summary}</span> },
];

function ExperimentsPage() {
  const { mode, connection } = useMode();
  const experiments = useExperiments();
  const start = useStartExperiment();
  const stop = useStopExperiment();

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [category, setCategory] = useState<AttackType>("arp_spoofing");
  const [phase, setPhase] = useState<ExperimentPhase>("baseline");
  const [duration, setDuration] = useState("120");
  const [notes, setNotes] = useState("");
  const [isolatedOk, setIsolatedOk] = useState(false);

  const list = experiments.data ?? [];
  const running = list.find((e) => e.status === "running") ?? null;

  useEffect(() => {
    if (!selectedId && list.length > 0) setSelectedId((running ?? list[0])?.id ?? null);
  }, [selectedId, list, running]);

  const selected = list.find((e) => e.id === selectedId) ?? running ?? list[0] ?? null;
  const results = useExperimentResults(selected?.id ?? null, selected?.status === "running");
  const liveOffline = mode === "live" && connection !== "online";
  const durationNum = Number(duration);
  const durationValid = Number.isInteger(durationNum) && durationNum >= 10 && durationNum <= 3600;

  const handleStart = async () => {
    if (!durationValid) {
      toast.error("Duration must be a whole number between 10 and 3600 seconds.");
      return;
    }
    const expName = name.trim() || `${ATTACK_LABEL[category]} · ${PHASE_LABEL[phase]}`;
    try {
      const created = await start.mutateAsync({
        name: expName,
        category,
        phase,
        duration_seconds: durationNum,
        isolated_network_confirmed: true,
        ...(notes.trim() ? { notes: notes.trim() } : {}),
      });
      setSelectedId(created.id);
      setName("");
      setNotes("");
      toast.success(mode === "demo" ? `Demo experiment ${created.id} started` : `Experiment ${created.id} started on backend`);
    } catch (e) {
      toast.error("Could not start experiment", { description: (e as Error).message });
    }
  };

  const handleStop = async (id: string) => {
    try {
      await stop.mutateAsync(id);
      toast.info(`Stop requested for ${id}`);
    } catch (e) {
      toast.error("Could not stop experiment", { description: (e as Error).message });
    }
  };

  return (
    <>
      <PageHeader
        eyebrow="Controlled research"
        title="Experiment Lab"
        description="Execute baseline, attack-condition and mitigation-enabled test runs to collect empirical evaluation metrics."
        actions={
          <div className="flex gap-2">
            <Button asChild size="sm" variant="outline">
              <Link to="/performance">
                <GaugeCircle className="size-4" /> Performance
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline">
              <Link to="/reports">
                <FileText className="size-4" /> Reports
              </Link>
            </Button>
          </div>
        }
      />

      <div className="mb-4 flex items-start gap-2.5 rounded-md border border-sev-high/40 bg-sev-high/10 px-4 py-3 text-xs text-sev-high">
        <AlertTriangle className="mt-0.5 size-4 shrink-0" />
        <div>
          <strong className="font-semibold">Isolated test network only.</strong> Layer 2 attack and mitigation experiments are permitted strictly inside an authorised, physically or VLAN-isolated lab network. Never run against production infrastructure.
        </div>
      </div>

      <div className="space-y-4">
        <div className="grid gap-4 lg:grid-cols-5">
          <Panel title="Configure & start experiment" description="Choose category, testing condition and duration" className="lg:col-span-2">
            <div className="space-y-3">
              <div className="grid gap-1.5">
                <Label htmlFor="exp-name" className="text-xs">Experiment name (optional)</Label>
                <Input id="exp-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. ARP spoofing · mitigation · trial 3" className="h-8 text-sm" />
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="grid gap-1.5">
                  <Label className="text-xs">Attack category</Label>
                  <Select value={category} onValueChange={(v) => setCategory(v as AttackType)}>
                    <SelectTrigger className="h-8 text-xs"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {ATTACK_TYPES.map((t) => (
                        <SelectItem key={t} value={t}>{ATTACK_LABEL[t]}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="exp-dur" className="text-xs">Duration (seconds)</Label>
                  <Input id="exp-dur" type="number" min={10} max={3600} value={duration} onChange={(e) => setDuration(e.target.value)} className="h-8 font-mono text-sm" />
                </div>
              </div>
              <div className="grid gap-1.5">
                <Label className="text-xs">Testing phase</Label>
                <div className="grid grid-cols-3 gap-1.5">
                  {EXPERIMENT_PHASES.map((p) => (
                    <button
                      key={p}
                      type="button"
                      onClick={() => setPhase(p)}
                      className={`rounded-md border px-2 py-1.5 text-xs font-medium transition-colors ${
                        phase === p ? "border-primary bg-primary/15 text-primary" : "border-border bg-surface text-muted-foreground hover:text-foreground"
                      }`}
                    >
                      {PHASE_LABEL[p]}
                    </button>
                  ))}
                </div>
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="exp-notes" className="text-xs">Research notes (optional)</Label>
                <Input id="exp-notes" value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Topology, traffic rate or tool parameters" className="h-8 text-sm" />
              </div>
              <label className="flex items-start gap-2 pt-1 text-xs text-muted-foreground">
                <Checkbox checked={isolatedOk} onCheckedChange={(v) => setIsolatedOk(v === true)} className="mt-0.5" />
                I confirm this experiment runs exclusively inside the isolated test network.
              </label>
              <div className="flex flex-wrap gap-2 pt-1">
                <Button size="sm" onClick={handleStart} disabled={!isolatedOk || !durationValid || liveOffline || !!running || start.isPending}>
                  <Play className="size-3.5" /> {start.isPending ? "Starting…" : "Start experiment"}
                </Button>
                {running && (
                  <Button size="sm" variant="destructive" onClick={() => handleStop(running.id)} disabled={liveOffline || stop.isPending}>
                    <Square className="size-3.5" /> Stop {running.id}
                  </Button>
                )}
              </div>
            </div>
          </Panel>

          <Panel
            title={selected ? `Selected run · ${selected.id}` : "Experiment progress & captured events"}
            description={selected ? selected.name : "Select an experiment from the table below"}
            className="lg:col-span-3"
            actions={
              selected && (
                <div className="flex items-center gap-2">
                  <ExperimentStatusBadge status={selected.status} />
                  {selected.status === "running" && (
                    <Button size="sm" variant="destructive" className="h-7 px-2 text-xs" onClick={() => handleStop(selected.id)} disabled={liveOffline || stop.isPending}>
                      <Square className="size-3" /> Stop
                    </Button>
                  )}
                </div>
              )
            }
          >
            {selected ? (
              <div className="space-y-4">
                <div>
                  <div className="mb-1 flex justify-between text-xs text-muted-foreground">
                    <span>Progress ({fmtDuration(selected.duration_seconds)} configured)</span>
                    <span className="tabular font-medium text-foreground">{selected.progress}%</span>
                  </div>
                  <Progress value={selected.progress} className="h-2" />
                </div>
                <KeyValue
                  items={[
                    { label: "Attack category", value: ATTACK_LABEL[selected.category] },
                    { label: "Testing phase", value: <Tag tone="primary">{PHASE_LABEL[selected.phase]}</Tag> },
                    { label: "Started", value: <Mono>{fmtDateTime(selected.started_at)}</Mono> },
                    { label: "Ended", value: <Mono>{fmtDateTime(selected.ended_at)}</Mono> },
                    { label: "Events captured", value: <Mono>{fmtNumber(selected.events_captured)}</Mono> },
                    { label: "Isolated network", value: selected.isolated_network_confirmed ? "Confirmed" : "Unconfirmed" },
                  ]}
                />
                <QueryGate query={results} compact>
                  {(res) => (
                    <div className="space-y-3">
                      <div className="grid grid-cols-3 gap-2 rounded-md border bg-surface-raised p-2.5 text-center text-xs">
                        <div>
                          <p className="text-muted-foreground">Injected</p>
                          <p className="tabular font-mono text-sm font-semibold">{res.detection_summary.attacks_injected}</p>
                        </div>
                        <div>
                          <p className="text-muted-foreground">Detected</p>
                          <p className="tabular font-mono text-sm font-semibold text-primary">{res.detection_summary.attacks_detected}</p>
                        </div>
                        <div>
                          <p className="text-muted-foreground">Alerts raised</p>
                          <p className="tabular font-mono text-sm font-semibold">{res.detection_summary.alerts_raised}</p>
                        </div>
                      </div>
                      <DataTable rows={res.events} columns={evColumns} rowId={(e) => e.id} pageSize={5} dense searchable={false} emptyText="No events captured for this run" />
                    </div>
                  )}
                </QueryGate>
              </div>
            ) : (
              <EmptyState>
                <FlaskConical className="mx-auto mb-2 size-5 opacity-60" />
                No experiments recorded yet.
              </EmptyState>
            )}
          </Panel>
        </div>

        <Panel title="Experiment runs" description="Click any experiment to inspect its progress and captured events">
          <QueryGate query={experiments}>
            {(rows) => (
              <DataTable
                rows={rows}
                columns={expColumns}
                rowId={(e) => e.id}
                pageSize={10}
                dense
                initialSort={{ key: "start", dir: "desc" }}
                searchPlaceholder="Search ID, category, phase…"
                onRowClick={(e) => setSelectedId(e.id)}
              />
            )}
          </QueryGate>
        </Panel>
      </div>
    </>
  );
}