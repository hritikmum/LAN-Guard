import { createFileRoute, Link, notFound } from "@tanstack/react-router";
import { ChevronLeft } from "lucide-react";
import { useEffect, useState } from "react";
import { CartesianGrid, Line, LineChart, ReferenceLine, Tooltip, XAxis, YAxis } from "recharts";
import { toast } from "sonner";

import { Mono, ModuleStatusBadge, SeverityBadge, Tag } from "@/components/lg/badges";
import { ChartBox, chartAxis, gridProps, tooltipProps } from "@/components/lg/charts";
import { DataTable, type Column } from "@/components/lg/data-table";
import { EvidenceList } from "@/components/lg/evidence";
import { KeyValue, PageHeader, Panel } from "@/components/lg/panel";
import { EmptyState, QueryGate } from "@/components/lg/query-gate";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { useDetections, useUpdateDetectionConfig } from "@/hooks/use-layerguard";
import { ApiError } from "@/lib/api/http";
import type {
  ArpMapping,
  ArpSpoofingModule,
  AttackType,
  BpduRecord,
  DetectionEvent,
  Detections,
  MacFloodingModule,
  ModuleConfig,
  RogueDhcpModule,
  StpModule,
} from "@/lib/api/types";
import { ATTACK_LABEL, attackFromSlug, fmtDateTime, fmtNumber, fmtTime } from "@/lib/format";
import { useMode } from "@/lib/mode-context";
import { MODULE_INFO } from "@/lib/modules";

export const Route = createFileRoute("/detection/$module")({
  loader: ({ params }) => {
    const type = attackFromSlug(params.module);
    if (!type) throw notFound();
    return { type };
  },
  head: ({ loaderData }) => {
    const label = loaderData ? ATTACK_LABEL[loaderData.type] : "Detection module";
    return {
      meta: [
        { title: `${label} Detection · LayerGuard` },
        { name: "description", content: loaderData ? MODULE_INFO[loaderData.type].summary : "Layer 2 detection module." },
        { property: "og:title", content: `${label} Detection · LayerGuard` },
        { property: "og:description", content: loaderData ? MODULE_INFO[loaderData.type].summary : "Layer 2 detection module." },
        { property: "og:type", content: "website" },
        { name: "twitter:card", content: "summary_large_image" },
        ...(loaderData ? [] : [{ name: "robots", content: "noindex" }]),
      ],
    };
  },
  component: ModulePage,
});

const eventColumns: Column<DetectionEvent>[] = [
  { key: "ts", header: "Detected", value: (e) => e.timestamp, sortable: true, cell: (e) => <Mono>{fmtDateTime(e.timestamp)}</Mono> },
  { key: "sev", header: "Severity", value: (e) => e.severity, sortable: true, cell: (e) => <SeverityBadge severity={e.severity} /> },
  { key: "summary", header: "Event", value: (e) => e.summary, cell: (e) => <span className="block max-w-[420px] truncate">{e.summary}</span> },
  { key: "mac", header: "Source MAC", value: (e) => e.src_mac, mono: true },
];

function ModulePage() {
  const { type } = Route.useLoaderData();
  const detections = useDetections();
  const [selected, setSelected] = useState<DetectionEvent | null>(null);
  useEffect(() => setSelected(null), [type]);

  return (
    <>
      <Link to="/detection" className="mb-3 inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground">
        <ChevronLeft className="size-3.5" /> All modules
      </Link>
      <PageHeader eyebrow="Detection module" title={`${ATTACK_LABEL[type]} Detection`} description={MODULE_INFO[type].summary} />
      <QueryGate query={detections}>
        {(d) => {
          const mod = d[type];
          const ev = selected ?? mod.events[0] ?? null;
          return (
            <div className="space-y-4">
              <div className="grid gap-4 lg:grid-cols-3">
                <Panel title="Detection status" actions={<ModuleStatusBadge status={mod.status} />}>
                  <KeyValue
                    className="sm:grid-cols-1"
                    items={[
                      { label: "Module", value: mod.enabled ? "Enabled" : "Disabled" },
                      { label: "Last detection timestamp", value: <Mono>{fmtDateTime(mod.last_detection)}</Mono> },
                      { label: "Detection events", value: <Mono>{mod.events.length}</Mono> },
                      { label: "Method", value: <span className="text-muted-foreground">{MODULE_INFO[type].method}</span> },
                    ]}
                  />
                </Panel>
                <ConfigPanel type={type} config={mod.config} className="lg:col-span-2" />
              </div>
              <ModuleSpecific type={type} d={d} />
              <div className="grid gap-4 xl:grid-cols-5">
                <Panel title="Alert history" description="Click an event to view its evidence" className="xl:col-span-3">
                  <DataTable rows={mod.events} columns={eventColumns} rowId={(e) => e.id} pageSize={8} onRowClick={setSelected} dense initialSort={{ key: "ts", dir: "desc" }} emptyText="No detection events" />
                </Panel>
                <Panel title="Event details & evidence" className="xl:col-span-2">
                  {ev ? (
                    <div className="space-y-4">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={ev.severity} />
                        <Mono className="text-muted-foreground">{ev.id}</Mono>
                      </div>
                      <p className="text-sm text-foreground">{ev.summary}</p>
                      <KeyValue
                        items={[
                          { label: "Detection timestamp", value: <Mono>{fmtDateTime(ev.timestamp)}</Mono> },
                          { label: "Source MAC", value: <Mono>{ev.src_mac}</Mono> },
                          { label: "Source IP", value: <Mono>{ev.src_ip ?? "—"}</Mono> },
                        ]}
                      />
                      <EvidenceList items={ev.evidence} />
                    </div>
                  ) : (
                    <EmptyState>No event selected</EmptyState>
                  )}
                </Panel>
              </div>
            </div>
          );
        }}
      </QueryGate>
    </>
  );
}

function ConfigPanel({ type, config, className }: { type: AttackType; config: ModuleConfig; className?: string }) {
  const { mode, connection } = useMode();
  const update = useUpdateDetectionConfig();
  const fields = MODULE_INFO[type].fields;
  const [draft, setDraft] = useState<Record<string, string>>({});
  const cfg = config as unknown as Record<string, string | number>;

  useEffect(() => {
    setDraft(Object.fromEntries(fields.map((f) => [f.key, String(cfg[f.key] ?? "")])));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [type, JSON.stringify(config)]);

  const dirty = fields.some((f) => String(cfg[f.key] ?? "") !== draft[f.key]);
  const save = async () => {
    const next: Record<string, string | number> = {};
    for (const f of fields) {
      const raw = draft[f.key] ?? "";
      if (f.type === "number") {
        const n = Number(raw);
        if (!Number.isFinite(n) || n < 0) {
          toast.error(`${f.label} must be a non-negative number`);
          return;
        }
        next[f.key] = n;
      } else next[f.key] = raw.trim();
    }
    try {
      await update.mutateAsync({ module: type, config: next as unknown as ModuleConfig });
      toast.success(mode === "demo" ? "Thresholds saved to demo session only" : "Backend accepted the new thresholds");
    } catch (e) {
      const status = e instanceof ApiError ? e.status : null;
      toast.error(status === 404 || status === 405 ? "Backend does not expose a config endpoint" : "Backend rejected the configuration", {
        description: (e as Error).message,
      });
    }
  };

  return (
    <Panel title="Configuration & thresholds" description="Detector parameters used by the backend" {...(className ? { className } : {})}>
      <div className="grid gap-4 sm:grid-cols-2">
        {fields.map((f) => (
          <div key={f.key} className="grid gap-1.5">
            <Label htmlFor={`cfg-${f.key}`} className="text-xs">
              {f.label}
              {f.unit && <span className="ml-1 text-muted-foreground">({f.unit})</span>}
            </Label>
            <Input
              id={`cfg-${f.key}`}
              type={f.type === "number" ? "number" : "text"}
              value={draft[f.key] ?? ""}
              onChange={(e) => setDraft((d) => ({ ...d, [f.key]: e.target.value }))}
              className="h-8 font-mono text-sm"
            />
            <p className="text-[11px] text-muted-foreground">{f.help}</p>
          </div>
        ))}
      </div>
      <div className="mt-4 flex flex-wrap items-center gap-2">
        <Button size="sm" onClick={save} disabled={!dirty || update.isPending || (mode === "live" && connection !== "online")}>
          {update.isPending ? "Saving…" : "Apply thresholds"}
        </Button>
        {dirty && (
          <Button size="sm" variant="ghost" onClick={() => setDraft(Object.fromEntries(fields.map((f) => [f.key, String(cfg[f.key] ?? "")])))}>
            Reset
          </Button>
        )}
        {mode === "live" && <span className="text-[11px] text-muted-foreground">Sent as PUT /api/detections/{type}/config</span>}
      </div>
    </Panel>
  );
}

function ModuleSpecific({ type, d }: { type: AttackType; d: Detections }) {
  switch (type) {
    case "mac_flooding":
      return <MacFlooding m={d.mac_flooding} />;
    case "arp_spoofing":
      return <ArpSpoofing m={d.arp_spoofing} />;
    case "rogue_dhcp":
      return <RogueDhcp m={d.rogue_dhcp} />;
    case "stp_manipulation":
      return <Stp m={d.stp_manipulation} />;
  }
}

function MacFlooding({ m }: { m: MacFloodingModule }) {
  const ratio = Math.min(100, (m.current_unique_macs / Math.max(1, m.config.threshold_unique_macs)) * 100);
  const over = m.current_unique_macs > m.config.threshold_unique_macs;
  const peak = Math.max(0, ...m.series.map((s) => s.unique_macs));
  return (
    <div className="grid gap-4 lg:grid-cols-3">
      <Panel title="Current window">
        <div className="space-y-4">
          <div>
            <p className="text-[11px] uppercase tracking-wider text-muted-foreground">Unique source MACs (last {m.config.window_seconds}s)</p>
            <p className={`tabular mt-1 text-3xl font-semibold ${over ? "text-sev-critical" : "text-foreground"}`}>{fmtNumber(m.current_unique_macs)}</p>
          </div>
          <div>
            <div className="mb-1 flex justify-between text-xs text-muted-foreground">
              <span>Threshold {fmtNumber(m.config.threshold_unique_macs)}</span>
              <span className="tabular">{ratio.toFixed(0)}%</span>
            </div>
            <Progress value={ratio} className="h-2" />
          </div>
          <KeyValue items={[{ label: "Peak in series", value: <Mono>{fmtNumber(peak)}</Mono> }, { label: "Per-port limit", value: <Mono>{m.config.per_port_limit}</Mono> }]} />
        </div>
      </Panel>
      <Panel title="Unique source MACs over time" description="Dashed line marks the detection threshold" className="lg:col-span-2">
        <ChartBox height={230}>
          <LineChart data={m.series} margin={{ left: -8, right: 8, top: 8 }}>
            <CartesianGrid {...gridProps} />
            <XAxis dataKey="timestamp" tickFormatter={(t) => fmtTime(t)} {...chartAxis} minTickGap={40} />
            <YAxis {...chartAxis} width={48} />
            <Tooltip {...tooltipProps((l) => fmtTime(String(l)))} />
            <ReferenceLine y={m.config.threshold_unique_macs} stroke="var(--sev-critical)" strokeDasharray="5 4" />
            <Line type="monotone" dataKey="unique_macs" name="Unique MACs" stroke="var(--chart-1)" strokeWidth={1.75} dot={false} isAnimationActive={false} />
          </LineChart>
        </ChartBox>
      </Panel>
    </div>
  );
}

const mappingCols: Column<ArpMapping>[] = [
  { key: "ip", header: "IP address", value: (r) => r.ip, sortable: true, mono: true, cell: (r) => <Mono>{r.ip}{r.is_gateway && <Tag tone="primary" className="ml-2">gateway</Tag>}</Mono> },
  { key: "macs", header: "Observed MAC(s)", value: (r) => r.macs.join(" "), cell: (r) => <div className="flex flex-col gap-0.5">{r.macs.map((x) => <Mono key={x}>{x}</Mono>)}</div> },
  { key: "conflict", header: "Mapping", value: (r) => (r.conflict ? "conflict" : "ok"), sortable: true, cell: (r) => (r.conflict ? <Tag tone="critical">Conflict</Tag> : <Tag tone="success">Consistent</Tag>) },
  { key: "seen", header: "Last seen", value: (r) => r.last_seen, sortable: true, cell: (r) => <Mono>{fmtTime(r.last_seen)}</Mono> },
];

function ArpSpoofing({ m }: { m: ArpSpoofingModule }) {
  const conflicts = m.mappings.filter((x) => x.conflict);
  return (
    <div className="grid gap-4 xl:grid-cols-3">
      <Panel title="IP-to-MAC mappings" description={`${conflicts.length} conflicting mapping(s)`} className="xl:col-span-2">
        <DataTable rows={m.mappings} columns={mappingCols} rowId={(r) => r.ip} pageSize={8} dense initialSort={{ key: "conflict", dir: "asc" }} />
      </Panel>
      <Panel title="Gateway mapping changes" description={`Protected gateway ${m.config.gateway_ip}`}>
        {m.gateway_changes.length === 0 ? (
          <EmptyState>No gateway changes observed</EmptyState>
        ) : (
          <ol className="space-y-3">
            {m.gateway_changes.map((g) => {
              const trusted = g.new_mac.toLowerCase() === m.config.gateway_mac.toLowerCase();
              return (
                <li key={g.timestamp} className="rounded-md border bg-surface-raised p-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <Mono className="text-muted-foreground">{fmtDateTime(g.timestamp)}</Mono>
                    {trusted ? <Tag tone="success">Restored</Tag> : <Tag tone="critical">Untrusted MAC</Tag>}
                  </div>
                  <p className="mt-2 font-mono">
                    {g.previous_mac} → <span className={trusted ? "text-success" : "text-sev-critical"}>{g.new_mac}</span>
                  </p>
                </li>
              );
            })}
          </ol>
        )}
      </Panel>
    </div>
  );
}

function RogueDhcp({ m }: { m: RogueDhcpModule }) {
  type Msg = RogueDhcpModule["dhcp_messages"][number];
  const msgCols: Column<Msg>[] = [
    { key: "ts", header: "Time", value: (r) => r.timestamp, sortable: true, cell: (r) => <Mono>{fmtTime(r.timestamp)}</Mono> },
    { key: "type", header: "Message", value: (r) => r.type, sortable: true, cell: (r) => <Mono>DHCP{r.type}</Mono> },
    { key: "mac", header: "Source MAC", value: (r) => r.src_mac, mono: true },
    { key: "srv", header: "Server IP", value: (r) => r.server_ip, mono: true },
    { key: "auth", header: "Server", value: (r) => String(r.authorized), cell: (r) => (r.authorized === null ? <span className="text-muted-foreground">client</span> : r.authorized ? <Tag tone="success">Authorised</Tag> : <Tag tone="critical">Unauthorised</Tag>) },
  ];
  return (
    <div className="space-y-4">
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Authorised DHCP servers">
          {m.authorized_servers.length === 0 ? (
            <EmptyState>None configured</EmptyState>
          ) : (
            <ul className="divide-y">
              {m.authorized_servers.map((s) => (
                <li key={s.ip} className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm">
                  <Mono>{s.ip}</Mono>
                  <Mono className="text-muted-foreground">{s.mac}</Mono>
                  <span className="text-xs text-muted-foreground">last offer {fmtTime(s.last_offer)}</span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
        <Panel title="Detected unauthorised servers" actions={m.unauthorized_servers.length > 0 ? <Tag tone="critical">{m.unauthorized_servers.length} rogue</Tag> : undefined}>
          {m.unauthorized_servers.length === 0 ? (
            <EmptyState>No unauthorised DHCP servers seen</EmptyState>
          ) : (
            <ul className="divide-y">
              {m.unauthorized_servers.map((s) => (
                <li key={s.ip} className="grid grid-cols-2 gap-2 py-2 text-sm sm:grid-cols-4">
                  <Mono className="text-sev-critical">{s.ip}</Mono>
                  <Mono>{s.mac}</Mono>
                  <span className="text-xs text-muted-foreground">first seen {fmtTime(s.first_seen)}</span>
                  <span className="text-xs text-muted-foreground">{s.offers} offers</span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
      <Panel title="DHCP events" description="Recent DHCP messages on the monitored segment">
        <DataTable rows={m.dhcp_messages} columns={msgCols} rowId={(r) => `${r.timestamp}-${r.type}-${r.src_mac}`} pageSize={8} dense />
      </Panel>
    </div>
  );
}

const bpduCols: Column<BpduRecord>[] = [
  { key: "ts", header: "Time", value: (r) => r.timestamp, sortable: true, cell: (r) => <Mono>{fmtTime(r.timestamp)}</Mono> },
  { key: "src", header: "Source MAC", value: (r) => r.src_mac, mono: true },
  { key: "root", header: "Root bridge ID", value: (r) => r.root_bridge_id, mono: true },
  { key: "port", header: "Port", value: (r) => r.port_id, mono: true },
  { key: "cost", header: "Path cost", value: (r) => r.path_cost, sortable: true },
  { key: "flags", header: "Flags", value: (r) => r.flags },
  { key: "exp", header: "Assessment", value: (r) => String(r.expected), sortable: true, cell: (r) => (r.expected ? <Tag tone="success">Expected</Tag> : <Tag tone="critical">Suspicious</Tag>) },
];

function Stp({ m }: { m: StpModule }) {
  if (!m.stp_available) {
    return (
      <Panel title="STP information">
        <EmptyState>No BPDUs are visible on the capture interface. Connect the sensor to a switch port that forwards STP to enable this module.</EmptyState>
      </Panel>
    );
  }
  const changed = m.current_root_bridge_id !== m.config.expected_root_bridge_id;
  return (
    <div className="space-y-4">
      <div className="grid gap-4 lg:grid-cols-3">
        <Panel title="Root bridge">
          <KeyValue
            className="sm:grid-cols-1"
            items={[
              { label: "Expected root", value: <Mono>{m.config.expected_root_bridge_id}</Mono> },
              { label: "Current root", value: <Mono className={changed ? "text-sev-critical" : "text-success"}>{m.current_root_bridge_id ?? "—"}</Mono> },
              { label: "Unexpected bridge info", value: <Mono>{m.bpdus.filter((b) => !b.expected).length} BPDUs</Mono> },
            ]}
          />
        </Panel>
        <Panel title="Root bridge changes" className="lg:col-span-2">
          {m.root_changes.length === 0 ? (
            <EmptyState>No root bridge changes recorded</EmptyState>
          ) : (
            <ul className="divide-y text-sm">
              {m.root_changes.map((c) => (
                <li key={c.timestamp} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2">
                  <Mono className="text-muted-foreground">{fmtDateTime(c.timestamp)}</Mono>
                  <Mono>{c.previous_root}</Mono>
                  <span className="text-muted-foreground">→</span>
                  <Mono className={c.new_root === m.config.expected_root_bridge_id ? "text-success" : "text-sev-critical"}>{c.new_root}</Mono>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
      <Panel title="BPDU events" description="Received BPDUs and their assessment">
        <DataTable rows={m.bpdus} columns={bpduCols} rowId={(r) => `${r.timestamp}-${r.src_mac}`} pageSize={8} dense />
      </Panel>
    </div>
  );
}
