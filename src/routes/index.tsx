import { createFileRoute, Link } from "@tanstack/react-router";
import { Activity, Bell, Cpu, Gauge, ShieldCheck, Siren, TriangleAlert } from "lucide-react";
import { useState } from "react";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart, Tooltip, XAxis, YAxis } from "recharts";

import { AlertStatusBadge, Mono, SeverityBadge, Tag } from "@/components/lg/badges";
import { ATTACK_COLORS, ChartBox, SEVERITY_COLORS, chartAxis, gridProps, tooltipProps } from "@/components/lg/charts";
import { AlertDrawer } from "@/components/lg/alert-drawer";
import { DataTable, type Column } from "@/components/lg/data-table";
import { PageHeader, Panel, StatCard } from "@/components/lg/panel";
import { BackendOffline, QueryGate } from "@/components/lg/query-gate";
import { Button } from "@/components/ui/button";
import { useAlerts, useMetrics } from "@/hooks/use-layerguard";
import type { SecurityAlert } from "@/lib/api/types";
import { ATTACK_LABEL, fmtDuration, fmtNumber, fmtTime } from "@/lib/format";
import { useMode } from "@/lib/mode-context";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "Dashboard · LayerGuard LAN Security Monitoring" },
      { name: "description", content: "Monitoring status, packet capture, alerts and mitigations for the Layer 2 security framework." },
      { property: "og:title", content: "LayerGuard Dashboard" },
      { property: "og:description", content: "Overview of Layer 2 attack detection and mitigation in the test network." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: Dashboard,
});

const alertColumns: Column<SecurityAlert>[] = [
  { key: "id", header: "Event", value: (a) => a.id, mono: true },
  { key: "ts", header: "Time", value: (a) => a.timestamp, cell: (a) => <Mono>{fmtTime(a.timestamp)}</Mono> },
  { key: "type", header: "Attack", value: (a) => ATTACK_LABEL[a.attack_type] },
  { key: "mac", header: "Source MAC", value: (a) => a.src_mac, mono: true },
  { key: "sev", header: "Severity", value: (a) => a.severity, cell: (a) => <SeverityBadge severity={a.severity} /> },
  { key: "status", header: "Status", value: (a) => a.status, cell: (a) => <AlertStatusBadge status={a.status} /> },
];

function StatusStrip() {
  const { mode, connection, status } = useMode();
  const monitoring =
    mode === "demo"
      ? { tone: "demo" as const, label: "Not capturing (demo)" }
      : connection !== "online"
        ? { tone: "muted" as const, label: "Unknown — backend offline" }
        : status?.monitoring
          ? { tone: "success" as const, label: "Capturing" }
          : { tone: "warning" as const, label: "Capture stopped" };
  const backend =
    connection === "online"
      ? { tone: "success" as const, label: `Online · v${status?.backend_version ?? "?"}` }
      : connection === "demo"
        ? { tone: "demo" as const, label: "Not connected (Demo Mode)" }
        : { tone: "critical" as const, label: connection === "not_configured" ? "Not configured" : connection === "connecting" ? "Connecting…" : "Backend Offline" };

  return (
    <div className="panel grid grid-cols-1 divide-y sm:grid-cols-3 sm:divide-x sm:divide-y-0">
      <div className="px-4 py-3">
        <p className="text-[11px] uppercase tracking-wider text-muted-foreground">Monitoring status</p>
        <div className="mt-1.5">
          <Tag tone={monitoring.tone} dot>
            {monitoring.label}
          </Tag>
        </div>
      </div>
      <div className="px-4 py-3">
        <p className="text-[11px] uppercase tracking-wider text-muted-foreground">Backend connection</p>
        <div className="mt-1.5">
          <Tag tone={backend.tone} dot>
            {backend.label}
          </Tag>
        </div>
      </div>
      <div className="px-4 py-3">
        <p className="text-[11px] uppercase tracking-wider text-muted-foreground">Network interface</p>
        <p className="mt-1 truncate font-mono text-sm text-foreground">
          {status?.interface ?? "—"}
          {status && <span className="ml-2 text-xs text-muted-foreground">uptime {fmtDuration(status.uptime_seconds)}</span>}
        </p>
      </div>
    </div>
  );
}

function Dashboard() {
  const { mode, connection } = useMode();
  const metrics = useMetrics();
  const alerts = useAlerts();
  const [selected, setSelected] = useState<SecurityAlert | null>(null);
  const offline = mode === "live" && connection !== "online";
  const m = metrics.data;
  const v = (n: number | undefined, d = 0) => (offline || n === undefined ? "—" : fmtNumber(n, d));

  return (
    <>
      <PageHeader
        eyebrow="Overview"
        title="Security Operations Dashboard"
        description="Layer 2 attack detection and mitigation across the isolated enterprise test LAN."
        actions={
          <Button asChild variant="outline" size="sm">
            <Link to="/alerts">
              <Bell className="size-4" /> All alerts
            </Link>
          </Button>
        }
      />
      <div className="space-y-4">
        <StatusStrip />
        {offline && (
          <div className="panel">
            <BackendOffline compact />
          </div>
        )}
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-7">
          <StatCard label="Packets captured" value={v(m?.packets_captured)} icon={<Activity className="size-3.5" />} />
          <StatCard label="Packets / sec" value={v(m?.packets_per_second)} tone="primary" icon={<Gauge className="size-3.5" />} />
          <StatCard label="Total alerts" value={v(m?.total_alerts)} icon={<Bell className="size-3.5" />} />
          <StatCard label="Critical" value={v(m?.alerts_by_severity.critical)} tone="critical" icon={<Siren className="size-3.5" />} />
          <StatCard label="High" value={v(m?.alerts_by_severity.high)} tone="high" icon={<TriangleAlert className="size-3.5" />} />
          <StatCard label="Active mitigations" value={v(m?.active_mitigations)} tone="success" icon={<ShieldCheck className="size-3.5" />} sub="backend-confirmed" />
          <StatCard label="Detected devices" value={v(m?.detected_devices)} icon={<Cpu className="size-3.5" />} />
        </div>

        <div className="grid gap-4 xl:grid-cols-3">
          <Panel title="Traffic timeline" description="Packets per minute, last 30 minutes" className="xl:col-span-2">
            <QueryGate query={metrics} compact>
              {(d) => (
                <ChartBox height={240}>
                  <AreaChart data={d.traffic_timeline} margin={{ left: -12, right: 8, top: 8 }}>
                    <defs>
                      <linearGradient id="trafficFill" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="var(--chart-1)" stopOpacity={0.35} />
                        <stop offset="100%" stopColor="var(--chart-1)" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid {...gridProps} />
                    <XAxis dataKey="timestamp" tickFormatter={(t) => fmtTime(t).slice(0, 5)} {...chartAxis} minTickGap={30} />
                    <YAxis {...chartAxis} width={48} />
                    <Tooltip {...tooltipProps((l) => fmtTime(String(l)))} />
                    <Area type="monotone" dataKey="packets" name="Packets" stroke="var(--chart-1)" strokeWidth={1.5} fill="url(#trafficFill)" isAnimationActive={false} />
                  </AreaChart>
                </ChartBox>
              )}
            </QueryGate>
          </Panel>
          <Panel title="Attack distribution" description="Alerts by Layer 2 attack type">
            <QueryGate query={metrics} compact>
              {(d) => (
                <ChartBox height={240}>
                  <PieChart>
                    <Pie
                      data={d.attack_distribution.map((x) => ({ ...x, name: ATTACK_LABEL[x.attack_type] }))}
                      dataKey="count"
                      nameKey="name"
                      innerRadius={52}
                      outerRadius={84}
                      paddingAngle={2}
                      stroke="var(--card)"
                      isAnimationActive={false}
                    >
                      {d.attack_distribution.map((x) => (
                        <Cell key={x.attack_type} fill={ATTACK_COLORS[x.attack_type]} />
                      ))}
                    </Pie>
                    <Tooltip {...tooltipProps()} />
                    <Legend iconType="square" iconSize={8} wrapperStyle={{ fontSize: 11, color: "var(--muted-foreground)" }} />
                  </PieChart>
                </ChartBox>
              )}
            </QueryGate>
          </Panel>
        </div>

        <div className="grid gap-4 xl:grid-cols-3">
          <Panel title="Security events" description="Alerts per 30-minute window by severity">
            <QueryGate query={metrics} compact>
              {(d) => (
                <ChartBox height={260}>
                  <BarChart data={d.events_timeline} margin={{ left: -20, right: 4, top: 8 }}>
                    <CartesianGrid {...gridProps} />
                    <XAxis dataKey="timestamp" tickFormatter={(t) => fmtTime(t).slice(0, 5)} {...chartAxis} minTickGap={20} />
                    <YAxis {...chartAxis} allowDecimals={false} width={40} />
                    <Tooltip {...tooltipProps((l) => fmtTime(String(l)))} />
                    {(["critical", "high", "medium", "low"] as const).map((s) => (
                      <Bar key={s} dataKey={s} name={s.charAt(0).toUpperCase() + s.slice(1)} stackId="a" fill={SEVERITY_COLORS[s]} isAnimationActive={false} />
                    ))}
                  </BarChart>
                </ChartBox>
              )}
            </QueryGate>
          </Panel>
          <Panel
            title="Recent alerts"
            description="Click a row to inspect detection evidence"
            className="xl:col-span-2"
            actions={
              <Button asChild variant="ghost" size="sm">
                <Link to="/alerts">View all</Link>
              </Button>
            }
          >
            <QueryGate query={alerts} compact>
              {(rows) => (
                <DataTable rows={rows.slice(0, 8)} columns={alertColumns} rowId={(a) => a.id} searchable={false} pageSize={8} onRowClick={setSelected} dense />
              )}
            </QueryGate>
          </Panel>
        </div>
      </div>
      <AlertDrawer alert={selected} onOpenChange={(o) => !o && setSelected(null)} />
    </>
  );
}
