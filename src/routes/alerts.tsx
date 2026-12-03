import { createFileRoute } from "@tanstack/react-router";
import { Bell, ShieldAlert, Siren, TriangleAlert } from "lucide-react";
import { useState } from "react";

import { AlertDrawer } from "@/components/lg/alert-drawer";
import { AlertStatusBadge, Mono, SeverityBadge } from "@/components/lg/badges";
import { DataTable, type Column } from "@/components/lg/data-table";
import { PageHeader, Panel, StatCard } from "@/components/lg/panel";
import { QueryGate } from "@/components/lg/query-gate";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useAlerts } from "@/hooks/use-layerguard";
import { ATTACK_TYPES, SEVERITIES, type AlertStatus, type AttackType, type SecurityAlert, type Severity } from "@/lib/api/types";
import { ALERT_STATUS_LABEL, ATTACK_LABEL, SEVERITY_LABEL, fmtDateTime, fmtNumber } from "@/lib/format";

export const Route = createFileRoute("/alerts")({
  head: () => ({
    meta: [
      { title: "Security Alerts · LayerGuard" },
      { name: "description", content: "Layer 2 security alerts with attack type, source MAC/IP, severity, reason and detection evidence." },
      { property: "og:title", content: "Security Alerts · LayerGuard" },
      { property: "og:description", content: "Inspect Layer 2 security alerts and detection evidence." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: AlertsPage,
});

const STATUSES: AlertStatus[] = ["open", "acknowledged", "mitigated", "resolved", "false_positive"];

const columns: Column<SecurityAlert>[] = [
  { key: "id", header: "Event ID", value: (a) => a.id, sortable: true, mono: true },
  { key: "ts", header: "Timestamp", value: (a) => a.timestamp, sortable: true, cell: (a) => <Mono>{fmtDateTime(a.timestamp)}</Mono> },
  { key: "attack", header: "Attack type", value: (a) => ATTACK_LABEL[a.attack_type], sortable: true },
  { key: "ip", header: "Source IP", value: (a) => a.src_ip, sortable: true, mono: true },
  { key: "mac", header: "Source MAC", value: (a) => a.src_mac, sortable: true, mono: true },
  { key: "sev", header: "Severity", value: (a) => a.severity, sortable: true, cell: (a) => <SeverityBadge severity={a.severity} /> },
  { key: "reason", header: "Detection reason", value: (a) => a.reason, cell: (a) => <span className="block max-w-[340px] truncate">{a.reason}</span> },
  { key: "status", header: "Status", value: (a) => a.status, sortable: true, cell: (a) => <AlertStatusBadge status={a.status} /> },
];

function AlertsPage() {
  const alerts = useAlerts();
  const [selected, setSelected] = useState<SecurityAlert | null>(null);
  const [attack, setAttack] = useState<"all" | AttackType>("all");
  const [severity, setSeverity] = useState<"all" | Severity>("all");
  const [status, setStatus] = useState<"all" | AlertStatus>("all");

  const rows = alerts.data ?? [];
  const openCount = rows.filter((a) => a.status === "open").length;
  const criticalCount = rows.filter((a) => a.severity === "critical").length;
  const highCount = rows.filter((a) => a.severity === "high").length;

  const filter = (list: SecurityAlert[]) =>
    list.filter(
      (a) =>
        (attack === "all" || a.attack_type === attack) &&
        (severity === "all" || a.severity === severity) &&
        (status === "all" || a.status === status),
    );

  return (
    <>
      <PageHeader
        eyebrow="Detection log"
        title="Security Alerts"
        description="Layer 2 anomaly events raised by the detection modules. Select any row to inspect detection evidence and initiate mitigation."
      />
      <div className="space-y-4">
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <StatCard label="Total alerts" value={alerts.data ? fmtNumber(rows.length) : "—"} icon={<Bell className="size-3.5" />} />
          <StatCard label="Open alerts" value={alerts.data ? fmtNumber(openCount) : "—"} tone="primary" icon={<ShieldAlert className="size-3.5" />} />
          <StatCard label="Critical" value={alerts.data ? fmtNumber(criticalCount) : "—"} tone="critical" icon={<Siren className="size-3.5" />} />
          <StatCard label="High" value={alerts.data ? fmtNumber(highCount) : "—"} tone="high" icon={<TriangleAlert className="size-3.5" />} />
        </div>

        <Panel title="Alert feed" description="Click any alert row to open the evidence drawer">
          <QueryGate query={alerts}>
            {(list) => (
              <DataTable
                rows={filter(list)}
                columns={columns}
                rowId={(a) => a.id}
                pageSize={15}
                dense
                initialSort={{ key: "ts", dir: "desc" }}
                searchPlaceholder="Search ID, MAC, IP, reason…"
                onRowClick={setSelected}
                emptyText="No alerts match the current filters"
                toolbar={
                  <div className="flex flex-wrap gap-2">
                    <Select value={attack} onValueChange={(v) => setAttack(v as typeof attack)}>
                      <SelectTrigger className="h-8 w-[160px] text-xs" aria-label="Attack type filter">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All attack types</SelectItem>
                        {ATTACK_TYPES.map((t) => (
                          <SelectItem key={t} value={t}>
                            {ATTACK_LABEL[t]}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <Select value={severity} onValueChange={(v) => setSeverity(v as typeof severity)}>
                      <SelectTrigger className="h-8 w-[135px] text-xs" aria-label="Severity filter">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All severities</SelectItem>
                        {SEVERITIES.map((s) => (
                          <SelectItem key={s} value={s}>
                            {SEVERITY_LABEL[s]}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <Select value={status} onValueChange={(v) => setStatus(v as typeof status)}>
                      <SelectTrigger className="h-8 w-[145px] text-xs" aria-label="Status filter">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All statuses</SelectItem>
                        {STATUSES.map((s) => (
                          <SelectItem key={s} value={s}>
                            {ALERT_STATUS_LABEL[s]}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                }
              />
            )}
          </QueryGate>
        </Panel>
      </div>
      <AlertDrawer alert={selected} onOpenChange={(o) => !o && setSelected(null)} />
    </>
  );
}