import { createFileRoute } from "@tanstack/react-router";
import { Clock, History, Plus, ShieldAlert, ShieldCheck, ShieldX, Trash2 } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { DemoTag, Mono, OutcomeBadge, Tag } from "@/components/lg/badges";
import { DataTable, type Column } from "@/components/lg/data-table";
import { MitigationDialog } from "@/components/lg/mitigation-dialog";
import { KeyValue, PageHeader, Panel, StatCard } from "@/components/lg/panel";
import { QueryGate } from "@/components/lg/query-gate";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { useMitigations, useRemoveMitigation } from "@/hooks/use-layerguard";
import type { Mitigation, MitigationStatus } from "@/lib/api/types";
import { ATTACK_LABEL, fmtDateTime, fmtNumber } from "@/lib/format";
import { ACTION_LABEL, mitigationOutcome } from "@/lib/mitigation";
import { useMode } from "@/lib/mode-context";

export const Route = createFileRoute("/mitigation")({
  head: () => ({
    meta: [
      { title: "Mitigation Center · LayerGuard" },
      { name: "description", content: "Request, remove and audit backend-confirmed Layer 2 mitigations." },
      { property: "og:title", content: "Mitigation Center · LayerGuard" },
      { property: "og:description", content: "Backend-confirmed Layer 2 mitigation management and history." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: MitigationPage,
});

const STATUS_TONE: Record<MitigationStatus, "primary" | "success" | "critical" | "warning" | "muted" | "demo"> = {
  pending: "warning",
  active: "success",
  failed: "critical",
  removing: "warning",
  removed: "muted",
  not_executed: "demo",
};

function MitigationPage() {
  const { mode, connection } = useMode();
  const mitigations = useMitigations();
  const remove = useRemoveMitigation();
  const [dialogOpen, setDialogOpen] = useState(false);
  const [historyItem, setHistoryItem] = useState<Mitigation | null>(null);

  const liveOffline = mode === "live" && connection !== "online";
  const rows = mitigations.data ?? [];
  const confirmedActive = rows.filter((m) => mitigationOutcome(m) === "confirmed_success" && m.status === "active").length;
  const failedCount = rows.filter((m) => mitigationOutcome(m) === "confirmed_failure").length;
  const pendingOrDemo = rows.filter((m) => {
    const o = mitigationOutcome(m);
    return o === "awaiting_confirmation" || o === "not_executed";
  }).length;

  const handleRemove = async (m: Mitigation) => {
    try {
      const res = await remove.mutateAsync(m.id);
      if (mode === "demo") {
        toast.warning("Demo Mode: removal was not executed", { description: "No firewall or switch rule was modified." });
      } else if (res && res.status === "removed" && res.executed_by_backend) {
        toast.success(`Backend confirmed removal of ${m.id}`);
      } else {
        toast.info(`Removal requested for ${m.id}`, { description: "Awaiting backend confirmation." });
      }
    } catch (e) {
      toast.error("Mitigation removal failed", { description: (e as Error).message });
    }
  };

  const columns: Column<Mitigation>[] = [
    { key: "id", header: "ID", value: (m) => m.id, sortable: true, mono: true },
    {
      key: "source",
      header: "Suspicious source",
      value: (m) => `${m.target_mac} ${m.target_ip ?? ""}`,
      cell: (m) => (
        <div className="flex flex-col">
          <Mono>{m.target_mac}</Mono>
          <Mono className="text-muted-foreground">{m.target_ip ?? "no IP"}</Mono>
        </div>
      ),
    },
    { key: "attack", header: "Attack type", value: (m) => ATTACK_LABEL[m.attack_type], sortable: true },
    { key: "evidence", header: "Detection evidence", value: (m) => m.evidence, cell: (m) => <span className="block max-w-[260px] truncate">{m.evidence || "—"}</span> },
    { key: "action", header: "Action performed", value: (m) => ACTION_LABEL[m.action], sortable: true },
    { key: "status", header: "Status", value: (m) => m.status, sortable: true, cell: (m) => <Tag tone={STATUS_TONE[m.status]}>{m.status.replace("_", " ")}</Tag> },
    {
      key: "ts",
      header: "Timestamp",
      value: (m) => m.confirmed_at ?? m.requested_at,
      sortable: true,
      cell: (m) => (
        <div className="flex flex-col text-xs">
          <Mono>{fmtDateTime(m.requested_at)}</Mono>
          {m.confirmed_at && <span className="text-[11px] text-muted-foreground">confirmed {fmtDateTime(m.confirmed_at)}</span>}
        </div>
      ),
    },
    { key: "result", header: "Backend result", value: (m) => mitigationOutcome(m), cell: (m) => <OutcomeBadge outcome={mitigationOutcome(m)} /> },
    {
      key: "controls",
      header: "Controls",
      cell: (m) => (
        <div className="flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
          <Button size="sm" variant="ghost" className="h-7 px-2 text-xs" onClick={() => setHistoryItem(m)}>
            <History className="size-3.5" /> History
          </Button>
          <Button
            size="sm"
            variant="outline"
            className="h-7 px-2 text-xs"
            disabled={liveOffline || remove.isPending || m.status === "removed" || m.status === "failed"}
            onClick={() => handleRemove(m)}
          >
            <Trash2 className="size-3.5" /> Remove
          </Button>
        </div>
      ),
    },
  ];

  return (
    <>
      <PageHeader
        eyebrow="Response"
        title="Mitigation Center"
        description="Manage Layer 2 containment rules. Outcomes reflect only explicit confirmation returned by the Python backend."
        actions={
          <Button size="sm" onClick={() => setDialogOpen(true)} disabled={liveOffline}>
            <Plus className="size-4" /> Initiate mitigation
          </Button>
        }
      />
      <div className="space-y-4">
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <StatCard label="Total records" value={mitigations.data ? fmtNumber(rows.length) : "—"} icon={<ShieldAlert className="size-3.5" />} />
          <StatCard label="Confirmed active" value={mitigations.data ? fmtNumber(confirmedActive) : "—"} tone="success" icon={<ShieldCheck className="size-3.5" />} sub="backend-confirmed" />
          <StatCard label="Confirmed failed" value={mitigations.data ? fmtNumber(failedCount) : "—"} tone="critical" icon={<ShieldX className="size-3.5" />} />
          <StatCard label="Pending / unexecuted" value={mitigations.data ? fmtNumber(pendingOrDemo) : "—"} icon={<Clock className="size-3.5" />} />
        </div>

        <Panel title="Mitigation records" description="Click any row or History to inspect the backend confirmation timeline">
          <QueryGate query={mitigations}>
            {(list) => (
              <DataTable
                rows={list}
                columns={columns}
                rowId={(m) => m.id}
                pageSize={12}
                dense
                initialSort={{ key: "ts", dir: "desc" }}
                searchPlaceholder="Search ID, MAC, IP, action…"
                onRowClick={setHistoryItem}
                emptyText="No mitigation records"
              />
            )}
          </QueryGate>
        </Panel>
      </div>

      <MitigationDialog open={dialogOpen} onOpenChange={setDialogOpen} target={null} />

      <Sheet open={!!historyItem} onOpenChange={(o) => !o && setHistoryItem(null)}>
        <SheetContent className="w-full overflow-y-auto sm:max-w-lg">
          {historyItem && (
            <>
              <SheetHeader className="text-left">
                <div className="flex flex-wrap items-center gap-2">
                  <OutcomeBadge outcome={mitigationOutcome(historyItem)} />
                  <Tag tone={STATUS_TONE[historyItem.status]}>{historyItem.status.replace("_", " ")}</Tag>
                  {mode === "demo" && <DemoTag />}
                </div>
                <SheetTitle className="text-lg">
                  Mitigation <Mono className="text-base">{historyItem.id}</Mono>
                </SheetTitle>
                <SheetDescription>{historyItem.result_message}</SheetDescription>
              </SheetHeader>
              <div className="mt-6 space-y-5">
                <KeyValue
                  items={[
                    { label: "Target MAC", value: <Mono>{historyItem.target_mac}</Mono> },
                    { label: "Target IP", value: <Mono>{historyItem.target_ip ?? "—"}</Mono> },
                    { label: "Attack type", value: ATTACK_LABEL[historyItem.attack_type] },
                    { label: "Action", value: ACTION_LABEL[historyItem.action] },
                    { label: "Requested at", value: <Mono>{fmtDateTime(historyItem.requested_at)}</Mono> },
                    { label: "Confirmed at", value: <Mono>{fmtDateTime(historyItem.confirmed_at)}</Mono> },
                    { label: "Executed by backend", value: historyItem.executed_by_backend ? "Yes" : "No" },
                    { label: "Linked alert", value: <Mono>{historyItem.alert_id ?? "—"}</Mono> },
                  ]}
                />
                {historyItem.evidence && (
                  <div>
                    <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-muted-foreground">Detection evidence</h3>
                    <p className="rounded-md border bg-surface-raised p-3 text-xs text-foreground">{historyItem.evidence}</p>
                  </div>
                )}
                <div>
                  <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">Mitigation history</h3>
                  <ol className="space-y-2">
                    {historyItem.history.map((h, i) => (
                      <li key={`${h.timestamp}-${i}`} className="rounded-md border bg-surface-raised p-3 text-xs">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium uppercase tracking-wide text-primary">{h.event.replace("_", " ")}</span>
                          <Mono className="text-muted-foreground">{fmtDateTime(h.timestamp)}</Mono>
                        </div>
                        <p className="mt-1 text-foreground">{h.message}</p>
                      </li>
                    ))}
                  </ol>
                </div>
              </div>
            </>
          )}
        </SheetContent>
      </Sheet>
    </>
  );
}