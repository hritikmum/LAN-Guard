import { createFileRoute } from "@tanstack/react-router";
import { Pause, Play } from "lucide-react";
import { useMemo, useState } from "react";

import { ClassificationBadge, Mono } from "@/components/lg/badges";
import { DataTable, type Column } from "@/components/lg/data-table";
import { PageHeader, Panel } from "@/components/lg/panel";
import { QueryGate } from "@/components/lg/query-gate";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useTraffic } from "@/hooks/use-layerguard";
import type { Classification, TrafficPacket } from "@/lib/api/types";
import { fmtTime } from "@/lib/format";

export const Route = createFileRoute("/traffic")({
  head: () => ({
    meta: [
      { title: "Live Network Traffic · LayerGuard" },
      { name: "description", content: "Captured Layer 2 frames with MAC, IP, protocol, VLAN and classification." },
      { property: "og:title", content: "Live Network Traffic · LayerGuard" },
      { property: "og:description", content: "Searchable, filterable table of captured LAN frames." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: TrafficPage,
});

const columns: Column<TrafficPacket>[] = [
  { key: "ts", header: "Timestamp", value: (p) => p.timestamp, sortable: true, cell: (p) => <Mono>{fmtTime(p.timestamp)}.{new Date(p.timestamp).getMilliseconds().toString().padStart(3, "0")}</Mono> },
  { key: "smac", header: "Source MAC", value: (p) => p.src_mac, sortable: true, mono: true },
  { key: "dmac", header: "Destination MAC", value: (p) => p.dst_mac, sortable: true, mono: true },
  { key: "sip", header: "Source IP", value: (p) => p.src_ip, sortable: true, mono: true },
  { key: "dip", header: "Destination IP", value: (p) => p.dst_ip, sortable: true, mono: true },
  { key: "proto", header: "Protocol", value: (p) => p.protocol, sortable: true },
  { key: "size", header: "Size (B)", value: (p) => p.size, sortable: true, className: "text-right tabular" },
  { key: "vlan", header: "VLAN", value: (p) => p.vlan, sortable: true, cell: (p) => (p.vlan === null ? "—" : p.vlan) },
  { key: "class", header: "Classification", value: (p) => p.classification, sortable: true, cell: (p) => <ClassificationBadge value={p.classification} /> },
];

function TrafficPage() {
  const [paused, setPaused] = useState(false);
  const traffic = useTraffic(paused);
  const [proto, setProto] = useState("all");
  const [cls, setCls] = useState<"all" | Classification>("all");
  const [vlan, setVlan] = useState("all");

  const data = traffic.data;
  const protocols = useMemo(() => Array.from(new Set((data ?? []).map((p) => p.protocol))).sort(), [data]);
  const vlans = useMemo(() => Array.from(new Set((data ?? []).map((p) => (p.vlan === null ? "untagged" : String(p.vlan))))).sort(), [data]);

  const filter = (rows: TrafficPacket[]) =>
    rows.filter(
      (p) =>
        (proto === "all" || p.protocol === proto) &&
        (cls === "all" || p.classification === cls) &&
        (vlan === "all" || (vlan === "untagged" ? p.vlan === null : String(p.vlan) === vlan)),
    );

  return (
    <>
      <PageHeader
        eyebrow="Capture"
        title="Live Network Traffic"
        description="Most recent frames reported by the capture engine. Refreshes automatically; pause to inspect."
        actions={
          <Button variant={paused ? "default" : "outline"} size="sm" onClick={() => setPaused((p) => !p)}>
            {paused ? <Play className="size-4" /> : <Pause className="size-4" />}
            {paused ? "Resume updates" : "Pause updates"}
          </Button>
        }
      />
      <Panel title="Captured frames" description={paused ? "Updates paused" : "Auto-refreshing"}>
        <QueryGate query={traffic}>
          {(rows) => (
            <DataTable
              rows={filter(rows)}
              columns={columns}
              rowId={(p) => p.id}
              pageSize={20}
              dense
              searchPlaceholder="Search MAC, IP, protocol…"
              toolbar={
                <div className="flex flex-wrap gap-2">
                  <Select value={proto} onValueChange={setProto}>
                    <SelectTrigger className="h-8 w-[130px] text-xs" aria-label="Protocol filter">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All protocols</SelectItem>
                      {protocols.map((p) => (
                        <SelectItem key={p} value={p}>
                          {p}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Select value={cls} onValueChange={(v) => setCls(v as typeof cls)}>
                    <SelectTrigger className="h-8 w-[150px] text-xs" aria-label="Classification filter">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All classifications</SelectItem>
                      <SelectItem value="normal">Normal</SelectItem>
                      <SelectItem value="suspicious">Suspicious</SelectItem>
                      <SelectItem value="malicious">Malicious</SelectItem>
                    </SelectContent>
                  </Select>
                  <Select value={vlan} onValueChange={setVlan}>
                    <SelectTrigger className="h-8 w-[120px] text-xs" aria-label="VLAN filter">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All VLANs</SelectItem>
                      {vlans.map((v) => (
                        <SelectItem key={v} value={v}>
                          {v === "untagged" ? "Untagged" : `VLAN ${v}`}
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
    </>
  );
}
