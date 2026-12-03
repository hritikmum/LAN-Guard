import type { EvidenceItem } from "@/lib/api/types";

export function EvidenceList({ items }: { items: EvidenceItem[] }) {
  if (!items.length) return <p className="text-xs text-muted-foreground">No evidence fields supplied.</p>;
  return (
    <div className="overflow-hidden rounded-md border">
      <table className="w-full text-sm">
        <tbody>
          {items.map((e, i) => (
            <tr key={`${e.label}-${i}`} className="border-b last:border-b-0">
              <th className="w-2/5 bg-surface-raised px-3 py-1.5 text-left text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
                {e.label}
              </th>
              <td className="break-all px-3 py-1.5 font-mono text-[12px] text-foreground">{e.value}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
