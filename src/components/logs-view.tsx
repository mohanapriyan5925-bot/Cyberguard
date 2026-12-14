import { Button, SeverityBadge } from "@/components/bits";
import { FlowDetail } from "@/components/flow-detail";
import { PageHeader } from "@/components/page-header";
import { ACTION_LABEL, cn, formatStamp, headlineFor } from "@/lib/format";
import { dashboardOf } from "@/lib/metrics";
import { useCyber } from "@/lib/store";
import { useEffect, useMemo, useState } from "react";

type Tab = "all" | "allowed" | "flagged" | "blocked";

const TABS: Array<{ id: Tab; label: string }> = [
  { id: "all", label: "All" },
  { id: "allowed", label: "Allowed" },
  { id: "flagged", label: "Flagged" },
  { id: "blocked", label: "Blocked" },
];

export function LogsView() {
  const flows = useCyber((state) => state.flows);
  const clock = useCyber((state) => state.clock);
  const selectedId = useCyber((state) => state.selectedId);
  const select = useCyber((state) => state.select);
  const markRead = useCyber((state) => state.markRead);
  const logQuery = useCyber((state) => state.logQuery);
  const [tab, setTab] = useState<Tab>("all");
  const [query, setQuery] = useState(logQuery);
  const [limit, setLimit] = useState(30);
  const board = useMemo(() => dashboardOf(flows, clock), [flows, clock]);
  const selected = flows.find((flow) => flow.id === selectedId) ?? null;

  useEffect(() => {
    setQuery(logQuery);
  }, [logQuery]);

  useEffect(() => {
    if (selected && !selected.read) markRead(selected.id);
  }, [selected, markRead]);

  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return [...flows].reverse().filter((flow) => {
      if (tab === "allowed" && flow.verdict !== "normal") return false;
      if (tab === "flagged" && flow.verdict !== "malicious") return false;
      if (tab === "blocked" && flow.action !== "blocked") return false;
      if (!needle) return true;
      return `${flow.srcIp} ${flow.dstIp} ${flow.country} ${flow.protocol} ${flow.family} ${flow.signatures.join(" ")} ${flow.snippet}`
        .toLowerCase()
        .includes(needle);
    });
  }, [flows, tab, query]);

  return (
    <div>
      <PageHeader
        title="Activity Logs"
        subtitle="Allowed flows are written here quietly. Flagged flows stay until you dismiss them."
        status={board.status}
      />
      <div className="mb-4 flex flex-col gap-3 sm:flex-row sm:items-center">
        <div className="flex flex-wrap gap-2">
          {TABS.map((item) => (
            <Button key={item.id} variant={tab === item.id ? "solid" : "ghost"} onClick={() => setTab(item.id)}>
              {item.label}
            </Button>
          ))}
        </div>
        <input
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Search IP, country, signature"
          aria-label="Search logs"
          className="min-h-11 w-full rounded-lg border border-border bg-surface px-3 text-sm sm:max-w-xs"
        />
      </div>
      {selected ? (
        <div className="mb-4">
          <FlowDetail flow={selected} />
        </div>
      ) : null}
      {rows.length === 0 ? (
        <p className="rounded-xl border border-border bg-surface px-4 py-8 text-sm text-muted">
          Nothing in this log yet.
        </p>
      ) : (
        <ul className="flex flex-col gap-2">
          {rows.slice(0, limit).map((flow) => (
            <li key={flow.id}>
              <button
                type="button"
                onClick={() => select(flow.id === selectedId ? null : flow.id)}
                className={cn(
                  "grid w-full gap-1 rounded-xl border bg-surface px-4 py-3 text-left shadow-card",
                  flow.id === selectedId ? "border-brand" : "border-border",
                )}
              >
                <span className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-medium">{headlineFor(flow.signatures, flow.verdict)}</span>
                  <SeverityBadge severity={flow.severity} />
                </span>
                <span className="font-mono text-xs break-all text-muted">
                  {formatStamp(flow.ts)} · {flow.srcIp} → {flow.dstIp}:{flow.dstPort}
                </span>
                <span className="text-xs text-faint">{ACTION_LABEL[flow.action]}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
      {rows.length > limit ? (
        <Button className="mt-3" onClick={() => setLimit((value) => value + 30)}>
          Show more
        </Button>
      ) : null}
    </div>
  );
}
