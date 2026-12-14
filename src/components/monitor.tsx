import { Button, Panel, SeverityBadge } from "@/components/bits";
import { PageHeader } from "@/components/page-header";
import { ACTION_LABEL, cn, formatAgo, headlineFor } from "@/lib/format";
import { dashboardOf } from "@/lib/metrics";
import { craftedFlow } from "@/lib/simulate";
import { useCyber } from "@/lib/store";
import type { Family } from "@/lib/types";
import { useMemo } from "react";

const INJECT: Array<{ family: Family; label: string }> = [
  { family: "exfil", label: "Inject exfil" },
  { family: "flood", label: "Inject flood" },
  { family: "beacon", label: "Inject beacon" },
  { family: "novel", label: "Inject anomaly" },
  { family: "sqli", label: "Inject SQLi" },
];

export function Monitor() {
  const flows = useCyber((state) => state.flows);
  const clock = useCyber((state) => state.clock);
  const live = useCyber((state) => state.live);
  const setLive = useCyber((state) => state.setLive);
  const ingest = useCyber((state) => state.ingest);
  const select = useCyber((state) => state.select);
  const markAllRead = useCyber((state) => state.markAllRead);
  const board = useMemo(() => dashboardOf(flows, clock), [flows, clock]);
  const recent = [...flows].reverse().slice(0, 24);
  const allowed = flows.filter((flow) => flow.action === "allow-log").length;
  const flagged = flows.filter((flow) => flow.verdict === "malicious").length;
  const total = Math.max(1, allowed + flagged);
  const allowDeg = Math.round((allowed / total) * 360);

  return (
    <div>
      <PageHeader
        title="Real-time Monitor"
        subtitle="Normal traffic is allowed and logged. Malicious traffic is alerted and flagged."
        status={board.status}
      />
      <div className="mb-4 flex flex-wrap gap-2">
        <Button variant={live ? "solid" : "ghost"} onClick={() => setLive(!live)}>
          {live ? "Pause live ingest" : "Resume live ingest"}
        </Button>
        {INJECT.map((item) => (
          <Button key={item.family} onClick={() => ingest(craftedFlow(item.family, Date.now()))}>
            {item.label}
          </Button>
        ))}
        <Button variant="quiet" onClick={markAllRead}>
          Mark alerts read
        </Button>
      </div>
      <div className="grid gap-4 lg:grid-cols-[16rem_1fr]">
        <Panel title="This window">
          <div
            className="mx-auto grid size-36 place-items-center rounded-full"
            style={{
              background: `conic-gradient(var(--color-ok) 0deg ${allowDeg}deg, var(--color-brand) ${allowDeg}deg 360deg)`,
            }}
            aria-hidden="true"
          >
            <div className="grid size-24 place-items-center rounded-full bg-surface text-center">
              <span>
                <span className="block text-xl font-semibold tabular-nums">{flows.length}</span>
                <span className="text-xs text-muted">flows</span>
              </span>
            </div>
          </div>
          <dl className="mt-4 flex flex-col gap-2 text-sm">
            <div className="flex justify-between gap-3">
              <dt className="text-muted">Allow and log</dt>
              <dd className="font-mono tabular-nums text-ok">{allowed}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-muted">Alert and flag</dt>
              <dd className="font-mono tabular-nums text-brand">{flagged}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-muted">Blocked</dt>
              <dd className="font-mono tabular-nums">{board.blocked.length}</dd>
            </div>
          </dl>
        </Panel>
        <Panel title={live ? "Live decisions" : "Ingest paused"}>
          <p className="sr-only" aria-live="polite">
            {recent[0] ? `${recent[0].verdict} from ${recent[0].srcIp}` : "Waiting for traffic"}
          </p>
          <ul className="flex max-h-[32rem] flex-col gap-2 overflow-auto">
            {recent.map((flow) => (
              <li key={flow.id}>
                <button
                  type="button"
                  onClick={() => select(flow.id)}
                  className={cn(
                    "flex w-full flex-wrap items-center gap-3 rounded-lg border border-border bg-bg px-3 py-3 text-left",
                    flow.verdict === "malicious" ? "border-l-4 border-l-brand" : "border-l-4 border-l-ok",
                  )}
                >
                  <span className="w-16 font-mono text-xs text-faint">{formatAgo(flow.ts, clock)}</span>
                  <span className="min-w-0 flex-1">
                    <span className="block text-sm">{headlineFor(flow.signatures, flow.verdict)}</span>
                    <span className="block font-mono text-xs break-all text-muted">
                      {flow.srcIp} → :{flow.dstPort} · {flow.protocol}
                    </span>
                  </span>
                  <SeverityBadge severity={flow.severity} />
                  <span className="text-xs text-muted">{ACTION_LABEL[flow.action]}</span>
                </button>
              </li>
            ))}
          </ul>
        </Panel>
      </div>
    </div>
  );
}
