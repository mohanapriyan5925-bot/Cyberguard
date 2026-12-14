import { Button, Panel, SeverityBadge } from "@/components/bits";
import { PageHeader } from "@/components/page-header";
import { ACTION_LABEL, FAMILY_LABEL, formatAgo, headlineFor } from "@/lib/format";
import { assetsOf, dashboardOf } from "@/lib/metrics";
import { TACTIC, playbookFor } from "@/lib/playbooks";
import { useCyber } from "@/lib/store";
import { useMemo } from "react";

export function IncidentsView() {
  const flows = useCyber((state) => state.flows);
  const clock = useCyber((state) => state.clock);
  const select = useCyber((state) => state.select);
  const contain = useCyber((state) => state.contain);
  const dismiss = useCyber((state) => state.dismiss);
  const hunt = useCyber((state) => state.hunt);
  const containOpen = useCyber((state) => state.containOpen);
  const board = useMemo(() => dashboardOf(flows, clock), [flows, clock]);
  const open = useMemo(
    () => [...flows].reverse().filter((flow) => flow.verdict === "malicious" && !flow.dismissed),
    [flows],
  );
  const assets = useMemo(() => assetsOf(flows).slice(0, 6), [flows]);

  return (
    <div>
      <PageHeader
        title="Incident queue"
        subtitle="Open cases stay here until you contain them and dismiss the alert. Progress is the response playbook."
        status={board.status}
      />
      <div className="mb-4 flex flex-wrap gap-2">
        <Button variant="solid" onClick={containOpen} disabled={open.length === 0}>
          Contain open threats
        </Button>
        <p className="self-center text-sm text-muted">
          {open.length === 0 ? "Queue is clear." : `${open.length} open`}
        </p>
      </div>
      <div className="grid gap-4 xl:grid-cols-[1fr_18rem]">
        {open.length === 0 ? (
          <p className="rounded-xl border border-border bg-surface px-4 py-8 text-sm text-muted">
            No open threats. New malicious flows land here until you dismiss them.
          </p>
        ) : (
          <ul className="flex flex-col gap-2">
            {open.slice(0, 24).map((flow) => {
              const steps = playbookFor(flow.family, flow.signatures);
              const tactic = TACTIC[flow.family];
              return (
                <li key={flow.id} className="rounded-xl border border-border bg-surface p-3">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <button type="button" className="min-w-0 text-left" onClick={() => select(flow.id)}>
                      <span className="block text-sm font-medium text-pretty">
                        {headlineFor(flow.signatures, flow.verdict)}
                      </span>
                      <span className="mt-1 block font-mono text-xs break-all text-muted">
                        {flow.srcIp} → {flow.dstIp}:{flow.dstPort}
                      </span>
                    </button>
                    <SeverityBadge severity={flow.severity} />
                  </div>
                  <p className="mt-2 text-xs text-faint">
                    {FAMILY_LABEL[flow.family]}
                    {tactic.technique ? ` · ${tactic.name} ${tactic.technique}` : ""} · {ACTION_LABEL[flow.action]} ·{" "}
                    {formatAgo(flow.ts, clock)} · playbook {Math.min(flow.playbookStep, steps.length)}/{steps.length}
                  </p>
                  {flow.note ? <p className="mt-2 text-sm text-pretty text-muted">{flow.note}</p> : null}
                  <div className="mt-3 flex flex-wrap gap-2">
                    <Button variant="solid" onClick={() => contain(flow.id)} disabled={flow.action === "blocked"}>
                      Contain
                    </Button>
                    <Button onClick={() => dismiss(flow.id)}>Dismiss</Button>
                    <Button variant="quiet" onClick={() => hunt(flow.srcIp)}>
                      Hunt source
                    </Button>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
        <Panel title="Hosts under attack">
          {assets.length === 0 ? (
            <p className="text-sm text-muted">No internal host has been targeted yet.</p>
          ) : (
            <ul className="flex flex-col gap-2">
              {assets.map((asset) => (
                <li key={asset.ip}>
                  <button
                    type="button"
                    onClick={() => hunt(asset.ip)}
                    className="flex min-h-11 w-full items-center justify-between gap-3 rounded-lg border border-border bg-bg px-3 text-left"
                  >
                    <span className="font-mono text-xs break-all">{asset.ip}</span>
                    <span className="shrink-0 text-xs text-muted tabular-nums">{asset.hits} hits</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
          <p className="mt-3 text-xs text-pretty text-muted">
            A host is any internal address the engine flagged as a destination. Open it to hunt the matching logs.
          </p>
        </Panel>
      </div>
    </div>
  );
}
