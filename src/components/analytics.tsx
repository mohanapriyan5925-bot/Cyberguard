import { Button, Panel, SeverityBadge } from "@/components/bits";
import { FamilyChart } from "@/components/charts";
import { PageHeader } from "@/components/page-header";
import { ACTION_LABEL, FAMILY_LABEL, formatPct, formatStamp } from "@/lib/format";
import { dashboardOf, familiesOf, qualityOf } from "@/lib/metrics";
import { useCyber } from "@/lib/store";
import { useMemo, useState } from "react";

function downloadReport(rows: string) {
  const blob = new Blob([rows], { type: "text/csv" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "cyberguard-threat-report.csv";
  link.click();
  URL.revokeObjectURL(url);
}

export function Analytics() {
  const flows = useCyber((state) => state.flows);
  const clock = useCyber((state) => state.clock);
  const select = useCyber((state) => state.select);
  const [query, setQuery] = useState("");
  const board = useMemo(() => dashboardOf(flows, clock), [flows, clock]);
  const quality = useMemo(() => qualityOf(flows), [flows]);
  const families = useMemo(() => familiesOf(flows), [flows]);
  const attacks = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return [...flows]
      .reverse()
      .filter((flow) => flow.verdict === "malicious" || flow.truth === "malicious")
      .filter((flow) => {
        if (!needle) return true;
        return `${flow.srcIp} ${flow.country} ${flow.family} ${flow.signatures.join(" ")}`
          .toLowerCase()
          .includes(needle);
      })
      .slice(0, 40);
  }, [flows, query]);

  function exportCsv() {
    const header = "time,src,country,protocol,port,family,verdict,action,severity,anomaly,confidence,signatures";
    const lines = flows
      .filter((flow) => flow.verdict === "malicious")
      .map((flow) =>
        [
          new Date(flow.ts).toISOString(),
          flow.srcIp,
          flow.country,
          flow.protocol,
          flow.dstPort,
          flow.family,
          flow.verdict,
          flow.action,
          flow.severity,
          flow.anomaly.toFixed(2),
          flow.confidence.toFixed(2),
          `"${flow.signatures.join("; ")}"`,
        ].join(","),
      );
    downloadReport([header, ...lines].join("\n"));
  }

  return (
    <div>
      <PageHeader
        title="Security Analytics"
        subtitle="Threat reports, attack history, and how often the model is right."
        status={board.status}
      />
      <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Tile label="Open threats" value={String(board.active.length)} />
        <Tile label="Caught" value={formatPct(quality.recall)} />
        <Tile label="Precision" value={formatPct(quality.precision)} />
        <Tile label="Blocked" value={String(board.blocked.length)} />
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Attacks by family">
          <FamilyChart data={families} />
        </Panel>
        <Panel title="Report">
          <p className="text-sm text-pretty text-muted">
            {quality.labeled} labeled flows in the window. The engine caught {quality.tp} attacks and allowed{" "}
            {quality.tn} benign flows. {quality.fn} attacks were missed and {quality.fp} benign flows were flagged.
            Mean F1 is {formatPct(quality.f1)}.
          </p>
          <Button className="mt-4" variant="solid" onClick={exportCsv}>
            Download threat report
          </Button>
        </Panel>
      </div>
      <Panel
        className="mt-4"
        title="Attack history"
        action={
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Filter IP, country, family"
            aria-label="Filter attack history"
            className="min-h-11 w-full rounded-lg border border-border bg-bg px-3 text-sm sm:w-64"
          />
        }
      >
        {attacks.length === 0 ? (
          <p className="text-sm text-muted">No attacks match that filter.</p>
        ) : (
          <ul className="flex flex-col gap-2">
            {attacks.map((flow) => (
              <li key={flow.id}>
                <button
                  type="button"
                  onClick={() => select(flow.id)}
                  className="grid w-full gap-1 rounded-lg border border-border bg-bg px-3 py-3 text-left sm:grid-cols-[9rem_1fr_auto]"
                >
                  <span className="font-mono text-xs text-muted">{formatStamp(flow.ts)}</span>
                  <span>
                    <span className="block text-sm">
                      {FAMILY_LABEL[flow.family]} · {flow.country}
                    </span>
                    <span className="font-mono text-xs break-all text-faint">
                      {flow.srcIp} · {flow.protocol}/{flow.dstPort}
                    </span>
                  </span>
                  <span className="flex items-center gap-2">
                    <SeverityBadge severity={flow.severity} />
                    <span className="text-xs text-muted">{ACTION_LABEL[flow.action]}</span>
                  </span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}

function Tile({ label, value }: { label: string; value: string }) {
  return (
    <article className="rounded-xl border border-border bg-surface px-4 py-3 shadow-card">
      <p className="text-xs text-muted">{label}</p>
      <p className="mt-1 text-2xl font-semibold tabular-nums">{value}</p>
    </article>
  );
}
