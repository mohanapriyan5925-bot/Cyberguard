import { Panel } from "@/components/bits";
import { PageHeader } from "@/components/page-header";
import { ThreatMap } from "@/components/threat-map";
import { formatStamp } from "@/lib/format";
import { dashboardOf, originsOf } from "@/lib/metrics";
import { useCyber } from "@/lib/store";
import { useMemo } from "react";

export function NetworkView() {
  const flows = useCyber((state) => state.flows);
  const clock = useCyber((state) => state.clock);
  const mapFocus = useCyber((state) => state.mapFocus);
  const setMapFocus = useCyber((state) => state.setMapFocus);
  const select = useCyber((state) => state.select);
  const board = useMemo(() => dashboardOf(flows, clock), [flows, clock]);
  const origins = useMemo(() => originsOf(flows), [flows]);
  const focused = mapFocus
    ? [...flows].reverse().filter((flow) => flow.country === mapFocus && flow.verdict === "malicious").slice(0, 8)
    : [];

  return (
    <div>
      <PageHeader
        title="Network Map"
        subtitle="Flagged sources plotted by origin. Choose a country to read the flows behind the dot."
        status={board.status}
      />
      <div className="grid gap-4 lg:grid-cols-[1.4fr_1fr]">
        <Panel
          title="Global threat map"
          action={
            mapFocus ? (
              <button type="button" className="min-h-11 text-sm text-muted" onClick={() => setMapFocus(null)}>
                Clear {mapFocus}
              </button>
            ) : null
          }
        >
          <ThreatMap
            origins={origins}
            onSelect={(country) => setMapFocus(country === mapFocus ? null : country)}
          />
        </Panel>
        <Panel title={mapFocus ? `Flows from ${mapFocus}` : "Select a source"}>
          {focused.length === 0 ? (
            <p className="text-sm text-muted">
              {mapFocus ? "Nothing flagged from that origin right now." : "Pick a dot or a country in the list."}
            </p>
          ) : (
            <ul className="flex flex-col gap-2">
              {focused.map((flow) => (
                <li key={flow.id}>
                  <button
                    type="button"
                    onClick={() => select(flow.id)}
                    className="w-full rounded-lg border border-border bg-bg px-3 py-3 text-left"
                  >
                    <span className="block text-sm">{flow.signatures[0] ?? "Anomalous flow"}</span>
                    <span className="mt-1 block font-mono text-xs break-all text-muted">
                      {flow.srcIp} · {formatStamp(flow.ts)}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </div>
  );
}
