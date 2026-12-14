import { Button, Panel } from "@/components/bits";
import { PageHeader } from "@/components/page-header";
import { BASELINE, thresholdFor } from "@/lib/engine";
import { dashboardOf } from "@/lib/metrics";
import { useCyber } from "@/lib/store";
import { useMemo } from "react";

export function SettingsView() {
  const sensitivity = useCyber((state) => state.sensitivity);
  const autoContain = useCyber((state) => state.autoContain);
  const live = useCyber((state) => state.live);
  const setSensitivity = useCyber((state) => state.setSensitivity);
  const setAutoContain = useCyber((state) => state.setAutoContain);
  const setLive = useCyber((state) => state.setLive);
  const reset = useCyber((state) => state.reset);
  const flows = useCyber((state) => state.flows);
  const clock = useCyber((state) => state.clock);
  const board = useMemo(() => dashboardOf(flows, clock), [flows, clock]);

  return (
    <div>
      <PageHeader
        title="System Settings"
        subtitle="Tune how aggressive the detector is, and whether malicious flows are contained automatically."
        status={board.status}
      />
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Detection threshold">
          <p className="text-sm text-pretty text-muted">
            Sensitivity {sensitivity} flags a flow when its anomaly score reaches{" "}
            <span className="font-mono text-fg">{thresholdFor(sensitivity).toFixed(2)}</span>, or when a signature
            hits. Lower is quieter. Higher starts treating large backups as suspicious.
          </p>
          <input
            type="range"
            min={1}
            max={5}
            step={1}
            value={sensitivity}
            aria-label="Detection sensitivity"
            onChange={(event) => setSensitivity(Number(event.target.value))}
            className="mt-4 w-full"
          />
          <div className="mt-1 flex justify-between text-xs text-faint">
            <span>1 Conservative</span>
            <span>3 Balanced</span>
            <span>5 Aggressive</span>
          </div>
          <dl className="mt-4 grid grid-cols-2 gap-2 text-sm">
            <div className="rounded-lg bg-bg px-3 py-2">
              <dt className="text-xs text-muted">Baseline bytes out</dt>
              <dd className="font-mono tabular-nums">{BASELINE.bytesOut.mu}</dd>
            </div>
            <div className="rounded-lg bg-bg px-3 py-2">
              <dt className="text-xs text-muted">Baseline entropy</dt>
              <dd className="font-mono tabular-nums">{BASELINE.entropy.mu}</dd>
            </div>
            <div className="rounded-lg bg-bg px-3 py-2">
              <dt className="text-xs text-muted">Baseline packet rate</dt>
              <dd className="font-mono tabular-nums">{BASELINE.pps.mu}/s</dd>
            </div>
            <div className="rounded-lg bg-bg px-3 py-2">
              <dt className="text-xs text-muted">Baseline duration</dt>
              <dd className="font-mono tabular-nums">{BASELINE.duration.mu} ms</dd>
            </div>
          </dl>
        </Panel>
        <Panel title="Response policy">
          <div className="flex items-center justify-between gap-3">
            <div>
              <p className="text-sm font-medium">Live ingest</p>
              <p className="text-sm text-muted">Keep classifying new traffic as it arrives.</p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={live}
              onClick={() => setLive(!live)}
              className={`relative h-7 w-12 shrink-0 rounded-full ${live ? "bg-ok" : "bg-elevated"}`}
            >
              <span className="sr-only">Toggle live ingest</span>
              <span className={`absolute top-0.5 size-6 rounded-full bg-fg ${live ? "left-5" : "left-0.5"}`} />
            </button>
          </div>
          <div className="mt-4 flex items-center justify-between gap-3">
            <div>
              <p className="text-sm font-medium">Auto-contain</p>
              <p className="text-sm text-pretty text-muted">
                Block malicious flows instead of only alerting and flagging them.
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={autoContain}
              onClick={() => setAutoContain(!autoContain)}
              className={`relative h-7 w-12 shrink-0 rounded-full ${autoContain ? "bg-brand" : "bg-elevated"}`}
            >
              <span className="sr-only">Toggle auto-contain</span>
              <span className={`absolute top-0.5 size-6 rounded-full bg-fg ${autoContain ? "left-5" : "left-0.5"}`} />
            </button>
          </div>
          <Button className="mt-6" onClick={reset}>
            Reset demo traffic
          </Button>
        </Panel>
      </div>
    </div>
  );
}
