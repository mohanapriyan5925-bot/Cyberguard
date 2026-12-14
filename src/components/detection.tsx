import { Button, controlClass, Field, Panel, SeverityBadge } from "@/components/bits";
import { FlowDetail } from "@/components/flow-detail";
import { PageHeader } from "@/components/page-header";
import { BASELINE, classify, thresholdFor } from "@/lib/engine";
import { ACTION_LABEL, FAMILY_LABEL, formatPct, formatStamp } from "@/lib/format";
import { findPlace } from "@/lib/geo";
import { dashboardOf, qualityOf } from "@/lib/metrics";
import { useCyber } from "@/lib/store";
import type { Decision, Protocol, RawFlow } from "@/lib/types";
import { useMemo, useState } from "react";

const PROTOCOLS: Protocol[] = ["HTTPS", "HTTP", "DNS", "SSH", "TCP", "UDP"];

type Draft = {
  protocol: Protocol;
  dstPort: string;
  bytesOut: string;
  packets: string;
  durationMs: string;
  entropy: string;
  country: string;
  srcIp: string;
  snippet: string;
};

const EMPTY: Draft = {
  protocol: "HTTPS",
  dstPort: "443",
  bytesOut: "24000",
  packets: "12",
  durationMs: "1800",
  entropy: "4.1",
  country: "Germany",
  srcIp: "104.18.22.14",
  snippet: "",
};

const PRESETS: Array<{ id: string; label: string; draft: Draft }> = [
  { id: "https", label: "Normal HTTPS", draft: EMPTY },
  {
    id: "exfil",
    label: "Exfiltration",
    draft: {
      protocol: "HTTPS",
      dstPort: "443",
      bytesOut: "480000",
      packets: "64",
      durationMs: "9000",
      entropy: "7.6",
      country: "Russia",
      srcIp: "91.240.12.8",
      snippet: "",
    },
  },
  {
    id: "tunnel",
    label: "DNS tunnel",
    draft: {
      protocol: "DNS",
      dstPort: "53",
      bytesOut: "4200",
      packets: "14",
      durationMs: "4000",
      entropy: "5.1",
      country: "Iran",
      srcIp: "185.12.44.9",
      snippet: "mfzwk4tbnz2gs3tbnzqws3banzxw443f.tunnel.example",
    },
  },
  {
    id: "novel",
    label: "Novel anomaly",
    draft: {
      protocol: "HTTPS",
      dstPort: "443",
      bytesOut: "210000",
      packets: "28",
      durationMs: "5000",
      entropy: "6.4",
      country: "China",
      srcIp: "103.44.20.17",
      snippet: "",
    },
  },
  {
    id: "sqli",
    label: "SQL injection",
    draft: {
      protocol: "HTTP",
      dstPort: "80",
      bytesOut: "2400",
      packets: "8",
      durationMs: "700",
      entropy: "4.4",
      country: "Nigeria",
      srcIp: "41.58.12.90",
      snippet: "GET /search?id=1' OR 1=1 UNION SELECT password FROM users",
    },
  },
];

function toRaw(draft: Draft): RawFlow {
  const place = findPlace(draft.country);
  return {
    id: `inspect-${draft.srcIp}`,
    ts: Date.now(),
    srcIp: draft.srcIp.trim() || "0.0.0.0",
    dstIp: "10.0.4.12",
    srcPort: 51422,
    dstPort: Number(draft.dstPort) || 0,
    protocol: draft.protocol,
    bytesIn: 1200,
    bytesOut: Number(draft.bytesOut) || 0,
    packets: Number(draft.packets) || 1,
    durationMs: Number(draft.durationMs) || 1,
    entropy: Number(draft.entropy) || 0,
    intervalCv: 0.6,
    country: place.country,
    countryCode: place.code,
    lat: place.lat,
    lon: place.lon,
    snippet: draft.snippet,
    truth: "unknown",
    family: "manual",
  };
}

export function Detection() {
  const flows = useCyber((state) => state.flows);
  const rules = useCyber((state) => state.rules);
  const sensitivity = useCyber((state) => state.sensitivity);
  const autoContain = useCyber((state) => state.autoContain);
  const setSensitivity = useCyber((state) => state.setSensitivity);
  const clock = useCyber((state) => state.clock);
  const ingest = useCyber((state) => state.ingest);
  const [draft, setDraft] = useState<Draft>(EMPTY);
  const [result, setResult] = useState<Decision | null>(null);
  const [preview, setPreview] = useState<RawFlow | null>(null);
  const [missOnly, setMissOnly] = useState(false);
  const quality = useMemo(() => qualityOf(flows), [flows]);
  const board = useMemo(() => dashboardOf(flows, clock), [flows, clock]);
  const recent = useMemo(() => {
    const rows = [...flows].reverse();
    if (!missOnly) return rows.slice(0, 8);
    return rows
      .filter((flow) => flow.truth !== "unknown" && (flow.truth === "malicious") !== (flow.verdict === "malicious"))
      .slice(0, 8);
  }, [flows, missOnly]);

  function score(next = draft) {
    const raw = toRaw(next);
    setPreview(raw);
    setResult(
      classify(raw, {
        rules,
        sensitivity,
        autoContain,
        contained: false,
      }),
    );
  }

  function applyPreset(next: Draft) {
    setDraft(next);
    score(next);
  }

  return (
    <div>
      <PageHeader
        title="AI / ML Detection Engine"
        subtitle="Every flow is classified by signatures and an anomaly score. Normal traffic is allowed and logged. Malicious traffic is alerted and flagged."
        status={board.status}
      />

      <div className="grid gap-4 lg:grid-cols-5">
        <div className="flex flex-col gap-4 lg:col-span-3">
          <Panel title="How a flow is scored">
            <ol className="grid gap-2 sm:grid-cols-5">
              {["Ingest", "Features", "Signatures", "Anomaly", "Action"].map((step, index) => (
                <li key={step} className="rounded-lg border border-border bg-bg px-3 py-3">
                  <p className="text-xs text-faint">0{index + 1}</p>
                  <p className="text-sm font-medium">{step}</p>
                </li>
              ))}
            </ol>
            <p className="mt-3 text-sm text-pretty text-muted">
              Signatures catch known bad ports, C2 addresses, injection strings, tunnels, scans, floods, and
              beacons. The anomaly layer is an RMS z-score against a benign baseline (about 22,000 bytes out,
              entropy {BASELINE.entropy.mu}, {BASELINE.pps.mu} pkt/s). Sensitivity {sensitivity} sets the
              threshold at {thresholdFor(sensitivity).toFixed(2)}.
            </p>
            <label className="mt-4 block text-xs text-muted">
              Sensitivity
              <input
                type="range"
                min={1}
                max={5}
                step={1}
                value={sensitivity}
                onChange={(event) => setSensitivity(Number(event.target.value))}
                className="mt-2 w-full"
              />
              <span className="mt-1 flex justify-between text-faint">
                <span>Conservative</span>
                <span>Balanced</span>
                <span>Aggressive</span>
              </span>
            </label>
          </Panel>

          <Panel title="Rolling evaluation">
            <p className="mb-3 text-xs text-muted">
              Scored against simulator ground truth. The model never sees the label. Analyst submissions are excluded.
            </p>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <Metric label="Precision" value={formatPct(quality.precision)} />
              <Metric label="Recall" value={formatPct(quality.recall)} />
              <Metric label="F1" value={formatPct(quality.f1)} />
              <Metric label="False positive rate" value={formatPct(quality.fpr)} />
            </div>
            <div className="mt-3 grid grid-cols-2 gap-2 text-sm">
              <Count label="True positive" value={quality.tp} hint="Malicious caught" />
              <Count label="False positive" value={quality.fp} hint="Benign flagged" />
              <Count label="False negative" value={quality.fn} hint="Malicious missed" />
              <Count label="True negative" value={quality.tn} hint="Benign allowed" />
            </div>
          </Panel>
        </div>

        <Panel className="lg:col-span-2" title="Score a flow">
          <div className="mb-3 flex flex-wrap gap-2">
            {PRESETS.map((preset) => (
              <Button key={preset.id} className="min-h-9 px-2 text-xs" onClick={() => applyPreset(preset.draft)}>
                {preset.label}
              </Button>
            ))}
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Protocol">
              <select
                className={controlClass}
                value={draft.protocol}
                onChange={(event) => setDraft({ ...draft, protocol: event.target.value as Protocol })}
              >
                {PROTOCOLS.map((protocol) => (
                  <option key={protocol}>{protocol}</option>
                ))}
              </select>
            </Field>
            <Field label="Destination port">
              <input className={controlClass} value={draft.dstPort} onChange={(event) => setDraft({ ...draft, dstPort: event.target.value })} />
            </Field>
            <Field label="Bytes out">
              <input className={controlClass} value={draft.bytesOut} onChange={(event) => setDraft({ ...draft, bytesOut: event.target.value })} />
            </Field>
            <Field label="Packets">
              <input className={controlClass} value={draft.packets} onChange={(event) => setDraft({ ...draft, packets: event.target.value })} />
            </Field>
            <Field label="Duration (ms)">
              <input className={controlClass} value={draft.durationMs} onChange={(event) => setDraft({ ...draft, durationMs: event.target.value })} />
            </Field>
            <Field label="Payload entropy">
              <input className={controlClass} value={draft.entropy} onChange={(event) => setDraft({ ...draft, entropy: event.target.value })} />
            </Field>
            <Field label="Origin">
              <select
                className={controlClass}
                value={draft.country}
                onChange={(event) => setDraft({ ...draft, country: event.target.value })}
              >
                {["Germany", "United States", "China", "Russia", "Iran", "North Korea", "Nigeria", "Unknown"].map(
                  (country) => (
                    <option key={country}>{country}</option>
                  ),
                )}
              </select>
            </Field>
            <Field label="Source IP">
              <input className={controlClass} value={draft.srcIp} onChange={(event) => setDraft({ ...draft, srcIp: event.target.value })} />
            </Field>
          </div>
          <Field label="Request snippet">
            <textarea
              className={`${controlClass} mt-1 min-h-20 py-2`}
              value={draft.snippet}
              onChange={(event) => setDraft({ ...draft, snippet: event.target.value })}
            />
          </Field>
          <div className="mt-3 flex flex-wrap gap-2">
            <Button variant="solid" onClick={() => score()}>
              Classify
            </Button>
            <Button
              onClick={() => {
                const raw = { ...toRaw(draft), id: `manual-${Date.now()}`, ts: Date.now() };
                ingest(raw);
                setPreview(raw);
                setResult(classify(raw, { rules, sensitivity, autoContain, contained: false }));
              }}
            >
              Ingest into pipeline
            </Button>
          </div>
          {result && preview ? (
            <div className="mt-4">
              <FlowDetail
                actionable={false}
                flow={{
                  ...preview,
                  ...result,
                  read: true,
                  dismissed: false,
                  contained: false,
                  note: "",
                  playbookStep: 0,
                }}
              />
            </div>
          ) : (
            <p className="mt-4 text-sm text-muted">Classify a preset or your own flow to see the decision and why.</p>
          )}
        </Panel>
      </div>

      <Panel
        className="mt-4"
        title="Recent decisions"
        action={
          <Button className="min-h-9" onClick={() => setMissOnly((value) => !value)}>
            {missOnly ? "Show all" : "Mismatches only"}
          </Button>
        }
      >
        {recent.length === 0 ? (
          <p className="text-sm text-muted">No mismatches in the current window. The model agrees with the labels.</p>
        ) : (
          <ul className="flex flex-col gap-2">
            {recent.map((flow) => {
              const mismatch =
                flow.truth !== "unknown" && (flow.truth === "malicious") !== (flow.verdict === "malicious");
              return (
                <li
                  key={flow.id}
                  className="grid gap-2 rounded-lg border border-border bg-bg px-3 py-3 text-sm sm:grid-cols-[8rem_1fr_auto_auto]"
                >
                  <span className="font-mono text-xs text-muted">{formatStamp(flow.ts)}</span>
                  <span className="min-w-0">
                    <span className="block truncate">
                      {flow.protocol} {flow.dstPort} · {flow.country}
                    </span>
                    <span className="text-xs text-faint">
                      {flow.truth === "unknown" ? "Unlabeled" : FAMILY_LABEL[flow.family]}
                      {mismatch ? " · disagreement" : ""}
                    </span>
                  </span>
                  <span className="font-mono text-xs text-muted tabular-nums">z {flow.anomaly.toFixed(2)}</span>
                  <span className="flex items-center gap-2">
                    <SeverityBadge severity={flow.severity} />
                    <span className="text-xs text-muted">{ACTION_LABEL[flow.action]}</span>
                  </span>
                </li>
              );
            })}
          </ul>
        )}
      </Panel>
    </div>
  );
}

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-lg bg-bg px-3 py-3">
      <p className="text-xs text-muted">{label}</p>
      <p className="mt-1 text-xl font-semibold tabular-nums">{value}</p>
    </div>
  );
}

function Count({ label, value, hint }: { label: string; value: number; hint: string }) {
  return (
    <div className="rounded-lg border border-border px-3 py-2">
      <p className="text-xs text-muted">{label}</p>
      <p className="text-lg font-semibold tabular-nums">{value}</p>
      <p className="text-xs text-faint">{hint}</p>
    </div>
  );
}
