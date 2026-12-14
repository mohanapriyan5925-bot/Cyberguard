import { Button, SeverityBadge, controlClass } from "@/components/bits";
import {
  ACTION_LABEL,
  FAMILY_LABEL,
  formatBytes,
  formatStamp,
  headlineFor,
  packetRate,
} from "@/lib/format";
import { playbookFor, TACTIC } from "@/lib/playbooks";
import { useCyber } from "@/lib/store";
import type { Flow } from "@/lib/types";
import { Check } from "lucide-react";
import { useEffect, useState } from "react";

function barTone(z: number): string {
  const mag = Math.abs(z);
  if (mag >= 3) return "bg-brand";
  if (mag >= 1.8) return "bg-warn";
  return "bg-ok";
}

export function FlowDetail({ flow, actionable = true }: { flow: Flow; actionable?: boolean }) {
  const contain = useCyber((state) => state.contain);
  const dismiss = useCyber((state) => state.dismiss);
  const setNote = useCyber((state) => state.setNote);
  const setPlaybook = useCyber((state) => state.setPlaybook);
  const addWatch = useCyber((state) => state.addWatch);
  const removeWatch = useCyber((state) => state.removeWatch);
  const watchIps = useCyber((state) => state.watchIps);
  const [draftNote, setDraftNote] = useState(flow.note);
  const steps = playbookFor(flow.family, flow.signatures);
  const tactic = TACTIC[flow.family];
  const watched = watchIps.includes(flow.srcIp);

  useEffect(() => {
    setDraftNote(flow.note);
  }, [flow.id, flow.note]);

  return (
    <article className="rounded-xl border border-border bg-surface p-4 shadow-card">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-xs tracking-wide text-muted uppercase">Engine decision</p>
          <h3 className="mt-1 text-lg font-semibold text-balance">
            {headlineFor(flow.signatures, flow.verdict)}
          </h3>
          <p className="mt-1 font-mono text-xs break-all text-muted">
            {flow.srcIp} → {flow.dstIp}:{flow.dstPort} · {formatStamp(flow.ts)}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={flow.severity} />
          <span className="rounded-md bg-elevated px-2 py-1 text-xs font-semibold tracking-wide uppercase">
            {ACTION_LABEL[flow.action]}
          </span>
        </div>
      </div>

      <dl className="mt-4 grid grid-cols-2 gap-3 text-sm sm:grid-cols-4">
        <div>
          <dt className="text-xs text-muted">Anomaly</dt>
          <dd className="font-mono tabular-nums">{flow.anomaly.toFixed(2)}</dd>
        </div>
        <div>
          <dt className="text-xs text-muted">Threshold</dt>
          <dd className="font-mono tabular-nums">{flow.threshold.toFixed(2)}</dd>
        </div>
        <div>
          <dt className="text-xs text-muted">Confidence</dt>
          <dd className="font-mono tabular-nums">{Math.round(flow.confidence * 100)}%</dd>
        </div>
        <div>
          <dt className="text-xs text-muted">Label</dt>
          <dd>{flow.truth === "unknown" ? "Unlabeled" : `${flow.truth} · ${FAMILY_LABEL[flow.family]}`}</dd>
        </div>
        <div>
          <dt className="text-xs text-muted">Bytes out</dt>
          <dd className="font-mono tabular-nums">{formatBytes(flow.bytesOut)}</dd>
        </div>
        <div>
          <dt className="text-xs text-muted">Packet rate</dt>
          <dd className="font-mono tabular-nums">
            {packetRate(flow.packets, flow.durationMs).toFixed(1)} /s
          </dd>
        </div>
        <div>
          <dt className="text-xs text-muted">Entropy</dt>
          <dd className="font-mono tabular-nums">{flow.entropy.toFixed(2)}</dd>
        </div>
        <div>
          <dt className="text-xs text-muted">Origin</dt>
          <dd>{flow.country}</dd>
        </div>
      </dl>

      {flow.snippet ? (
        <p className="mt-3 rounded-lg bg-bg px-3 py-2 font-mono text-xs break-all text-muted">{flow.snippet}</p>
      ) : null}

      {tactic.technique ? (
        <p className="mt-3 text-xs text-muted">
          {tactic.name} · {tactic.technique}
        </p>
      ) : null}

      <ol className="mt-3 flex flex-col gap-1">
        {steps.map((step, index) => {
          const done = flow.playbookStep > index;
          return (
            <li key={step}>
              <button
                type="button"
                disabled={!actionable}
                onClick={() => setPlaybook(flow.id, done && flow.playbookStep === index + 1 ? index : index + 1)}
                className="flex min-h-11 w-full items-start gap-2 rounded-lg px-2 text-left text-sm hover:bg-surface-2 disabled:hover:bg-transparent"
              >
                <span
                  className={`mt-0.5 grid size-5 shrink-0 place-items-center rounded border text-[10px] ${done ? "border-ok bg-ok/15 text-ok" : "border-border text-faint"}`}
                  aria-hidden="true"
                >
                  {done ? <Check className="size-3" /> : index + 1}
                </span>
                <span className={done ? "text-muted line-through" : "text-pretty"}>{step}</span>
              </button>
            </li>
          );
        })}
      </ol>

      <ul className="mt-4 flex flex-col gap-2">
        {flow.reasons.map((reason) => (
          <li key={reason} className="text-sm text-pretty text-muted">
            {reason}
          </li>
        ))}
      </ul>

      <div className="mt-4 flex flex-col gap-2">
        {flow.contributions.map((item) => (
          <div key={item.feature} className="grid grid-cols-[7rem_1fr_3rem] items-center gap-2 text-xs">
            <span className="text-muted">{item.feature}</span>
            <span className="h-1.5 rounded-full bg-bg">
              <span
                className={`block h-full rounded-full ${barTone(item.z)}`}
                style={{ width: `${Math.min(100, (Math.abs(item.z) / 6) * 100)}%` }}
              />
            </span>
            <span className="text-right font-mono tabular-nums text-faint">
              {item.z >= 0 ? "+" : ""}
              {item.z.toFixed(1)}
            </span>
          </div>
        ))}
      </div>

      {actionable && flow.verdict === "malicious" ? (
        <div className="mt-4 flex flex-col gap-3">
          <label className="block text-xs text-muted">
            Case note
            <textarea
              value={draftNote}
              onChange={(event) => setDraftNote(event.target.value)}
              rows={2}
              className={`${controlClass} mt-1 min-h-16 resize-y`}
              placeholder="What you checked, and what the next analyst should know"
            />
          </label>
          <div className="flex flex-wrap gap-2">
            <Button variant="solid" onClick={() => contain(flow.id)} disabled={flow.action === "blocked"}>
              Contain
            </Button>
            <Button onClick={() => dismiss(flow.id)} disabled={flow.dismissed}>
              Dismiss alert
            </Button>
            <Button onClick={() => setNote(flow.id, draftNote.trim())} disabled={draftNote.trim() === flow.note}>
              Save note
            </Button>
            <Button variant="quiet" onClick={() => (watched ? removeWatch(flow.srcIp) : addWatch(flow.srcIp))}>
              {watched ? "Stop watching source" : "Watch source"}
            </Button>
          </div>
        </div>
      ) : null}
    </article>
  );
}
