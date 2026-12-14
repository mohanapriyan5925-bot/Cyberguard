import { Button, controlClass, Field, Panel } from "@/components/bits";
import { PageHeader } from "@/components/page-header";
import { dashboardOf } from "@/lib/metrics";
import { useCyber } from "@/lib/store";
import type { Rule, RuleField } from "@/lib/types";
import { useMemo, useState } from "react";

const FIELDS: Array<{ id: RuleField; label: string }> = [
  { id: "srcIp", label: "Source IP" },
  { id: "country", label: "Country" },
  { id: "dstPort", label: "Destination port" },
  { id: "protocol", label: "Protocol" },
];

export function AccessView() {
  const rules = useCyber((state) => state.rules);
  const flows = useCyber((state) => state.flows);
  const clock = useCyber((state) => state.clock);
  const toggleRule = useCyber((state) => state.toggleRule);
  const addRule = useCyber((state) => state.addRule);
  const removeRule = useCyber((state) => state.removeRule);
  const watchIps = useCyber((state) => state.watchIps);
  const addWatch = useCyber((state) => state.addWatch);
  const removeWatch = useCyber((state) => state.removeWatch);
  const board = useMemo(() => dashboardOf(flows, clock), [flows, clock]);
  const [effect, setEffect] = useState<Rule["effect"]>("deny");
  const [field, setField] = useState<RuleField>("srcIp");
  const [value, setValue] = useState("");
  const [note, setNote] = useState("");
  const [watch, setWatch] = useState("");

  function submit() {
    const trimmed = value.trim();
    if (!trimmed) return;
    addRule({
      id: `rule-${Date.now()}`,
      enabled: true,
      effect,
      field,
      value: trimmed,
      note: note.trim() || (effect === "deny" ? "Analyst deny" : "Analyst allow"),
    });
    setValue("");
    setNote("");
  }

  return (
    <div>
      <PageHeader
        title="Access Control"
        subtitle="Allow rules pass the flow and log it. Deny rules alert, flag, and block — even if the model was unsure."
        status={board.status}
      />
      <div className="grid gap-4 lg:grid-cols-[1fr_18rem]">
        <ul className="flex flex-col gap-3">
          {rules.map((rule) => {
            const hits = flows.filter((flow) => flow.ruleId === rule.id).length;
            return (
              <li key={rule.id} className="rounded-xl border border-border bg-surface p-4 shadow-card">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <p className="text-sm font-medium">
                      {rule.effect === "deny" ? "Deny" : "Allow"} {FIELDS.find((item) => item.id === rule.field)?.label}{" "}
                      <span className="font-mono">{rule.value}</span>
                    </p>
                    <p className="mt-1 text-sm text-pretty text-muted">{rule.note}</p>
                    <p className="mt-2 text-xs text-faint">{hits} matching flows in this window</p>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      role="switch"
                      aria-checked={rule.enabled}
                      onClick={() => toggleRule(rule.id)}
                      className={`relative h-7 w-12 rounded-full ${rule.enabled ? "bg-brand" : "bg-elevated"}`}
                    >
                      <span className="sr-only">{rule.enabled ? "Disable rule" : "Enable rule"}</span>
                      <span
                        className={`absolute top-0.5 size-6 rounded-full bg-fg ${rule.enabled ? "left-5" : "left-0.5"}`}
                      />
                    </button>
                    <Button variant="quiet" onClick={() => removeRule(rule.id)}>
                      Remove
                    </Button>
                  </div>
                </div>
              </li>
            );
          })}
        </ul>
        <div className="flex flex-col gap-4">
        <Panel title="New rule">
          <div className="flex flex-col gap-3">
            <Field label="Effect">
              <select className={controlClass} value={effect} onChange={(event) => setEffect(event.target.value as Rule["effect"])}>
                <option value="deny">Deny · alert, flag, block</option>
                <option value="allow">Allow · allow and log</option>
              </select>
            </Field>
            <Field label="Match">
              <select className={controlClass} value={field} onChange={(event) => setField(event.target.value as RuleField)}>
                {FIELDS.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.label}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Value">
              <input className={controlClass} value={value} onChange={(event) => setValue(event.target.value)} placeholder="155.31.171.33" />
            </Field>
            <Field label="Note">
              <input className={controlClass} value={note} onChange={(event) => setNote(event.target.value)} placeholder="Why this rule exists" />
            </Field>
            <Button variant="solid" onClick={submit} disabled={!value.trim()}>
              Add rule
            </Button>
            <p className="text-xs text-pretty text-muted">
              An allow rule short-circuits the model. Use it for known-good paths, not for everything on port 443.
            </p>
          </div>
        </Panel>
        <Panel title="Source watchlist">
          <p className="mb-3 text-sm text-pretty text-muted">
            A watched address is treated as a malware signature. Future flows from it are alerted and flagged.
          </p>
          <form
            className="flex flex-col gap-2 sm:flex-row"
            onSubmit={(event) => {
              event.preventDefault();
              addWatch(watch);
              setWatch("");
            }}
          >
            <input
              className={controlClass}
              value={watch}
              onChange={(event) => setWatch(event.target.value)}
              placeholder="185.220.101.42"
              aria-label="IP to watch"
            />
            <Button type="submit" variant="solid" disabled={!watch.trim()}>
              Watch
            </Button>
          </form>
          {watchIps.length === 0 ? (
            <p className="mt-3 text-sm text-muted">Nothing on the watchlist.</p>
          ) : (
            <ul className="mt-3 flex flex-col gap-2">
              {watchIps.map((ip) => (
                <li key={ip} className="flex items-center justify-between gap-2 rounded-lg border border-border bg-bg px-3 py-2">
                  <span className="font-mono text-xs break-all">{ip}</span>
                  <Button variant="quiet" onClick={() => removeWatch(ip)}>
                    Remove
                  </Button>
                </li>
              ))}
            </ul>
          )}
        </Panel>
        </div>
      </div>
    </div>
  );
}
