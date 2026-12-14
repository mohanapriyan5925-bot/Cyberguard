import { verdictFlips } from "@/lib/impact";
import { useCyber } from "@/lib/store";
import { useMemo } from "react";

export function SensitivityImpact() {
  const flows = useCyber((state) => state.flows);
  const rules = useCyber((state) => state.rules);
  const watchIps = useCyber((state) => state.watchIps);
  const autoContain = useCyber((state) => state.autoContain);
  const sensitivity = useCyber((state) => state.sensitivity);
  const impact = useMemo(() => {
    const shared = { rules, watchIps, autoContain };
    return {
      low: verdictFlips(flows, { ...shared, sensitivity: 1 }),
      high: verdictFlips(flows, { ...shared, sensitivity: 5 }),
    };
  }, [flows, rules, watchIps, autoContain]);

  return (
    <p className="mt-3 text-sm text-pretty text-muted">
      {sensitivity > 1
        ? `Conservative would allow ${impact.low.becomeNormal} flows that are flagged now. `
        : "You are on the quietest threshold. "}
      {sensitivity < 5
        ? `Aggressive would newly flag ${impact.high.becomeMalicious} flows.`
        : "You are on the loudest threshold."}
    </p>
  );
}
