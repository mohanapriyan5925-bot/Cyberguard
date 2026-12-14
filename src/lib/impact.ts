import { asRaw, classify } from "@/lib/engine";
import type { Flow, Rule } from "@/lib/types";

export function verdictFlips(
  flows: Flow[],
  opts: { rules: Rule[]; sensitivity: number; autoContain: boolean; watchIps: string[] },
): { becomeMalicious: number; becomeNormal: number } {
  let becomeMalicious = 0;
  let becomeNormal = 0;
  for (const flow of flows) {
    const next = classify(asRaw(flow), { ...opts, contained: flow.contained });
    if (next.verdict === flow.verdict) continue;
    if (next.verdict === "malicious") becomeMalicious += 1;
    else becomeNormal += 1;
  }
  return { becomeMalicious, becomeNormal };
}
