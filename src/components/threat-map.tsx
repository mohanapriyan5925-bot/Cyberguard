import type { Origin } from "@/lib/metrics";

function dotColor(index: number): string {
  if (index === 0) return "var(--color-brand)";
  if (index < 3) return "var(--color-warn)";
  return "color-mix(in srgb, var(--color-warn) 55%, var(--color-fg))";
}

export function ThreatMap({
  origins,
  onSelect,
}: {
  origins: Origin[];
  onSelect?: (country: string) => void;
}) {
  const top = origins.slice(0, 8);
  const max = top[0]?.count ?? 1;
  return (
    <div className="rounded-lg bg-bg p-3">
      <div className="mb-2 flex items-center justify-end gap-2 text-xs text-muted">
        <span className="pulse-dot size-2 rounded-full bg-brand" />
        Live attacks
      </div>
      <svg viewBox="0 0 360 180" className="h-44 w-full" role="group" aria-label="Attack origins">
        {Array.from({ length: 7 }, (_, index) => (
          <line
            key={`v${index}`}
            x1={index * 60}
            y1={0}
            x2={index * 60}
            y2={180}
            stroke="var(--color-border)"
            strokeWidth={0.6}
          />
        ))}
        {Array.from({ length: 4 }, (_, index) => (
          <line
            key={`h${index}`}
            x1={0}
            y1={index * 60}
            x2={360}
            y2={index * 60}
            stroke="var(--color-border)"
            strokeWidth={0.6}
          />
        ))}
        {top.map((origin, index) => {
          const radius = 3.2 + (origin.count / max) * 5;
          return (
            <g
              key={origin.country}
              role={onSelect ? "button" : undefined}
              tabIndex={onSelect ? 0 : undefined}
              aria-label={`${origin.country}, ${origin.count} attacks`}
              className={onSelect ? "cursor-pointer" : undefined}
              onClick={() => onSelect?.(origin.country)}
              onKeyDown={(event) => {
                if (!onSelect) return;
                if (event.key === "Enter" || event.key === " ") {
                  event.preventDefault();
                  onSelect(origin.country);
                }
              }}
            >
              <circle cx={origin.lon + 180} cy={90 - origin.lat} r={12} fill="transparent" />
              <circle
                cx={origin.lon + 180}
                cy={90 - origin.lat}
                r={radius}
                fill={dotColor(index)}
                opacity={0.92}
              >
                <title>{`${origin.country}: ${origin.count}`}</title>
              </circle>
            </g>
          );
        })}
      </svg>
      <div className="mt-3">
        <p className="text-sm font-medium">Top attack sources</p>
        {top.length === 0 ? (
          <p className="mt-2 text-sm text-muted">No flagged origins in this window.</p>
        ) : (
          <ul className="mt-2 flex flex-col gap-2">
            {top.slice(0, 5).map((origin, index) => (
              <li key={origin.country}>
                <button
                  type="button"
                  onClick={() => onSelect?.(origin.country)}
                  className="flex min-h-11 w-full items-center gap-2 text-left text-sm"
                >
                  <span className="size-2.5 rounded-full" style={{ background: dotColor(index) }} />
                  <span className="flex-1">{origin.country}</span>
                  <span className="font-mono text-xs text-muted tabular-nums">
                    {origin.count} attacks
                  </span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
