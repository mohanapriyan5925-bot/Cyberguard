import { useEffect, useRef, useState, type ReactNode } from "react";
import {
  Area,
  Bar,
  CartesianGrid,
  ComposedChart,
  Legend,
  Line,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  BarChart,
} from "recharts";

function useSized(): [React.RefObject<HTMLDivElement | null>, boolean] {
  const ref = useRef<HTMLDivElement>(null);
  const [ready, setReady] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const update = () => setReady(el.clientWidth > 20 && el.clientHeight > 20);
    update();
    const observer = new ResizeObserver(update);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);
  return [ref, ready];
}

function Frame({ className, children }: { className: string; children: ReactNode }) {
  const [ref, ready] = useSized();
  return (
    <div ref={ref} className={className}>
      {ready ? children : <div className="h-full w-full rounded-lg bg-bg" />}
    </div>
  );
}

type TipRow = { name?: string; value?: number; color?: string; dataKey?: string };
function ChartTip({
  active,
  payload,
  label,
}: {
  active?: boolean;
  payload?: TipRow[];
  label?: string;
}) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-lg border border-border bg-elevated px-3 py-2 text-xs">
      <p className="mb-1 text-muted">{label}</p>
      {payload.map((row) => (
        <p key={String(row.dataKey)} style={{ color: row.color }}>
          {row.name}: {row.value}
        </p>
      ))}
    </div>
  );
}

const tick = { fill: "var(--color-faint)", fontSize: 11 };

export function TimelineChart({
  data,
}: {
  data: Array<{ label: string; traffic: number; flagged: number }>;
}) {
  return (
    <Frame className="h-56 w-full min-w-0">
      <ResponsiveContainer width="100%" height="100%">
        <ComposedChart data={data} margin={{ top: 8, right: 8, left: 4, bottom: 0 }}>
          <defs>
            <linearGradient id="trafficFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--color-ok)" stopOpacity={0.45} />
              <stop offset="100%" stopColor="var(--color-ok)" stopOpacity={0.02} />
            </linearGradient>
          </defs>
          <CartesianGrid stroke="var(--color-border)" vertical={false} />
          <XAxis dataKey="label" tick={tick} axisLine={false} tickLine={false} interval={1} />
          <YAxis yAxisId="left" tick={tick} axisLine={false} tickLine={false} width={32} />
          <YAxis yAxisId="right" orientation="right" tick={tick} axisLine={false} tickLine={false} width={28} />
          <Tooltip content={<ChartTip />} />
          <Area
            yAxisId="left"
            type="monotone"
            dataKey="traffic"
            name="Traffic"
            stroke="var(--color-ok)"
            fill="url(#trafficFill)"
            strokeWidth={2}
            dot={false}
            isAnimationActive={false}
          />
          <Line
            yAxisId="right"
            type="monotone"
            dataKey="flagged"
            name="Flagged"
            stroke="var(--color-brand)"
            strokeWidth={2}
            dot={false}
            isAnimationActive={false}
          />
        </ComposedChart>
      </ResponsiveContainer>
    </Frame>
  );
}

export function NetworkChart({ data }: { data: Array<{ label: string; packets: number }> }) {
  return (
    <Frame className="h-52 w-full min-w-0">
      <ResponsiveContainer width="100%" height="100%">
        <ComposedChart data={data} margin={{ top: 8, right: 8, left: 4, bottom: 0 }}>
          <CartesianGrid stroke="var(--color-border)" vertical={false} />
          <XAxis dataKey="label" tick={tick} axisLine={false} tickLine={false} interval={1} />
          <YAxis tick={tick} axisLine={false} tickLine={false} width={40} />
          <Tooltip content={<ChartTip />} />
          <Line
            type="monotone"
            dataKey="packets"
            name="Packets"
            stroke="var(--color-fg)"
            strokeWidth={2}
            dot={false}
            isAnimationActive={false}
          />
        </ComposedChart>
      </ResponsiveContainer>
    </Frame>
  );
}

export function FamilyChart({
  data,
}: {
  data: Array<{ label: string; caught: number; missed: number }>;
}) {
  return (
    <Frame className="h-64 w-full min-w-0">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical" margin={{ top: 4, right: 8, left: 8, bottom: 0 }}>
          <XAxis type="number" tick={tick} axisLine={false} tickLine={false} />
          <YAxis type="category" dataKey="label" width={84} tick={tick} axisLine={false} tickLine={false} />
          <Tooltip content={<ChartTip />} />
          <Legend wrapperStyle={{ fontSize: 12, color: "var(--color-muted)" }} />
          <Bar dataKey="caught" name="Caught" stackId="a" fill="var(--color-brand)" isAnimationActive={false} />
          <Bar dataKey="missed" name="Missed" stackId="a" fill="var(--color-border)" isAnimationActive={false} />
        </BarChart>
      </ResponsiveContainer>
    </Frame>
  );
}
