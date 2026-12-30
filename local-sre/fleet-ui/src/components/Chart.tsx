import { useEffect, useRef, useState } from "preact/hooks";

export interface Point {
  ts: number;
  v: number | null;
}

interface Props {
  title: string;
  points: Point[];
  format: (v: number) => string;
  max?: number; // fixed top of the scale (100 for percentages); otherwise from the data
  trigger?: number; // when the rule fired: a dashed vertical line
  threshold?: number; // the rule's threshold: a dashed horizontal line
}

const H = 132;
const M = { top: 14, right: 14, bottom: 22, left: 46 };

const hhmm = (ts: number) => new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
const hhmmss = (ts: number) =>
  new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });

function niceMax(v: number): number {
  if (v <= 0) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

/** One measure over time: a 2px line, hairline grid, trigger and threshold as labelled reference lines, crosshair on hover. */
export function Chart({ title, points, format, max, trigger, threshold }: Props) {
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  const [hover, setHover] = useState<number | null>(null);

  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const ro = new ResizeObserver(() => setWidth(el.clientWidth));
    ro.observe(el);
    setWidth(el.clientWidth);
    return () => ro.disconnect();
  }, []);

  const values = points.map((p) => p.v).filter((v): v is number => v != null);
  const last = values.length ? values[values.length - 1] : null;
  const t0 = points[0]?.ts ?? 0;
  const t1 = Math.max(points[points.length - 1]?.ts ?? 1, trigger ?? 0, t0 + 1);
  const early = points.slice(0, Math.ceil(points.length / 4)).map((p) => p.v).filter((v): v is number => v != null);
  const startsAbove = threshold != null && early.some((v) => v > threshold);
  const top = max ?? niceMax(Math.max(...values, threshold ?? 0) * 1.1);
  const iw = Math.max(10, width - M.left - M.right);
  const ih = H - M.top - M.bottom;
  const x = (ts: number) => M.left + ((ts - t0) / (t1 - t0)) * iw;
  const y = (v: number) => M.top + ih - (Math.min(v, top) / top) * ih;

  // Missing samples break the line instead of drawing across the gap.
  const segments: string[] = [];
  let current = "";
  for (const p of points) {
    if (p.v == null) {
      if (current) segments.push(current);
      current = "";
      continue;
    }
    current += `${current ? "L" : "M"}${x(p.ts).toFixed(1)},${y(p.v).toFixed(1)}`;
  }
  if (current) segments.push(current);

  const onMove = (e: PointerEvent) => {
    const rect = (e.currentTarget as SVGElement).getBoundingClientRect();
    const ts = t0 + ((e.clientX - rect.left - M.left) / iw) * (t1 - t0);
    let best = 0;
    for (let i = 1; i < points.length; i++) if (Math.abs(points[i].ts - ts) < Math.abs(points[best].ts - ts)) best = i;
    setHover(best);
  };

  const h = hover != null ? points[hover] : null;
  const ticks = [0, top / 2, top];
  const times = [t0, t0 + (t1 - t0) / 2, t1];

  return (
    <figure class="chart">
      <figcaption>
        <span>{title}</span>
        <span class="chart-now">{last != null ? `last ${format(last)}` : "no data"}</span>
      </figcaption>
      <div class="chart-box" ref={box}>
        {width > 0 && (
          <svg
            width={width}
            height={H}
            role="img"
            aria-label={`${title} over ${Math.round((t1 - t0) / 60)} minutes${last != null ? `, last ${format(last)}` : ""}`}
            onPointerMove={onMove}
            onPointerLeave={() => setHover(null)}
          >
            {ticks.map((t) => (
              <g key={t}>
                <line class="grid" x1={M.left} x2={M.left + iw} y1={y(t)} y2={y(t)} />
                <text class="axis" x={M.left - 6} y={y(t) + 4} text-anchor="end">
                  {format(t)}
                </text>
              </g>
            ))}
            {times.map((t, i) => (
              <text key={i} class="axis" x={x(t)} y={H - 6} text-anchor={i === 0 ? "start" : i === 2 ? "end" : "middle"}>
                {hhmm(t)}
              </text>
            ))}
            {threshold != null && threshold <= top && (
              <g>
                <line class="ref" x1={M.left} x2={M.left + iw} y1={y(threshold)} y2={y(threshold)} />
                {/* at the left end (the trigger's label is at the top right); below the line when it is near the top, or when
                    the measure runs above it there */}
                <text
                  class="ref-label"
                  x={M.left + 4}
                  y={y(threshold) < M.top + 14 || startsAbove ? y(threshold) + 12 : y(threshold) - 4}
                  text-anchor="start"
                >
                  threshold {format(threshold)}
                </text>
              </g>
            )}
            {trigger != null && trigger >= t0 && (
              <g>
                <line class="ref" x1={x(trigger)} x2={x(trigger)} y1={M.top} y2={M.top + ih} />
                <text class="ref-label" x={x(trigger) - 4} y={M.top + 9} text-anchor="end">
                  fired {hhmm(trigger)}
                </text>
              </g>
            )}
            {segments.map((d, i) => (
              <path key={i} class="line" d={d} />
            ))}
            {h && (
              <g>
                <line class="crosshair" x1={x(h.ts)} x2={x(h.ts)} y1={M.top} y2={M.top + ih} />
                {h.v != null && <circle class="dot" cx={x(h.ts)} cy={y(h.v)} r={4} />}
              </g>
            )}
            <rect x={M.left} y={M.top} width={iw} height={ih} fill="transparent" />
          </svg>
        )}
        {h && (
          <div class="tooltip" style={{ left: `${Math.min(Math.max(x(h.ts), 70), width - 70)}px` }}>
            <div class="tooltip-time">{hhmmss(h.ts)}</div>
            <div>
              {title}: <b>{h.v == null ? "no sample" : format(h.v)}</b>
            </div>
          </div>
        )}
      </div>
    </figure>
  );
}
