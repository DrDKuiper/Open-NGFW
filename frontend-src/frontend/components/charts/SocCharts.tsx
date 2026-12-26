"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import { ArrowRight, Globe, Layers, Shield, ShieldCheck, Server } from "lucide-react";

export type PipeState = "ok" | "warn" | "bad" | "off";
export type PipelineNode = {
  id: string;
  label: string;
  detail: string;
  state: PipeState;
  href: string;
};

const NODE_DOT: Record<PipeState, string> = {
  ok: "bg-emerald-500",
  warn: "bg-amber-500",
  bad: "bg-rose-500",
  off: "bg-slate-400",
};

const NODE_RING: Record<PipeState, string> = {
  ok: "border-emerald-500/30 hover:border-emerald-500/55",
  warn: "border-amber-500/35 hover:border-amber-500/60",
  bad: "border-rose-500/40 hover:border-rose-500/65",
  off: "border-border hover:border-primary/40",
};

const NODE_ICON = {
  wan: Globe,
  fw: Shield,
  ips: ShieldCheck,
  proxy: Layers,
  lan: Server,
} as const;

export function SkeletonBlock({ className = "h-4 w-full" }: { className?: string }) {
  return <div aria-hidden="true" className={`gk-shimmer rounded-md ${className}`} />;
}

export function LivePipeline({ nodes, title = "Pipeline de inspeção" }: { nodes: PipelineNode[]; title?: string }) {
  return (
    <section className="rounded-xl border border-border/90 bg-card px-4 py-3.5 soc-card" aria-label={title}>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-[13px] font-semibold text-foreground">{title}</h2>
        <span className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
          <span className="gk-live-dot h-1.5 w-1.5 rounded-full bg-emerald-500" aria-hidden="true" />
          Fluxo de pacotes do gateway
        </span>
      </div>
      <div className="grid gap-2 sm:grid-cols-2 lg:flex lg:items-center lg:gap-0">
        {nodes.map((node, i) => {
          const Icon = NODE_ICON[node.id as keyof typeof NODE_ICON] ?? Shield;
          return (
            <div key={node.id} className="flex min-w-0 items-center lg:flex-1">
              <Link
                href={node.href}
                className={`group flex w-full min-w-0 items-center gap-2.5 rounded-lg border bg-background/60 px-3 py-2.5 transition-colors duration-150 hover:bg-muted/50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary ${NODE_RING[node.state]}`}
              >
                <span className="grid h-8 w-8 flex-none place-items-center rounded-md bg-muted/80 text-foreground transition-colors group-hover:bg-primary/15 group-hover:text-primary">
                  <Icon className="h-4 w-4" aria-hidden="true" />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-1.5 text-[12.5px] font-semibold leading-tight text-foreground">
                    <span className="truncate">{node.label}</span>
                    <span className={`h-1.5 w-1.5 flex-none rounded-full ${NODE_DOT[node.state]} ${node.state === "ok" ? "gk-live-dot" : ""}`} aria-hidden="true" />
                  </span>
                  <span className="mt-0.5 block truncate text-[11px] tabular-nums text-muted-foreground">{node.detail}</span>
                </span>
              </Link>
              {i < nodes.length - 1 && (
                <div className="hidden w-8 flex-none items-center justify-center lg:flex" aria-hidden="true">
                  <svg viewBox="0 0 32 14" className="h-3.5 w-8 overflow-visible">
                    <line x1="0" y1="7" x2="26" y2="7" stroke="hsl(var(--border))" strokeWidth="2" />
                    <line x1="0" y1="7" x2="26" y2="7" stroke="hsl(var(--primary))" strokeWidth="2" className="gk-flow-dash" strokeOpacity="0.8" />
                    <path d="M23 3l5 4-5 4" fill="none" stroke="hsl(var(--primary))" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}

export type DonutSlice = { name: string; value: number; color: string };

export function SeverityDonut({
  data,
  centerValue,
  centerLabel,
  size = 124,
  emptyText = "Sem dados no período",
}: {
  data: DonutSlice[];
  centerValue: string | number;
  centerLabel?: string;
  size?: number;
  emptyText?: string;
}) {
  const nonZero = useMemo(() => data.filter((d) => d.value > 0), [data]);
  const total = useMemo(() => data.reduce((a, b) => a + b.value, 0), [data]);
  const chartData = nonZero.length ? nonZero : [{ name: emptyText, value: 1, color: "hsl(var(--muted))" }];

  return (
    <div className="flex flex-wrap items-center gap-4 sm:flex-nowrap">
      <div className="relative flex-none" style={{ width: size, height: size }}>
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie
              data={chartData}
              dataKey="value"
              nameKey="name"
              cx="50%"
              cy="50%"
              innerRadius={Math.round(size * 0.34)}
              outerRadius={Math.round(size * 0.46)}
              paddingAngle={nonZero.length > 1 ? 2 : 0}
              stroke="none"
              isAnimationActive={false}
            >
              {chartData.map((entry, idx) => (
                <Cell key={`${entry.name}-${idx}`} fill={entry.color} />
              ))}
            </Pie>
            {nonZero.length > 0 && (
              <Tooltip
                contentStyle={{
                  background: "hsl(var(--popover))",
                  border: "1px solid hsl(var(--border))",
                  borderRadius: 8,
                  fontSize: 12,
                  color: "hsl(var(--popover-foreground))",
                }}
                itemStyle={{ color: "hsl(var(--popover-foreground))" }}
                formatter={(v: unknown) => [Number(v).toLocaleString("pt-BR"), ""]}
              />
            )}
          </PieChart>
        </ResponsiveContainer>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center text-center">
          <span className="text-base font-semibold leading-none tabular-nums text-foreground">{centerValue}</span>
          {centerLabel && <span className="mt-1 text-[10px] text-muted-foreground">{centerLabel}</span>}
        </div>
      </div>
      <ul className="min-w-0 flex-1 space-y-1.5 text-[12.5px]">
        {data.map((d) => {
          const pct = total > 0 ? Math.round((d.value / total) * 100) : 0;
          return (
            <li key={d.name} className="flex items-center justify-between gap-2">
              <span className="flex min-w-0 items-center gap-2 text-muted-foreground">
                <span className="h-2 w-2 flex-none rounded-full" style={{ background: d.color }} aria-hidden="true" />
                <span className="truncate">{d.name}</span>
              </span>
              <span className="flex items-baseline gap-1.5 tabular-nums">
                <strong className="font-semibold text-foreground">{d.value.toLocaleString("pt-BR")}</strong>
                {total > 0 && <span className="text-[11px] text-muted-foreground">{pct}%</span>}
              </span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

const GAUGE_COLOR = {
  ok: "#10b981",
  info: "#3b82f6",
  warn: "#f59e0b",
  bad: "#f43f5e",
} as const;

export function RadialGauge({
  value,
  max = 100,
  label,
  tone = "info",
  size = 76,
}: {
  value: number;
  max?: number;
  label?: string;
  tone?: keyof typeof GAUGE_COLOR;
  size?: number;
}) {
  const clamped = Math.max(0, Math.min(max, value));
  const stroke = Math.max(4, Math.round(size * 0.095));
  const r = (size - stroke) / 2;
  const circ = 2 * Math.PI * r;
  const offset = circ * (1 - (max > 0 ? clamped / max : 0));

  return (
    <div className="relative inline-flex flex-none items-center justify-center" style={{ width: size, height: size }}>
      <svg viewBox={`0 0 ${size} ${size}`} className="h-full w-full -rotate-90" aria-hidden="true">
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="hsl(var(--muted))" strokeWidth={stroke} />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={GAUGE_COLOR[tone]}
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={circ}
          strokeDashoffset={offset}
          className="transition-[stroke-dashoffset] duration-700 ease-out motion-reduce:transition-none"
        />
      </svg>
      <span className={`absolute font-semibold tabular-nums leading-none text-foreground ${size <= 48 ? "text-[11px]" : "text-base"}`}>
        {label ?? Math.round(clamped)}
      </span>
    </div>
  );
}

export type SankeyTriple = { src: string; port: string; dst: string; bytes: number; n: number };

const fmtBytes = (b: number) => {
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let v = b;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(i >= 2 ? 1 : 0)} ${u[i]}`;
};

const PALETTE = ["#3b82f6", "#06b6d4", "#10b981", "#f59e0b", "#6366f1"];

export function IpfixSankey({
  triples,
  compact = false,
  onPickIp,
  emptyText = "Sem fluxos IPFIX no período.",
}: {
  triples: SankeyTriple[];
  compact?: boolean;
  onPickIp?: (ip: string) => void;
  emptyText?: string;
}) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const layout = useMemo(() => {
    if (!triples.length) return null;
    const sumMap = (rows: SankeyTriple[], key: (t: SankeyTriple) => string) => {
      const m = new Map<string, number>();
      for (const r of rows) {
        const k = key(r);
        m.set(k, (m.get(k) ?? 0) + r.bytes);
      }
      return Array.from(m.entries()).sort((a, b) => b[1] - a[1]);
    };

    const limit = compact ? 4 : 5;
    const srcTop = sumMap(triples, (t) => t.src).slice(0, limit).map(([k]) => k);
    const portTop = sumMap(triples, (t) => t.port).slice(0, limit).map(([k]) => k);
    const dstTop = sumMap(triples, (t) => t.dst).slice(0, limit).map(([k]) => k);

    const srcSet = new Set(srcTop);
    const portSet = new Set(portTop);
    const dstSet = new Set(dstTop);
    const filtered = triples.filter((t) => srcSet.has(t.src) && portSet.has(t.port) && dstSet.has(t.dst));
    const useRows = filtered.length ? filtered : triples.slice(0, compact ? 6 : 12);

    const srcs = sumMap(useRows, (t) => t.src).slice(0, limit);
    const ports = sumMap(useRows, (t) => t.port).slice(0, limit);
    const dsts = sumMap(useRows, (t) => t.dst).slice(0, limit);

    const H = compact ? 156 : 248;
    const padY = 14;
    const gap = compact ? 10 : 12;
    const usable = H - padY * 2;

    const place = (list: [string, number][]) => {
      const total = list.reduce((a, b) => a + b[1], 0) || 1;
      const avail = Math.max(20, usable - gap * Math.max(0, list.length - 1));
      let y = padY;
      const map = new Map<string, { y: number; h: number; total: number; offset: number; color: string }>();
      list.forEach(([k, val], idx) => {
        const h = Math.max(10, (val / total) * avail);
        map.set(k, { y, h, total: val, offset: 0, color: PALETTE[idx % PALETTE.length] });
        y += h + gap;
      });
      return { list, map };
    };

    const sCol = place(srcs);
    const pCol = place(ports);
    const dCol = place(dsts);

    const pOutOffset = new Map<string, number>();
    const links = useRows
      .filter((r) => sCol.map.has(r.src) && pCol.map.has(r.port) && dCol.map.has(r.dst))
      .map((r) => {
        const sn = sCol.map.get(r.src)!;
        const pn = pCol.map.get(r.port)!;
        const dn = dCol.map.get(r.dst)!;
        const sh = Math.max(2.5, (r.bytes / (sn.total || 1)) * sn.h);
        const ph = Math.max(2.5, (r.bytes / (pn.total || 1)) * pn.h);
        const dh = Math.max(2.5, (r.bytes / (dn.total || 1)) * dn.h);
        const sy = sn.y + sn.offset + sh / 2;
        const pyIn = pn.y + pn.offset + ph / 2;
        const pOut = pOutOffset.get(r.port) ?? 0;
        const pyOut = pn.y + pOut + ph / 2;
        const dy = dn.y + dn.offset + dh / 2;
        sn.offset += sh;
        pn.offset += ph;
        pOutOffset.set(r.port, pOut + ph);
        dn.offset += dh;
        return { r, color: sn.color, w1: sh, w2: Math.min(ph, dh), sy, pyIn, pyOut, dy };
      });

    return { H, sCol, pCol, dCol, links };
  }, [triples, compact]);

  if (!layout || !layout.links.length) {
    return (
      <div className={`flex items-center justify-center rounded-lg border border-dashed border-border text-xs text-muted-foreground ${compact ? "h-36" : "h-56"}`}>
        {emptyText}
      </div>
    );
  }

  const W = compact ? 380 : 760;
  const x1 = compact ? 8 : 14;
  const x2 = W / 2 - 5;
  const x3 = W - (compact ? 18 : 24);
  const nw = 10;
  const hovered = hoverIdx !== null ? layout.links[hoverIdx] : null;
  const clip = (s: string) => (compact && s.length > 14 ? `${s.slice(0, 12)}…` : s);

  return (
    <div className="space-y-2">
      <svg viewBox={`0 0 ${W} ${layout.H}`} className="w-full overflow-visible" style={{ height: layout.H }} role="img" aria-label="Fluxo IPFIX de origens para destinos">
        {layout.links.map((lk, idx) => {
          const active = hoverIdx === null || hoverIdx === idx;
          const d1 = `M ${x1 + nw} ${lk.sy} C ${(x1 + x2) / 2} ${lk.sy}, ${(x1 + x2) / 2} ${lk.pyIn}, ${x2} ${lk.pyIn}`;
          const d2 = `M ${x2 + nw} ${lk.pyOut} C ${(x2 + x3) / 2} ${lk.pyOut}, ${(x2 + x3) / 2} ${lk.dy}, ${x3} ${lk.dy}`;
          return (
            <g
              key={`${lk.r.src}-${lk.r.port}-${lk.r.dst}-${idx}`}
              onMouseEnter={() => setHoverIdx(idx)}
              onMouseLeave={() => setHoverIdx(null)}
              className="cursor-pointer"
            >
              <path d={d1} fill="none" stroke={lk.color} strokeWidth={Math.max(2, lk.w1)} strokeOpacity={active ? (hoverIdx === idx ? 0.58 : 0.28) : 0.08} className="transition-opacity duration-150" />
              <path d={d2} fill="none" stroke={lk.color} strokeWidth={Math.max(2, lk.w2)} strokeOpacity={active ? (hoverIdx === idx ? 0.58 : 0.28) : 0.08} className="transition-opacity duration-150" />
              {hoverIdx === idx && (
                <>
                  <path d={d1} fill="none" stroke={lk.color} strokeWidth={2} className="gk-flow-dash" />
                  <path d={d2} fill="none" stroke={lk.color} strokeWidth={2} className="gk-flow-dash" />
                </>
              )}
            </g>
          );
        })}

        {layout.sCol.list.map(([k]) => {
          const n = layout.sCol.map.get(k)!;
          return (
            <g key={`s-${k}`} onClick={() => onPickIp?.(k)} className={onPickIp ? "cursor-pointer" : ""}>
              <rect x={x1} y={n.y} width={nw} height={n.h} rx={3} fill={n.color} />
              <text x={x1 + nw + 6} y={n.y + n.h / 2 + 4} fill="hsl(var(--foreground))" fontSize={compact ? 9.5 : 11} fontWeight="500">{clip(k)}</text>
            </g>
          );
        })}

        {layout.pCol.list.map(([k]) => {
          const n = layout.pCol.map.get(k)!;
          return (
            <g key={`p-${k}`}>
              <rect x={x2} y={n.y} width={nw} height={n.h} rx={3} fill="hsl(var(--border))" stroke="hsl(var(--primary))" strokeOpacity="0.6" strokeWidth="1" />
              <text x={x2 + nw / 2} y={Math.max(10, n.y - 4)} textAnchor="middle" fill="hsl(var(--muted-foreground))" fontSize={compact ? 9 : 10.5} fontWeight="600">{k}</text>
            </g>
          );
        })}

        {layout.dCol.list.map(([k]) => {
          const n = layout.dCol.map.get(k)!;
          return (
            <g key={`d-${k}`} onClick={() => onPickIp?.(k)} className={onPickIp ? "cursor-pointer" : ""}>
              <rect x={x3} y={n.y} width={nw} height={n.h} rx={3} fill={n.color} />
              <text x={x3 - 6} y={n.y + n.h / 2 + 4} textAnchor="end" fill="hsl(var(--foreground))" fontSize={compact ? 9.5 : 11} fontWeight="500">{clip(k)}</text>
            </g>
          );
        })}
      </svg>

      <div className="flex min-h-[20px] items-center justify-between gap-2 text-[11.5px] text-muted-foreground">
        {hovered ? (
          <span className="flex flex-wrap items-center gap-1.5 text-foreground tabular-nums">
            <strong className="font-mono text-[11px]">{hovered.r.src}</strong>
            <ArrowRight className="h-3 w-3 text-muted-foreground" aria-hidden="true" />
            <span>{hovered.r.port}</span>
            <ArrowRight className="h-3 w-3 text-muted-foreground" aria-hidden="true" />
            <strong className="font-mono text-[11px]">{hovered.r.dst}</strong>
            <span className="text-muted-foreground">· {fmtBytes(hovered.r.bytes)} · {hovered.r.n.toLocaleString("pt-BR")} fluxos</span>
          </span>
        ) : (
          <span>{onPickIp ? "Passe o mouse para detalhar ou clique em um IP para filtrar." : "Passe o mouse sobre um fluxo para ver volume e contagem."}</span>
        )}
      </div>
    </div>
  );
}
