import React from 'react';
import { Area, AreaChart, ResponsiveContainer } from 'recharts';

export interface KpiSparkCardProps {
  title: string;
  value: string | number;
  delta: string;
  deltaPositive?: boolean;
  color: string;
  icon: React.ReactNode;
  sparkData?: number[];
}

export const KpiSparkCard: React.FC<KpiSparkCardProps> = ({
  title,
  value,
  delta,
  deltaPositive = true,
  color,
  icon,
  sparkData
}) => {
  const series = (sparkData && sparkData.length > 1 ? sparkData : [2, 4, 3, 6, 5, 8, 7, 10]).map(
    (v, i) => ({ i, v })
  );
  const gradId = `spark-${title.replace(/[^a-zA-Z0-9]/g, '')}`;

  return (
    <div className="card-surface rounded-xl p-4 flex flex-col justify-between gap-2 relative overflow-hidden">
      <div className="flex items-start gap-3">
        <div
          className="w-10 h-10 rounded-lg flex items-center justify-center shrink-0 border"
          style={{
            backgroundColor: `${color}18`,
            borderColor: `${color}45`,
            color
          }}
        >
          {icon}
        </div>
        <div className="min-w-0">
          <div className="text-2xl font-bold text-white font-mono-code leading-tight truncate">
            {value}
          </div>
          <div className="text-xs text-slate-400 truncate mt-0.5">{title}</div>
        </div>
      </div>

      <div className="flex items-end justify-between gap-2 pt-1">
        <span
          className={`text-[11px] font-mono-code font-medium ${
            deltaPositive ? 'text-emerald-400' : 'text-rose-400'
          }`}
        >
          {delta}
        </span>
        <div className="w-20 h-8 shrink-0">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={series}>
              <defs>
                <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor={color} stopOpacity={0.45} />
                  <stop offset="95%" stopColor={color} stopOpacity={0} />
                </linearGradient>
              </defs>
              <Area
                type="monotone"
                dataKey="v"
                stroke={color}
                strokeWidth={1.8}
                fill={`url(#${gradId})`}
                isAnimationActive={false}
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  );
};

export interface GlowingRingGaugeProps {
  label: string;
  sublabel?: string;
  pct: number;
  trend?: string;
  trendPositive?: boolean;
  color: string;
  size?: number;
}

export const GlowingRingGauge: React.FC<GlowingRingGaugeProps> = ({
  label,
  sublabel,
  pct,
  trend,
  trendPositive = true,
  color,
  size = 116
}) => {
  const clamped = Math.min(100, Math.max(0, Math.round(pct)));
  const r = 44;
  const circ = 2 * Math.PI * r;
  const offset = circ - (clamped / 100) * circ;

  return (
    <div className="flex flex-col items-center text-center">
      <div
        className="relative flex items-center justify-center"
        style={{ width: size, height: size }}
      >
        <svg className="w-full h-full -rotate-90" viewBox="0 0 112 112">
          <circle cx="56" cy="56" r={r} fill="none" stroke="#142034" strokeWidth="9" />
          <circle
            cx="56"
            cy="56"
            r={r}
            fill="none"
            stroke={color}
            strokeWidth="9"
            strokeLinecap="round"
            strokeDasharray={circ}
            strokeDashoffset={offset}
            style={{ filter: `drop-shadow(0 0 8px ${color}99)` }}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center px-2">
          <span className="text-2xl font-bold text-white font-mono-code leading-none">
            {clamped}%
          </span>
          <span className="text-[10px] text-slate-300 font-medium mt-1 leading-tight">
            {label}
          </span>
        </div>
      </div>
      {trend && (
        <div
          className={`text-[11px] font-mono-code font-semibold mt-1.5 ${
            trendPositive ? 'text-emerald-400' : 'text-rose-400'
          }`}
        >
          {trend}
        </div>
      )}
      {sublabel && <div className="text-[11px] text-slate-400 mt-0.5 max-w-[140px]">{sublabel}</div>}
    </div>
  );
};

export interface DistBarItem {
  label: string;
  count: number;
  color: string;
}

export const ThreatDistBars: React.FC<{ items: DistBarItem[] }> = ({ items }) => {
  const maxVal = Math.max(1, ...items.map((i) => i.count));
  return (
    <div className="space-y-3">
      {items.map((item) => {
        const w = Math.max(4, Math.round((item.count / maxVal) * 100));
        return (
          <div key={item.label} className="grid grid-cols-12 items-center gap-2 text-xs">
            <span className="col-span-4 text-slate-300 truncate">{item.label}</span>
            <div className="col-span-6 h-3 rounded-full bg-slate-900/90 overflow-hidden">
              <div
                className="h-full rounded-full transition-all"
                style={{
                  width: `${w}%`,
                  background: `linear-gradient(90deg, ${item.color}cc, ${item.color})`,
                  boxShadow: `0 0 10px ${item.color}66`
                }}
              />
            </div>
            <span className="col-span-2 text-right font-mono-code text-slate-200 font-semibold">
              {item.count}
            </span>
          </div>
        );
      })}
    </div>
  );
};
