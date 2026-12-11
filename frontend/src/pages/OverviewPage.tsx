import React, { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BarChart3,
  CheckCircle2,
  Download,
  FileText,
  Globe,
  ShieldAlert,
  ShieldCheck,
  Skull
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis
} from 'recharts';
import { GlowingRingGauge, KpiSparkCard, ThreatDistBars } from '../components/SocWidgets';

export interface TrafficLog {
  id: number;
  source_ip: string;
  method: string;
  path: string;
  payload: string;
  predicted_attack: string;
  confidence: number;
  detector_source: string;
  action_taken: string;
  status_code: number;
  created_at: string;
}

export interface OverviewData {
  shield_active: boolean;
  mode: 'ml' | 'ai';
  ai_ready: boolean;
  target_url: string;
  cards: {
    total_requests: number;
    detected_attacks: number;
    blocked_requests: number;
    blocked_ips: number;
  };
  by_type: { name: string; count: number }[];
  logs: TrafficLog[];
}

interface OverviewPageProps {
  data: OverviewData | null;
  searchQuery?: string;
  onBlockIp?: (ip: string) => void;
}

export const OverviewPage: React.FC<OverviewPageProps> = ({
  data,
  searchQuery = '',
  onBlockIp
}) => {
  const [range, setRange] = useState<'1h' | '24h' | '7d' | '30d'>('1h');
  const [selectedPayload, setSelectedPayload] = useState<string | null>(null);

  const c = data?.cards;
  const totalReq = c?.total_requests ?? 0;
  const attacks = c?.detected_attacks ?? 0;
  const blockedReq = c?.blocked_requests ?? 0;
  const blockedIps = c?.blocked_ips ?? 0;
  const normalCount = Math.max(0, totalReq - attacks);

  const logs = data?.logs ?? [];
  const filteredLogs = searchQuery.trim()
    ? logs.filter((l) =>
        `${l.source_ip} ${l.path} ${l.payload} ${l.predicted_attack} ${l.action_taken}`
          .toLowerCase()
          .includes(searchQuery.toLowerCase())
      )
    : logs;

  const countOf = (name: string) =>
    data?.by_type.find((b) => b.name === name)?.count ?? 0;

  const sqliCount = countOf('SQL_INJECTION');
  const bruteCount = countOf('BRUTE_FORCE');
  const travCount = countOf('PATH_TRAVERSAL');
  const otherAtk = Math.max(0, attacks - sqliCount - bruteCount - travCount);

  const detectionRate = totalReq ? Math.round((attacks / totalReq) * 100) : 0;
  const preventionRate = attacks ? Math.round((blockedReq / attacks) * 100) : data?.shield_active ? 100 : 0;
  const unblockedRisk = attacks ? Math.max(0, 100 - preventionRate) : 0;

  // Build time-series buckets from real logs
  const sliceCount = range === '1h' ? 16 : range === '24h' ? 24 : range === '7d' ? 36 : 50;
  const recent = logs.slice(0, sliceCount).reverse();
  const areaSeries =
    recent.length > 0
      ? recent.map((l, idx) => ({
          time: l.created_at.slice(11, 19) || `#${idx + 1}`,
          incoming: l.predicted_attack === 'NORMAL' ? 3 : 4,
          outgoing: l.predicted_attack === 'NORMAL' ? 2 : 1,
          suspicious: l.predicted_attack === 'BRUTE_FORCE' ? 3 : l.predicted_attack !== 'NORMAL' ? 2 : 0,
          attacks: l.predicted_attack !== 'NORMAL' ? (l.action_taken === 'BLOCKED' ? 3 : 4) : 0
        }))
      : [
          { time: '00:00', incoming: 2, outgoing: 2, suspicious: 0, attacks: 0 },
          { time: '00:05', incoming: 3, outgoing: 3, suspicious: 0, attacks: 0 }
        ];

  const barSeries =
    recent.length > 0
      ? recent.slice(-18).map((l, idx) => ({
          t: l.created_at.slice(11, 16) || `#${idx + 1}`,
          hits: l.predicted_attack !== 'NORMAL' ? Math.max(1, Math.round(l.confidence * 10)) : 1
        }))
      : [{ t: 'Now', hits: 0 }];

  const latestThreat = logs.find((l) => l.predicted_attack !== 'NORMAL') || null;

  return (
    <div className="space-y-5">
      {/* Row 1: 5 KPI Sparkline Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-4">
        <KpiSparkCard
          title="Security Events"
          value={totalReq.toLocaleString()}
          delta={totalReq > 0 ? '+Live telemetry' : 'Awaiting traffic'}
          deltaPositive
          color="#00e5ff"
          icon={<Activity className="w-5 h-5" />}
          sparkData={areaSeries.map((a) => a.incoming)}
        />
        <KpiSparkCard
          title="Active Threats"
          value={attacks.toLocaleString()}
          delta={attacks > 0 ? `${detectionRate}% of traffic` : '0% threat ratio'}
          deltaPositive={attacks === 0}
          color="#f43f5e"
          icon={<AlertTriangle className="w-5 h-5" />}
          sparkData={areaSeries.map((a) => a.attacks)}
        />
        <KpiSparkCard
          title="Normal Requests"
          value={normalCount.toLocaleString()}
          delta="Verified clean"
          deltaPositive
          color="#38bdf8"
          icon={<Globe className="w-5 h-5" />}
          sparkData={areaSeries.map((a) => a.outgoing)}
        />
        <KpiSparkCard
          title="Blocked Connections"
          value={blockedReq.toLocaleString()}
          delta={data?.shield_active ? 'Shield enforcing' : 'Shield standby'}
          deltaPositive={Boolean(data?.shield_active)}
          color="#10b981"
          icon={<ShieldCheck className="w-5 h-5" />}
          sparkData={recent.map((l) => (l.action_taken === 'BLOCKED' ? 3 : 1))}
        />
        <KpiSparkCard
          title="Blocked IPs"
          value={blockedIps.toLocaleString()}
          delta={blockedIps > 0 ? 'Active firewall bans' : 'No active bans'}
          deltaPositive={blockedIps === 0}
          color="#fb7185"
          icon={<Skull className="w-5 h-5" />}
          sparkData={areaSeries.map((a) => a.suspicious)}
        />
      </div>

      {/* Row 2: Network Traffic Overview + 3 Glowing Ring Gauges */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-7 card-surface rounded-xl p-5 flex flex-col justify-between">
          <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
            <div className="flex items-center gap-2">
              <BarChart3 className="w-4 h-4 accent-text" />
              <span className="text-sm font-semibold text-white">Network Traffic Overview</span>
            </div>
            <div className="flex items-center gap-4 text-[11px] text-slate-400">
              <span className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-sky-400" /> Incoming
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-emerald-400" /> Normal
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-violet-400" /> Suspicious
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-rose-400" /> Attacks
              </span>
            </div>
            <div className="flex rounded-lg bg-slate-900/80 border border-slate-800 p-0.5 text-[11px] font-mono-code">
              {(['1h', '24h', '7d', '30d'] as const).map((r) => (
                <button
                  key={r}
                  onClick={() => setRange(r)}
                  className={`px-2.5 py-1 rounded-md transition-colors ${
                    range === r ? 'bg-sky-500 text-slate-950 font-bold' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {r}
                </button>
              ))}
            </div>
          </div>

          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={areaSeries}>
                <defs>
                  <linearGradient id="gIncoming" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#38bdf8" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="gNormal" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#10b981" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="gAttacks" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#f43f5e" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="#16243b" strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="time" tick={{ fill: '#64748b', fontSize: 10 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: '#64748b', fontSize: 10 }} axisLine={false} tickLine={false} width={28} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#09111e',
                    borderColor: '#1e3252',
                    borderRadius: '10px',
                    fontSize: '11px'
                  }}
                />
                <Area type="monotone" dataKey="incoming" stroke="#38bdf8" strokeWidth={2} fill="url(#gIncoming)" />
                <Area type="monotone" dataKey="outgoing" stroke="#10b981" strokeWidth={2} fill="url(#gNormal)" />
                <Area type="monotone" dataKey="suspicious" stroke="#a855f7" strokeWidth={1.8} fill="transparent" />
                <Area type="monotone" dataKey="attacks" stroke="#f43f5e" strokeWidth={2} fill="url(#gAttacks)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="xl:col-span-5 card-surface rounded-xl p-5 flex flex-col justify-between">
          <div className="text-sm font-semibold text-white mb-2">Detection &amp; Prevention Metrics</div>
          <div className="grid grid-cols-3 gap-3 my-auto py-2">
            <GlowingRingGauge
              label="Threat Detection"
              pct={detectionRate}
              trend={`${attacks} detected`}
              trendPositive={attacks === 0}
              color="#00e5ff"
              sublabel="Identified threats from total events"
            />
            <GlowingRingGauge
              label="Attack Prevention"
              pct={preventionRate}
              trend={`${blockedReq} blocked`}
              trendPositive
              color="#10b981"
              sublabel="Blocked threats successfully"
            />
            <GlowingRingGauge
              label="Critical Risk"
              pct={unblockedRisk}
              trend={data?.shield_active ? 'Shield ON' : 'Shield OFF'}
              trendPositive={unblockedRisk === 0}
              color={unblockedRisk > 0 ? '#f43f5e' : '#64748b'}
              sublabel="Unblocked attack exposure"
            />
          </div>
        </div>
      </div>

      {/* Row 3: Threat Distribution + Critical Intrusion Alert + Attack Activity */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-4 card-surface rounded-xl p-5">
          <div className="flex items-center gap-2 text-sm font-semibold text-white mb-4">
            <ShieldCheck className="w-4 h-4 accent-text" />
            Threat Distribution
          </div>
          <ThreatDistBars
            items={[
              { label: 'SQL Injection', count: sqliCount, color: '#f43f5e' },
              { label: 'Brute Force', count: bruteCount, color: '#f59e0b' },
              { label: 'Path Traversal', count: travCount, color: '#eab308' },
              { label: 'XSS / AI Anomaly', count: otherAtk, color: '#a855f7' },
              { label: 'Normal Traffic', count: normalCount, color: '#00e5ff' }
            ]}
          />
        </div>

        <div
          className={`xl:col-span-4 rounded-xl p-5 border flex flex-col justify-between ${
            latestThreat
              ? 'bg-gradient-to-b from-rose-950/35 to-[#0a1322] border-rose-500/45 shadow-[0_0_24px_rgba(244,63,94,0.14)]'
              : 'card-surface'
          }`}
        >
          <div className="flex items-center justify-between gap-2">
            <span
              className={`px-2.5 py-1 rounded-md text-xs font-semibold flex items-center gap-1.5 ${
                latestThreat ? 'bg-rose-500/20 text-rose-300 border border-rose-500/40' : 'bg-emerald-500/20 text-emerald-300'
              }`}
            >
              {latestThreat ? <ShieldAlert className="w-3.5 h-3.5" /> : <CheckCircle2 className="w-3.5 h-3.5" />}
              {latestThreat ? 'Critical Alert' : 'All Clear'}
            </span>
            <span className="text-[11px] font-mono-code text-emerald-400">
              {latestThreat ? latestThreat.created_at.slice(11, 19) : 'Live'}
            </span>
          </div>

          {latestThreat ? (
            <>
              <div className="my-3">
                <div className="text-sm font-bold text-white">
                  {latestThreat.predicted_attack.replace(/_/g, ' ')}
                </div>
                <div className="text-xs text-slate-400 truncate mt-0.5">
                  Detector: {latestThreat.detector_source} ({Math.round(latestThreat.confidence * 100)}% conf)
                </div>
              </div>
              <div className="space-y-1 text-xs font-mono-code text-slate-300 mb-3">
                <div className="flex justify-between">
                  <span className="text-slate-500">Source IP:</span>
                  <span>{latestThreat.source_ip}</span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-slate-500">Target:</span>
                  <span className="truncate">{latestThreat.method} {latestThreat.path}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Action:</span>
                  <span className={latestThreat.action_taken === 'BLOCKED' ? 'text-emerald-400' : 'text-rose-400'}>
                    {latestThreat.action_taken} ({latestThreat.status_code})
                  </span>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-2 text-xs">
                <button
                  onClick={() =>
                    setSelectedPayload(
                      selectedPayload === latestThreat.payload ? null : latestThreat.payload
                    )
                  }
                  className="py-1.5 rounded-lg border border-sky-500/40 bg-sky-500/15 text-sky-300 font-semibold"
                >
                  {selectedPayload ? 'Hide Payload' : 'View Details'}
                </button>
                <button
                  onClick={() => onBlockIp && onBlockIp(latestThreat.source_ip)}
                  className="py-1.5 rounded-lg border border-rose-500/40 bg-rose-500/15 text-rose-300 font-semibold"
                >
                  Block IP
                </button>
              </div>
              {selectedPayload && (
                <div className="mt-2 p-2 rounded bg-black/50 border border-slate-800 text-[11px] font-mono-code text-rose-200 break-all">
                  {selectedPayload}
                </div>
              )}
            </>
          ) : (
            <div className="py-8 text-center text-xs text-slate-400">
              No malicious intrusions recorded yet. Launch an attack in Target &amp; Attack Lab to inspect live alerts.
            </div>
          )}
        </div>

        <div className="xl:col-span-4 card-surface rounded-xl p-5 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-3">
            <span className="text-sm font-semibold text-white flex items-center gap-2">
              <BarChart3 className="w-4 h-4 accent-text" />
              Attack Activity
            </span>
            <span className="text-[11px] font-mono-code text-slate-400">Recent {barSeries.length} events</span>
          </div>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={barSeries}>
                <CartesianGrid stroke="#16243b" strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="t" tick={{ fill: '#64748b', fontSize: 10 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: '#64748b', fontSize: 10 }} axisLine={false} tickLine={false} width={24} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#09111e',
                    borderColor: '#1e3252',
                    borderRadius: '8px',
                    fontSize: '11px'
                  }}
                />
                <Bar dataKey="hits" fill="#00e5ff" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Row 4: Live Traffic Telemetry Table + CSV / PDF Report Exports */}
      <div className="card-surface rounded-xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Live Traffic Telemetry ({filteredLogs.length})
          </span>
          <div className="flex items-center gap-2 text-xs font-mono-code">
            <a
              href="/api/reports/csv"
              className="px-2.5 py-1.5 rounded-lg border border-slate-700 hover:border-cyan-400 text-slate-200 flex items-center gap-1.5"
            >
              <Download className="w-3.5 h-3.5 accent-text" /> CSV Report
            </a>
            <a
              href="/api/reports/pdf"
              className="px-2.5 py-1.5 rounded-lg border border-slate-700 hover:border-cyan-400 text-slate-200 flex items-center gap-1.5"
            >
              <FileText className="w-3.5 h-3.5 accent-text" /> PDF Report
            </a>
          </div>
        </div>

        <div className="overflow-x-auto max-h-72 overflow-y-auto">
          <table className="w-full text-left text-xs font-mono-code">
            <thead className="text-slate-400 border-b border-slate-800/80 sticky top-0 bg-[#0b1322]">
              <tr>
                <th className="py-2 pr-3">Time</th>
                <th className="py-2 pr-3">Source IP</th>
                <th className="py-2 pr-3">Endpoint</th>
                <th className="py-2 pr-3">Prediction</th>
                <th className="py-2 pr-3">Conf</th>
                <th className="py-2 pr-3">Detector</th>
                <th className="py-2 pr-3">Action</th>
                <th className="py-2">Payload</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {filteredLogs.slice(0, 25).map((l) => (
                <tr key={l.id} className="hover:bg-white/[0.03]">
                  <td className="py-2 pr-3 text-slate-400">{l.created_at.slice(11, 19)}</td>
                  <td className="py-2 pr-3 text-slate-200">{l.source_ip}</td>
                  <td className="py-2 pr-3 text-slate-300">
                    {l.method} {l.path}
                  </td>
                  <td className="py-2 pr-3">
                    <span
                      className={`px-2 py-0.5 rounded-md ${
                        l.predicted_attack === 'NORMAL'
                          ? 'bg-emerald-500/15 text-emerald-300'
                          : 'bg-rose-500/20 text-rose-300'
                      }`}
                    >
                      {l.predicted_attack}
                    </span>
                  </td>
                  <td className="py-2 pr-3 text-slate-300">{Math.round(l.confidence * 100)}%</td>
                  <td className="py-2 pr-3 text-slate-400">{l.detector_source}</td>
                  <td className="py-2 pr-3">
                    <span
                      className={
                        l.action_taken === 'BLOCKED'
                          ? 'text-emerald-400 font-semibold'
                          : l.action_taken === 'DETECTED_UNBLOCKED'
                          ? 'text-amber-400 font-semibold'
                          : 'text-slate-400'
                      }
                    >
                      {l.action_taken} ({l.status_code})
                    </span>
                  </td>
                  <td className="py-2 max-w-[220px] truncate text-slate-400" title={l.payload}>
                    {l.payload}
                  </td>
                </tr>
              ))}
              {filteredLogs.length === 0 && (
                <tr>
                  <td colSpan={8} className="py-6 text-center text-slate-500">
                    No matching traffic logs yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
