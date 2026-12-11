import React, { useEffect, useState } from 'react';
import { Activity, Shield, ShieldOff, Unlock } from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis
} from 'recharts';
import { GlowingRingGauge } from '../components/SocWidgets';
import type { OverviewData } from './OverviewPage';

interface BlockedRow {
  ip_address: string;
  reason: string;
  attack_type: string;
  blocked_at: string;
}

export const ShieldPage: React.FC<{
  onRefresh: () => void;
  overview: OverviewData | null;
}> = ({ onRefresh, overview }) => {
  const [shieldActive, setShieldActive] = useState(false);
  const [blocked, setBlocked] = useState<BlockedRow[]>([]);

  const load = async () => {
    const res = await fetch('/api/shield/blocked');
    if (res.ok) {
      const j = await res.json();
      setShieldActive(Boolean(j.shield_active));
      setBlocked(j.blocked_ips || []);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const toggleShield = async () => {
    const res = await fetch('/api/shield/toggle', { method: 'POST' });
    if (res.ok) {
      const j = await res.json();
      setShieldActive(Boolean(j.shield_active));
      onRefresh();
    }
  };

  const unblock = async (ip: string) => {
    await fetch(`/api/shield/blocked/${encodeURIComponent(ip)}`, { method: 'DELETE' });
    load();
    onRefresh();
  };

  const attacks = overview?.cards.detected_attacks ?? 0;
  const blockedReq = overview?.cards.blocked_requests ?? 0;
  const mitigationPct = attacks ? Math.round((blockedReq / attacks) * 100) : shieldActive ? 100 : 0;
  const enforcementPct = shieldActive ? 100 : 0;
  const unblockedPct = attacks ? Math.max(0, 100 - mitigationPct) : 0;

  const logs = overview?.logs ?? [];
  const shieldSeries =
    logs.length > 0
      ? logs
          .slice(0, 18)
          .reverse()
          .map((l, idx) => ({
            t: l.created_at.slice(11, 19) || `#${idx + 1}`,
            blocked: l.action_taken === 'BLOCKED' ? 3 : 0,
            unblocked: l.action_taken === 'DETECTED_UNBLOCKED' ? 3 : 0
          }))
      : [{ t: 'Now', blocked: 0, unblocked: 0 }];

  return (
    <div className="space-y-5">
      {/* Shield Status Banner */}
      <div className="card-surface rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-white flex items-center gap-2">
            {shieldActive ? (
              <Shield className="w-5 h-5 text-emerald-400" />
            ) : (
              <ShieldOff className="w-5 h-5 text-rose-400" />
            )}
            Sovren Active Shield Enforcement
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Blocking only triggers when Shield is activated. When OFF, attacks are logged as
            DETECTED_UNBLOCKED.
          </p>
        </div>

        <button
          onClick={toggleShield}
          className={`px-4 py-2 rounded-lg font-semibold text-xs border ${
            shieldActive
              ? 'bg-emerald-500/20 border-emerald-400 text-emerald-200'
              : 'bg-rose-500/20 border-rose-400 text-rose-200'
          }`}
        >
          {shieldActive ? 'SHIELD ACTIVE — CLICK TO DISABLE' : 'SHIELD OFF — CLICK TO ACTIVATE'}
        </button>
      </div>

      {/* Shield Glowing Circles + Blocked vs Unblocked Graph */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-5 card-surface rounded-xl p-5 flex flex-col justify-between">
          <div className="text-sm font-semibold text-white mb-2">Firewall Enforcement Gauges</div>
          <div className="grid grid-cols-3 gap-2 my-auto py-2">
            <GlowingRingGauge
              label="Shield State"
              pct={enforcementPct}
              trend={shieldActive ? 'ONLINE' : 'STANDBY'}
              trendPositive={shieldActive}
              color={shieldActive ? '#10b981' : '#f43f5e'}
              sublabel="Real-time HTTP 403 gate"
              size={104}
            />
            <GlowingRingGauge
              label="Mitigated"
              pct={mitigationPct}
              trend={`${blockedReq} blocked`}
              trendPositive
              color="#00e5ff"
              sublabel="Attacks stopped by Shield"
              size={104}
            />
            <GlowingRingGauge
              label="Bypassed"
              pct={unblockedPct}
              trend={`${blocked.length} IP bans`}
              trendPositive={unblockedPct === 0}
              color={unblockedPct > 0 ? '#f43f5e' : '#64748b'}
              sublabel="Logged while Shield OFF"
              size={104}
            />
          </div>
        </div>

        <div className="xl:col-span-7 card-surface rounded-xl p-5">
          <div className="flex items-center justify-between mb-3">
            <span className="text-sm font-semibold text-white flex items-center gap-2">
              <Activity className="w-4 h-4 accent-text" />
              Blocked vs. Unblocked Threat Timeline
            </span>
            <div className="flex items-center gap-3 text-[11px] text-slate-400">
              <span className="flex items-center gap-1">
                <span className="w-2 h-2 rounded-full bg-emerald-400" /> Blocked
              </span>
              <span className="flex items-center gap-1">
                <span className="w-2 h-2 rounded-full bg-rose-400" /> Unblocked
              </span>
            </div>
          </div>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={shieldSeries}>
                <defs>
                  <linearGradient id="gShieldBlk" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#10b981" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="gShieldUnblk" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#f43f5e" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="#16243b" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="t"
                  tick={{ fill: '#64748b', fontSize: 10 }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  tick={{ fill: '#64748b', fontSize: 10 }}
                  axisLine={false}
                  tickLine={false}
                  width={24}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#09111e',
                    borderColor: '#1e3252',
                    borderRadius: '8px',
                    fontSize: '11px'
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="blocked"
                  stroke="#10b981"
                  strokeWidth={2}
                  fill="url(#gShieldBlk)"
                />
                <Area
                  type="monotone"
                  dataKey="unblocked"
                  stroke="#f43f5e"
                  strokeWidth={2}
                  fill="url(#gShieldUnblk)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Blocked IPs Table */}
      <div className="card-surface rounded-xl p-5 overflow-x-auto">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
          Blocked Attacker IPs ({blocked.length})
        </h3>
        <table className="w-full text-left text-xs font-mono-code">
          <thead className="text-slate-400 border-b border-slate-800">
            <tr>
              <th className="py-2 pr-4">IP Address</th>
              <th className="py-2 pr-4">Attack Type</th>
              <th className="py-2 pr-4">Reason</th>
              <th className="py-2 pr-4">Blocked At</th>
              <th className="py-2">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {blocked.length === 0 ? (
              <tr>
                <td colSpan={5} className="py-6 text-center text-slate-500">
                  No blocked IPs. Activate Shield and launch an attack to verify blocking.
                </td>
              </tr>
            ) : (
              blocked.map((b) => (
                <tr key={b.ip_address}>
                  <td className="py-2 pr-4 text-rose-300">{b.ip_address}</td>
                  <td className="py-2 pr-4">{b.attack_type}</td>
                  <td className="py-2 pr-4">{b.reason}</td>
                  <td className="py-2 pr-4 text-slate-400">{b.blocked_at}</td>
                  <td className="py-2">
                    <button
                      onClick={() => unblock(b.ip_address)}
                      className="px-2.5 py-1 rounded border border-emerald-500/40 text-emerald-300 flex items-center gap-1"
                    >
                      <Unlock className="w-3 h-3" /> Unblock
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
