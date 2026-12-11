import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  CheckCircle2,
  Cpu,
  Lock,
  Plus,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Sliders,
  Trash2,
  Unlock,
  Zap
} from 'lucide-react';
import { GlowingRingGauge } from '../components/SocWidgets';
import type { OverviewData } from './OverviewPage';

interface DefensePolicy {
  shield_active: boolean;
  emergency_lockdown: boolean;
  auto_block_enabled: boolean;
  protect_brute_force: boolean;
  brute_force_threshold: number;
  brute_force_window_sec: number;
  password_lockout_seconds: number;
  ddos_rate_limit_enabled: boolean;
  ddos_max_requests: number;
  ddos_window_sec: number;
  subnet_rate_limit_enabled: boolean;
  subnet_max_requests: number;
  global_ddos_enabled: boolean;
  global_max_requests: number;
  global_window_sec: number;
  surge_lockdown_seconds: number;
  max_concurrent_requests: number;
  protect_sqli: boolean;
  protect_path_traversal: boolean;
  protect_xss_cmdi: boolean;
  geoip_enrichment_enabled: boolean;
}

interface DefenseTelemetry {
  in_flight_requests: number;
  global_window_hits: number;
  global_window_sec: number;
  surge_active: boolean;
  emergency_lockdown: boolean;
  surge_remaining_sec: number;
  active_lockouts: number;
  tracked_ips: number;
  tracked_subnets: number;
  blocked_cache_count: number;
  trusted_ips: string[];
  dropped_flood_total: number;
  dropped_per_ip: number;
  dropped_subnet: number;
  dropped_global_surge: number;
  dropped_concurrency: number;
  dropped_lockout: number;
  peak_concurrent: number;
  peak_window_hits: number;
}

interface TrustedIpRow {
  ip_address: string;
  note: string;
  added_at: string;
}

const DEFAULT_POLICY: DefensePolicy = {
  shield_active: false,
  emergency_lockdown: false,
  auto_block_enabled: true,
  protect_brute_force: true,
  brute_force_threshold: 4,
  brute_force_window_sec: 15,
  password_lockout_seconds: 60,
  ddos_rate_limit_enabled: true,
  ddos_max_requests: 25,
  ddos_window_sec: 10,
  subnet_rate_limit_enabled: true,
  subnet_max_requests: 45,
  global_ddos_enabled: true,
  global_max_requests: 80,
  global_window_sec: 10,
  surge_lockdown_seconds: 30,
  max_concurrent_requests: 30,
  protect_sqli: true,
  protect_path_traversal: true,
  protect_xss_cmdi: true,
  geoip_enrichment_enabled: true
};

export const DefenseControlPage: React.FC<{
  overview: OverviewData | null;
  onRefresh: () => void;
}> = ({ overview, onRefresh }) => {
  const [policy, setPolicy] = useState<DefensePolicy>(DEFAULT_POLICY);
  const [telemetry, setTelemetry] = useState<DefenseTelemetry | null>(null);
  const [trustedIps, setTrustedIps] = useState<TrustedIpRow[]>([]);
  const [newTrustedIp, setNewTrustedIp] = useState('');
  const [newTrustedNote, setNewTrustedNote] = useState('Operator Workstation');
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const loadStatus = async () => {
    try {
      const res = await fetch('/api/defense/status');
      if (res.ok) {
        const j = await res.json();
        if (j.policy) setPolicy(j.policy);
        if (j.telemetry) setTelemetry(j.telemetry);
        setTrustedIps(j.trusted_ips || []);
      }
    } catch {
      // backend offline
    }
  };

  useEffect(() => {
    loadStatus();
    const id = setInterval(loadStatus, 2500);
    return () => clearInterval(id);
  }, []);

  const savePolicy = async (e?: React.FormEvent, override?: Partial<DefensePolicy>) => {
    if (e) e.preventDefault();
    setSaving(true);
    setStatusMsg(null);
    const next = { ...policy, ...override };
    try {
      const res = await fetch('/api/defense/policy', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(next)
      });
      if (res.ok) {
        const j = await res.json();
        if (j.policy) setPolicy(j.policy);
        if (j.telemetry) setTelemetry(j.telemetry);
        setStatusMsg('Defense & Attack Control policy saved and enforced live.');
        onRefresh();
      }
    } finally {
      setSaving(false);
    }
  };

  const toggleShield = async () => {
    const res = await fetch('/api/shield/toggle', { method: 'POST' });
    if (res.ok) {
      await loadStatus();
      onRefresh();
    }
  };

  const toggleLockdown = async () => {
    const res = await fetch('/api/defense/lockdown', { method: 'POST' });
    if (res.ok) {
      await loadStatus();
      onRefresh();
    }
  };

  const resetFloodState = async (clearBlocked: boolean) => {
    await fetch('/api/defense/reset-flood', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ clear_blocked: clearBlocked })
    });
    setStatusMsg(
      clearBlocked
        ? 'Cleared all rate-limit counters, surge state, and blocked IPs.'
        : 'Reset in-memory flood windows, surge state, and password lockouts.'
    );
    await loadStatus();
    onRefresh();
  };

  const addTrusted = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTrustedIp.trim()) return;
    await fetch('/api/defense/trusted', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip_address: newTrustedIp.trim(), note: newTrustedNote.trim() })
    });
    setNewTrustedIp('');
    await loadStatus();
    onRefresh();
  };

  const removeTrusted = async (ip: string) => {
    await fetch(`/api/defense/trusted/${encodeURIComponent(ip)}`, { method: 'DELETE' });
    await loadStatus();
    onRefresh();
  };

  const countByType = (name: string) =>
    overview?.by_type.find((b) => b.name === name)?.count ?? 0;

  const inFlightPct = Math.min(
    100,
    Math.round(((telemetry?.in_flight_requests ?? 0) / Math.max(1, policy.max_concurrent_requests)) * 100)
  );
  const globalLoadPct = Math.min(
    100,
    Math.round(((telemetry?.global_window_hits ?? 0) / Math.max(1, policy.global_max_requests)) * 100)
  );
  const surgeActive = Boolean(telemetry?.surge_active || policy.emergency_lockdown);

  return (
    <div className="space-y-5">
      {/* Top Emergency & Shield Control Banner */}
      <div className="card-surface rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-white flex items-center gap-2">
            <Sliders className="w-5 h-5 accent-text" />
            Defense &amp; Attack Control Center
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Multi-layer DDoS flood protection (Per-IP, /24 Subnet, Distributed Global Surge &amp;
            Concurrency Cap) plus independent controls for every attack vector.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 text-xs">
          <button
            type="button"
            onClick={toggleShield}
            className={`px-3.5 py-2 rounded-lg font-semibold border flex items-center gap-1.5 ${
              policy.shield_active
                ? 'bg-emerald-500/20 border-emerald-400 text-emerald-200'
                : 'bg-rose-500/20 border-rose-400 text-rose-200'
            }`}
          >
            {policy.shield_active ? (
              <ShieldCheck className="w-4 h-4" />
            ) : (
              <ShieldOff className="w-4 h-4" />
            )}
            {policy.shield_active ? 'SHIELD: ACTIVE' : 'SHIELD: OFF'}
          </button>

          <button
            type="button"
            onClick={toggleLockdown}
            className={`px-3.5 py-2 rounded-lg font-semibold border flex items-center gap-1.5 ${
              policy.emergency_lockdown
                ? 'bg-rose-600/30 border-rose-400 text-rose-200 animate-pulse'
                : 'bg-amber-500/15 border-amber-500/40 text-amber-200 hover:bg-amber-500/25'
            }`}
          >
            <AlertOctagon className="w-4 h-4" />
            {policy.emergency_lockdown ? 'EMERGENCY LOCKDOWN: ON' : 'UNDER-ATTACK LOCKDOWN'}
          </button>

          <button
            type="button"
            onClick={() => resetFloodState(false)}
            className="px-3 py-2 rounded-lg border border-cyan-500/40 bg-cyan-500/10 text-cyan-200 flex items-center gap-1.5 hover:bg-cyan-500/20"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Reset Flood Windows
          </button>

          <button
            type="button"
            onClick={() => resetFloodState(true)}
            className="px-3 py-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 text-emerald-200 flex items-center gap-1.5 hover:bg-emerald-500/20"
          >
            <Unlock className="w-3.5 h-3.5" /> Unblock All &amp; Reset
          </button>
        </div>
      </div>

      {/* Live Multi-Layer DDoS Telemetry */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-5 card-surface rounded-xl p-5">
          <div className="text-sm font-semibold text-white mb-3 flex items-center gap-2">
            <Activity className="w-4 h-4 accent-text" />
            Live Flood &amp; Load-Shedding Gauges
          </div>
          <div className="grid grid-cols-3 gap-2 py-1">
            <GlowingRingGauge
              label="In-Flight"
              pct={inFlightPct}
              trend={`${telemetry?.in_flight_requests ?? 0}/${policy.max_concurrent_requests}`}
              trendPositive={inFlightPct < 80}
              color={inFlightPct >= 80 ? '#f43f5e' : '#00e5ff'}
              sublabel={`Peak: ${telemetry?.peak_concurrent ?? 0}`}
              size={104}
            />
            <GlowingRingGauge
              label="Global Rate"
              pct={globalLoadPct}
              trend={`${telemetry?.global_window_hits ?? 0}/${policy.global_max_requests}`}
              trendPositive={globalLoadPct < 80}
              color={globalLoadPct >= 80 ? '#f43f5e' : '#10b981'}
              sublabel={`Peak: ${telemetry?.peak_window_hits ?? 0} / ${policy.global_window_sec}s`}
              size={104}
            />
            <GlowingRingGauge
              label="Surge Gate"
              pct={surgeActive ? 100 : policy.shield_active ? 100 : 0}
              trend={
                surgeActive
                  ? policy.emergency_lockdown
                    ? 'LOCKDOWN'
                    : `SURGE ${telemetry?.surge_remaining_sec ?? 0}s`
                  : policy.shield_active
                  ? 'ARMED'
                  : 'STANDBY'
              }
              trendPositive={!surgeActive && policy.shield_active}
              color={surgeActive ? '#f43f5e' : policy.shield_active ? '#10b981' : '#f59e0b'}
              sublabel={`${telemetry?.blocked_cache_count ?? 0} cached bans`}
              size={104}
            />
          </div>
        </div>

        <div className="xl:col-span-7 card-surface rounded-xl p-5 grid grid-cols-2 sm:grid-cols-3 gap-3 text-xs">
          <div className="p-3 rounded-lg bg-black/30 border border-slate-800">
            <div className="text-slate-400 text-[11px]">Total Flood Drops</div>
            <div className="text-xl font-bold text-rose-400 font-mono-code mt-1">
              {telemetry?.dropped_flood_total ?? 0}
            </div>
            <div className="text-[10px] text-slate-500 mt-1">Fast-path 429/503 blocks</div>
          </div>

          <div className="p-3 rounded-lg bg-black/30 border border-slate-800">
            <div className="text-slate-400 text-[11px]">Per-IP Rate Drops</div>
            <div className="text-xl font-bold text-cyan-300 font-mono-code mt-1">
              {telemetry?.dropped_per_ip ?? 0}
            </div>
            <div className="text-[10px] text-slate-500 mt-1">
              {telemetry?.tracked_ips ?? 0} active IPs tracked
            </div>
          </div>

          <div className="p-3 rounded-lg bg-black/30 border border-slate-800">
            <div className="text-slate-400 text-[11px]">/24 Subnet Drops</div>
            <div className="text-xl font-bold text-amber-300 font-mono-code mt-1">
              {telemetry?.dropped_subnet ?? 0}
            </div>
            <div className="text-[10px] text-slate-500 mt-1">
              {telemetry?.tracked_subnets ?? 0} subnets tracked
            </div>
          </div>

          <div className="p-3 rounded-lg bg-black/30 border border-slate-800">
            <div className="text-slate-400 text-[11px]">Global Surge Drops</div>
            <div className="text-xl font-bold text-rose-300 font-mono-code mt-1">
              {telemetry?.dropped_global_surge ?? 0}
            </div>
            <div className="text-[10px] text-slate-500 mt-1">Multi-IP distributed defense</div>
          </div>

          <div className="p-3 rounded-lg bg-black/30 border border-slate-800">
            <div className="text-slate-400 text-[11px]">Concurrency Sheds</div>
            <div className="text-xl font-bold text-purple-300 font-mono-code mt-1">
              {telemetry?.dropped_concurrency ?? 0}
            </div>
            <div className="text-[10px] text-slate-500 mt-1">Instant 503 backpressure</div>
          </div>

          <div className="p-3 rounded-lg bg-black/30 border border-slate-800">
            <div className="text-slate-400 text-[11px]">Auth Lockout Drops</div>
            <div className="text-xl font-bold text-emerald-300 font-mono-code mt-1">
              {telemetry?.dropped_lockout ?? 0}
            </div>
            <div className="text-[10px] text-slate-500 mt-1">
              {telemetry?.active_lockouts ?? 0} IPs currently locked out
            </div>
          </div>
        </div>
      </div>

      {/* Main Policy Form: Multi-Layer DDoS + Per-Vector Attack Controls */}
      <form onSubmit={(e) => savePolicy(e)} className="space-y-5 text-xs">
        {/* Section 1: Tight Multi-Layer DDoS & Flood Controls */}
        <div className="card-surface rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Zap className="w-4 h-4 accent-text" />
              Multi-Layer DDoS &amp; Distributed Flood Controls
            </h3>
            <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono-code">
              <button
                type="button"
                onClick={() =>
                  setPolicy({
                    ...policy,
                    ddos_max_requests: 25,
                    subnet_max_requests: 45,
                    global_max_requests: 80,
                    max_concurrent_requests: 30
                  })
                }
                className="px-2 py-1 rounded border border-slate-700 bg-black/40 text-slate-300 hover:border-cyan-400"
              >
                Strict (25/80)
              </button>
              <button
                type="button"
                onClick={() =>
                  setPolicy({
                    ...policy,
                    ddos_max_requests: 250,
                    subnet_max_requests: 500,
                    global_max_requests: 1000,
                    max_concurrent_requests: 200
                  })
                }
                className="px-2 py-1 rounded border border-slate-700 bg-black/40 text-cyan-300 hover:border-cyan-400"
              >
                1K Scale (250/1000)
              </button>
              <button
                type="button"
                onClick={() =>
                  setPolicy({
                    ...policy,
                    ddos_max_requests: 1000,
                    subnet_max_requests: 2000,
                    global_max_requests: 5000,
                    max_concurrent_requests: 500
                  })
                }
                className="px-2 py-1 rounded border border-slate-700 bg-black/40 text-emerald-300 hover:border-emerald-400"
              >
                5K Scale (1000/5000)
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <label className="flex items-center justify-between p-3 rounded-lg bg-black/30 border border-slate-800 cursor-pointer">
              <div>
                <div className="font-semibold text-slate-200">Per-IP &amp; Concurrency Limit</div>
                <div className="text-[11px] text-slate-400">
                  Block single-IP floods &amp; concurrency bursts
                </div>
              </div>
              <input
                type="checkbox"
                checked={policy.ddos_rate_limit_enabled}
                onChange={(e) =>
                  setPolicy({ ...policy, ddos_rate_limit_enabled: e.target.checked })
                }
                className="w-4 h-4 accent-cyan-400"
              />
            </label>

            <label className="flex items-center justify-between p-3 rounded-lg bg-black/30 border border-slate-800 cursor-pointer">
              <div>
                <div className="font-semibold text-slate-200">/24 Subnet Flood Guard</div>
                <div className="text-[11px] text-slate-400">
                  Stop rotating IPs sharing the same subnet
                </div>
              </div>
              <input
                type="checkbox"
                checked={policy.subnet_rate_limit_enabled}
                onChange={(e) =>
                  setPolicy({ ...policy, subnet_rate_limit_enabled: e.target.checked })
                }
                className="w-4 h-4 accent-cyan-400"
              />
            </label>

            <label className="flex items-center justify-between p-3 rounded-lg bg-black/30 border border-slate-800 cursor-pointer">
              <div>
                <div className="font-semibold text-slate-200">Global Distributed Surge Guard</div>
                <div className="text-[11px] text-slate-400">
                  Auto-lockdown when multi-IP total exceeds limit
                </div>
              </div>
              <input
                type="checkbox"
                checked={policy.global_ddos_enabled}
                onChange={(e) => setPolicy({ ...policy, global_ddos_enabled: e.target.checked })}
                className="w-4 h-4 accent-cyan-400"
              />
            </label>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div>
              <label className="block text-slate-400 mb-1">Per-IP Max Requests</label>
              <input
                type="number"
                min={5}
                max={5000}
                value={policy.ddos_max_requests}
                onChange={(e) =>
                  setPolicy({ ...policy, ddos_max_requests: Number(e.target.value) })
                }
                className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
              />
            </div>

            <div>
              <label className="block text-slate-400 mb-1">Per-IP / Subnet Window (sec)</label>
              <input
                type="number"
                min={1}
                max={120}
                value={policy.ddos_window_sec}
                onChange={(e) =>
                  setPolicy({ ...policy, ddos_window_sec: Number(e.target.value) })
                }
                className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
              />
            </div>

            <div>
              <label className="block text-slate-400 mb-1">/24 Subnet Max Requests</label>
              <input
                type="number"
                min={10}
                max={5000}
                value={policy.subnet_max_requests}
                onChange={(e) =>
                  setPolicy({ ...policy, subnet_max_requests: Number(e.target.value) })
                }
                className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
              />
            </div>

            <div>
              <label className="block text-slate-400 mb-1">Max Concurrent In-Flight</label>
              <input
                type="number"
                min={5}
                max={2000}
                value={policy.max_concurrent_requests}
                onChange={(e) =>
                  setPolicy({ ...policy, max_concurrent_requests: Number(e.target.value) })
                }
                className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
              />
            </div>

            <div>
              <label className="block text-slate-400 mb-1">
                Global Distributed Max Reqs (All IPs)
              </label>
              <input
                type="number"
                min={15}
                max={10000}
                value={policy.global_max_requests}
                onChange={(e) =>
                  setPolicy({ ...policy, global_max_requests: Number(e.target.value) })
                }
                className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
              />
            </div>

            <div>
              <label className="block text-slate-400 mb-1">Global Window (sec)</label>
              <input
                type="number"
                min={1}
                max={120}
                value={policy.global_window_sec}
                onChange={(e) =>
                  setPolicy({ ...policy, global_window_sec: Number(e.target.value) })
                }
                className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
              />
            </div>

            <div>
              <label className="block text-slate-400 mb-1">Auto-Surge Lockdown (sec)</label>
              <input
                type="number"
                min={5}
                max={600}
                value={policy.surge_lockdown_seconds}
                onChange={(e) =>
                  setPolicy({ ...policy, surge_lockdown_seconds: Number(e.target.value) })
                }
                className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
              />
            </div>

            <label className="flex items-center justify-between p-3 rounded-lg bg-black/30 border border-slate-800 cursor-pointer self-end">
              <div>
                <div className="font-semibold text-slate-200">Auto-Ban Offenders</div>
                <div className="text-[11px] text-slate-400">Persist attacker IPs to blocklist</div>
              </div>
              <input
                type="checkbox"
                checked={policy.auto_block_enabled}
                onChange={(e) => setPolicy({ ...policy, auto_block_enabled: e.target.checked })}
                className="w-4 h-4 accent-cyan-400"
              />
            </label>
          </div>
        </div>

        {/* Section 2: Per-Attack-Vector Defense Controls */}
        <div className="card-surface rounded-xl p-5 space-y-4">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 accent-text" />
            Per-Attack-Vector Defense Controls
          </h3>

          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
            <label className="flex items-center justify-between p-3.5 rounded-lg bg-black/30 border border-slate-800 cursor-pointer">
              <div>
                <div className="font-semibold text-slate-200 flex items-center gap-1.5">
                  <Lock className="w-3.5 h-3.5 text-amber-400" />
                  Brute-Force Shield
                </div>
                <div className="text-[11px] text-slate-400 mt-0.5">
                  Detected: {countByType('BRUTE_FORCE')}
                </div>
              </div>
              <input
                type="checkbox"
                checked={policy.protect_brute_force}
                onChange={(e) => setPolicy({ ...policy, protect_brute_force: e.target.checked })}
                className="w-4 h-4 accent-cyan-400"
              />
            </label>

            <label className="flex items-center justify-between p-3.5 rounded-lg bg-black/30 border border-slate-800 cursor-pointer">
              <div>
                <div className="font-semibold text-slate-200 flex items-center gap-1.5">
                  <Shield className="w-3.5 h-3.5 text-rose-400" />
                  SQL Injection Shield
                </div>
                <div className="text-[11px] text-slate-400 mt-0.5">
                  Detected: {countByType('SQL_INJECTION')}
                </div>
              </div>
              <input
                type="checkbox"
                checked={policy.protect_sqli}
                onChange={(e) => setPolicy({ ...policy, protect_sqli: e.target.checked })}
                className="w-4 h-4 accent-cyan-400"
              />
            </label>

            <label className="flex items-center justify-between p-3.5 rounded-lg bg-black/30 border border-slate-800 cursor-pointer">
              <div>
                <div className="font-semibold text-slate-200 flex items-center gap-1.5">
                  <Cpu className="w-3.5 h-3.5 text-cyan-400" />
                  Path Traversal Shield
                </div>
                <div className="text-[11px] text-slate-400 mt-0.5">
                  Detected: {countByType('PATH_TRAVERSAL')}
                </div>
              </div>
              <input
                type="checkbox"
                checked={policy.protect_path_traversal}
                onChange={(e) =>
                  setPolicy({ ...policy, protect_path_traversal: e.target.checked })
                }
                className="w-4 h-4 accent-cyan-400"
              />
            </label>

            <label className="flex items-center justify-between p-3.5 rounded-lg bg-black/30 border border-slate-800 cursor-pointer">
              <div>
                <div className="font-semibold text-slate-200 flex items-center gap-1.5">
                  <ShieldAlert className="w-3.5 h-3.5 text-purple-400" />
                  XSS / CMDi / Anomaly
                </div>
                <div className="text-[11px] text-slate-400 mt-0.5">
                  AI &amp; ML payload blocking
                </div>
              </div>
              <input
                type="checkbox"
                checked={policy.protect_xss_cmdi}
                onChange={(e) => setPolicy({ ...policy, protect_xss_cmdi: e.target.checked })}
                className="w-4 h-4 accent-cyan-400"
              />
            </label>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 pt-1">
            <div>
              <label className="block text-slate-400 mb-1">
                Brute-Force Burst Threshold (attempts)
              </label>
              <input
                type="number"
                min={2}
                max={50}
                value={policy.brute_force_threshold}
                onChange={(e) =>
                  setPolicy({ ...policy, brute_force_threshold: Number(e.target.value) })
                }
                className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
              />
            </div>

            <div>
              <label className="block text-slate-400 mb-1">Brute-Force Window (sec)</label>
              <input
                type="number"
                min={5}
                max={120}
                value={policy.brute_force_window_sec}
                onChange={(e) =>
                  setPolicy({ ...policy, brute_force_window_sec: Number(e.target.value) })
                }
                className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
              />
            </div>

            <div>
              <label className="block text-slate-400 mb-1">Password Attempt Lockout (sec)</label>
              <input
                type="number"
                min={10}
                max={600}
                value={policy.password_lockout_seconds}
                onChange={(e) =>
                  setPolicy({ ...policy, password_lockout_seconds: Number(e.target.value) })
                }
                className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-2">
            <button
              type="submit"
              disabled={saving}
              className="px-4 py-2 rounded-lg accent-btn font-semibold"
            >
              {saving ? 'Applying Limits...' : 'Apply & Enforce Defense Policy'}
            </button>
            {statusMsg && (
              <span className="text-emerald-400 font-mono-code flex items-center gap-1.5">
                <CheckCircle2 className="w-4 h-4" />
                {statusMsg}
              </span>
            )}
          </div>
        </div>
      </form>

      {/* Section 3: Trusted IP Allowlist */}
      <div className="card-surface rounded-xl p-5 space-y-4 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-white">Trusted IP Allowlist (Bypass)</h3>
            <p className="text-[11px] text-slate-400">
              Allowlisted IPs bypass DDoS rate limits and blocklist checks. Keep empty when
              testing localhost load bursts.
            </p>
          </div>
        </div>

        <form onSubmit={addTrusted} className="flex flex-wrap gap-2">
          <input
            value={newTrustedIp}
            onChange={(e) => setNewTrustedIp(e.target.value)}
            placeholder="IP address (e.g. 192.168.1.10)"
            className="bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white flex-1 min-w-[180px]"
          />
          <input
            value={newTrustedNote}
            onChange={(e) => setNewTrustedNote(e.target.value)}
            placeholder="Note"
            className="bg-black/40 border border-slate-700 rounded px-3 py-2 text-white flex-1 min-w-[160px]"
          />
          <button
            type="submit"
            className="px-3.5 py-2 rounded-lg accent-btn font-semibold flex items-center gap-1.5"
          >
            <Plus className="w-3.5 h-3.5" /> Add Trusted IP
          </button>
        </form>

        <div className="overflow-x-auto">
          <table className="w-full text-left font-mono-code">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-4">IP Address</th>
                <th className="py-2 pr-4">Note</th>
                <th className="py-2 pr-4">Added At</th>
                <th className="py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {trustedIps.length === 0 ? (
                <tr>
                  <td colSpan={4} className="py-4 text-center text-slate-500">
                    No allowlisted IPs. All IPs are subject to DDoS and Shield enforcement.
                  </td>
                </tr>
              ) : (
                trustedIps.map((row) => (
                  <tr key={row.ip_address}>
                    <td className="py-2 pr-4 text-emerald-300">{row.ip_address}</td>
                    <td className="py-2 pr-4 text-slate-300">{row.note}</td>
                    <td className="py-2 pr-4 text-slate-400">{row.added_at}</td>
                    <td className="py-2">
                      <button
                        type="button"
                        onClick={() => removeTrusted(row.ip_address)}
                        className="px-2.5 py-1 rounded border border-rose-500/40 text-rose-300 flex items-center gap-1 hover:bg-rose-500/15"
                      >
                        <Trash2 className="w-3 h-3" /> Remove
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
