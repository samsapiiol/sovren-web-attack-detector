import React, { useEffect, useState } from 'react';
import { Database, Download, KeyRound, Palette, Shield, Trash2 } from 'lucide-react';
import { GlowingRingGauge } from '../components/SocWidgets';

export type ThemeId = 'cyan' | 'emerald' | 'crimson' | 'mono';

interface SettingsPageProps {
  theme: ThemeId;
  onChangeTheme: (t: ThemeId) => void;
  aiReady: boolean;
  shieldActive?: boolean;
  onRefresh: () => void;
}

const THEMES: { id: ThemeId; name: string; color: string }[] = [
  { id: 'cyan', name: 'Cyber Cyan', color: '#00e5ff' },
  { id: 'emerald', name: 'Emerald Ops', color: '#10b981' },
  { id: 'crimson', name: 'Crimson Alert', color: '#f43f5e' },
  { id: 'mono', name: 'Obsidian Mono', color: '#e4e4e7' }
];

export const SettingsPage: React.FC<SettingsPageProps> = ({
  theme,
  onChangeTheme,
  aiReady,
  shieldActive = false,
  onRefresh
}) => {
  const [apiKey, setApiKey] = useState('');
  const [model, setModel] = useState('gemini-2.5-flash');
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  // Runtime Shield & Detection Policy State
  const [autoBlock, setAutoBlock] = useState(true);
  const [bruteThreshold, setBruteThreshold] = useState(4);
  const [bruteWindow, setBruteWindow] = useState(15);
  const [passwordLockout, setPasswordLockout] = useState(60);
  const [ddosRateLimit, setDdosRateLimit] = useState(true);
  const [ddosMaxRequests, setDdosMaxRequests] = useState(25);
  const [ddosWindow, setDdosWindow] = useState(10);
  const [geoipEnabled, setGeoipEnabled] = useState(true);
  const [policyMsg, setPolicyMsg] = useState<string | null>(null);

  useEffect(() => {
    fetch('/api/settings/runtime')
      .then((r) => (r.ok ? r.json() : null))
      .then((j) => {
        if (j) {
          setAutoBlock(Boolean(j.auto_block_enabled));
          setBruteThreshold(Number(j.brute_force_threshold) || 4);
          setBruteWindow(Number(j.brute_force_window_sec) || 15);
          setPasswordLockout(Number(j.password_lockout_seconds) || 60);
          setDdosRateLimit(j.ddos_rate_limit_enabled !== false);
          setDdosMaxRequests(Number(j.ddos_max_requests) || 25);
          setDdosWindow(Number(j.ddos_window_sec) || 10);
          setGeoipEnabled(Boolean(j.geoip_enrichment_enabled));
        }
      })
      .catch(() => {});
  }, []);

  const saveGemini = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    setErr(null);
    const res = await fetch('/api/settings/gemini', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ api_key: apiKey, model })
    });
    const j = await res.json();
    if (!res.ok) {
      setErr(j.detail || 'Invalid Gemini API Key');
    } else {
      setMsg(j.configured ? `Verified & saved Gemini API (${j.model}).` : j.detail);
      setApiKey('');
      onRefresh();
    }
  };

  const savePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    setPolicyMsg(null);
    const res = await fetch('/api/settings/runtime', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        auto_block_enabled: autoBlock,
        brute_force_threshold: Number(bruteThreshold),
        brute_force_window_sec: Number(bruteWindow),
        password_lockout_seconds: Number(passwordLockout),
        ddos_rate_limit_enabled: ddosRateLimit,
        ddos_max_requests: Number(ddosMaxRequests),
        ddos_window_sec: Number(ddosWindow),
        geoip_enrichment_enabled: geoipEnabled
      })
    });
    if (res.ok) {
      setPolicyMsg('Detection & Shield runtime policy updated.');
      onRefresh();
    }
  };

  const clearLogs = async () => {
    await fetch('/api/settings/clear-logs', { method: 'POST' });
    setPolicyMsg('Cleared all traffic logs and IP collector profiles.');
    onRefresh();
  };

  const clearBlocked = async () => {
    await fetch('/api/settings/clear-blocked', { method: 'POST' });
    setPolicyMsg('Unblocked all attacker IPs.');
    onRefresh();
  };

  return (
    <div className="space-y-5">
      {/* System Readiness Gauges */}
      <div className="card-surface rounded-xl p-5">
        <div className="text-sm font-semibold text-white mb-3">SOC Engine &amp; AI Readiness</div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <GlowingRingGauge
            label="ML Engine"
            pct={100}
            trend="TF-IDF Active"
            trendPositive
            color="#00e5ff"
            sublabel="Local cosine classifier online"
            size={104}
          />
          <GlowingRingGauge
            label="AI Mode"
            pct={aiReady ? 100 : 0}
            trend={aiReady ? 'Gemini Verified' : 'Key Required'}
            trendPositive={aiReady}
            color={aiReady ? '#10b981' : '#f43f5e'}
            sublabel="Zero-day LLM inspection"
            size={104}
          />
          <GlowingRingGauge
            label="Shield Gate"
            pct={shieldActive ? 100 : 0}
            trend={shieldActive ? 'Enforcing 403' : 'Monitor Only'}
            trendPositive={shieldActive}
            color={shieldActive ? '#10b981' : '#f59e0b'}
            sublabel="Target :9000 firewall status"
            size={104}
          />
        </div>
      </div>

      {/* Color Theme Selector */}
      <div className="card-surface rounded-xl p-5 space-y-4">
        <h3 className="text-sm font-semibold text-white flex items-center gap-2">
          <Palette className="w-4 h-4 accent-text" />
          Dashboard UI Theme
        </h3>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
          {THEMES.map((t) => (
            <button
              key={t.id}
              onClick={() => onChangeTheme(t.id)}
              className={`p-3 rounded-lg border text-left flex items-center gap-2.5 ${
                theme === t.id ? 'border-white bg-white/5' : 'border-slate-800 bg-black/30'
              }`}
            >
              <span className="w-3.5 h-3.5 rounded-full shrink-0" style={{ background: t.color }} />
              <span className="font-medium text-slate-200">{t.name}</span>
            </button>
          ))}
        </div>
      </div>

      {/* Detection & Shield Policy Settings */}
      <form onSubmit={savePolicy} className="card-surface rounded-xl p-5 space-y-4 text-xs">
        <h3 className="text-sm font-semibold text-white flex items-center gap-2">
          <Shield className="w-4 h-4 accent-text" />
          Detection, IP Collector &amp; Shield Policy
        </h3>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <label className="flex items-center justify-between p-3 rounded-lg bg-black/30 border border-slate-800 cursor-pointer">
            <div>
              <div className="font-semibold text-slate-200">Auto-Block Malicious IPs</div>
              <div className="text-[11px] text-slate-400">
                Add offending IPs to blocklist when Shield is ON
              </div>
            </div>
            <input
              type="checkbox"
              checked={autoBlock}
              onChange={(e) => setAutoBlock(e.target.checked)}
              className="w-4 h-4 accent-cyan-400"
            />
          </label>

          <label className="flex items-center justify-between p-3 rounded-lg bg-black/30 border border-slate-800 cursor-pointer">
            <div>
              <div className="font-semibold text-slate-200">Live GeoIP &amp; ISP Enrichment</div>
              <div className="text-[11px] text-slate-400">
                Resolve country, city, ISP &amp; ASN for public IPs
              </div>
            </div>
            <input
              type="checkbox"
              checked={geoipEnabled}
              onChange={(e) => setGeoipEnabled(e.target.checked)}
              className="w-4 h-4 accent-cyan-400"
            />
          </label>

          <div>
            <label className="block text-slate-400 mb-1">
              Brute-Force Burst Threshold (attempts)
            </label>
            <input
              type="number"
              min={2}
              max={50}
              value={bruteThreshold}
              onChange={(e) => setBruteThreshold(Number(e.target.value))}
              className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
            />
          </div>

          <div>
            <label className="block text-slate-400 mb-1">Brute-Force Time Window (seconds)</label>
            <input
              type="number"
              min={5}
              max={120}
              value={bruteWindow}
              onChange={(e) => setBruteWindow(Number(e.target.value))}
              className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
            />
          </div>

          <div>
            <label className="block text-slate-400 mb-1">
              Password Attempt Lockout (seconds)
            </label>
            <input
              type="number"
              min={10}
              max={600}
              value={passwordLockout}
              onChange={(e) => setPasswordLockout(Number(e.target.value))}
              className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
            />
          </div>

          <label className="flex items-center justify-between p-3 rounded-lg bg-black/30 border border-slate-800 cursor-pointer">
            <div>
              <div className="font-semibold text-slate-200">DDoS / HTTP Flood Rate Limiter</div>
              <div className="text-[11px] text-slate-400">
                Throttle &amp; block IPs exceeding global request-rate limit
              </div>
            </div>
            <input
              type="checkbox"
              checked={ddosRateLimit}
              onChange={(e) => setDdosRateLimit(e.target.checked)}
              className="w-4 h-4 accent-cyan-400"
            />
          </label>

          <div>
            <label className="block text-slate-400 mb-1">
              DDoS Max Requests per IP (per window)
            </label>
            <input
              type="number"
              min={5}
              max={5000}
              value={ddosMaxRequests}
              onChange={(e) => setDdosMaxRequests(Number(e.target.value))}
              className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
            />
          </div>

          <div>
            <label className="block text-slate-400 mb-1">DDoS Sliding Window (seconds)</label>
            <input
              type="number"
              min={1}
              max={120}
              value={ddosWindow}
              onChange={(e) => setDdosWindow(Number(e.target.value))}
              className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
            />
          </div>
        </div>

        <button type="submit" className="px-4 py-2 rounded accent-btn font-semibold">
          Save Detection Policy
        </button>

        {policyMsg && <div className="text-emerald-400 font-mono-code">{policyMsg}</div>}
      </form>

      {/* SOC Data & Maintenance */}
      <div className="card-surface rounded-xl p-5 space-y-3 text-xs">
        <h3 className="text-sm font-semibold text-white flex items-center gap-2">
          <Database className="w-4 h-4 accent-text" />
          SOC Telemetry &amp; Maintenance
        </h3>
        <div className="flex flex-wrap gap-3">
          <button
            type="button"
            onClick={clearLogs}
            className="px-3.5 py-2 rounded-lg border border-rose-500/40 bg-rose-500/10 text-rose-300 flex items-center gap-1.5 hover:bg-rose-500/20"
          >
            <Trash2 className="w-3.5 h-3.5" /> Clear Traffic &amp; IP Logs
          </button>
          <button
            type="button"
            onClick={clearBlocked}
            className="px-3.5 py-2 rounded-lg border border-amber-500/40 bg-amber-500/10 text-amber-300 flex items-center gap-1.5 hover:bg-amber-500/20"
          >
            <Shield className="w-3.5 h-3.5" /> Unblock All IPs
          </button>
          <a
            href="/api/reports/csv"
            className="px-3.5 py-2 rounded-lg border border-slate-700 bg-black/30 text-slate-200 flex items-center gap-1.5 hover:border-cyan-400"
          >
            <Download className="w-3.5 h-3.5 accent-text" /> Export CSV Report
          </a>
          <a
            href="/api/reports/pdf"
            className="px-3.5 py-2 rounded-lg border border-slate-700 bg-black/30 text-slate-200 flex items-center gap-1.5 hover:border-cyan-400"
          >
            <Download className="w-3.5 h-3.5 accent-text" /> Export PDF Report
          </a>
        </div>
      </div>

      {/* Gemini API Config */}
      <form onSubmit={saveGemini} className="card-surface rounded-xl p-5 space-y-4 text-xs">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <KeyRound className="w-4 h-4 accent-text" />
            Strict Gemini API Configuration (Required for AI Mode)
          </h3>
          <span
            className={`px-2 py-0.5 rounded font-mono-code ${
              aiReady ? 'bg-emerald-500/20 text-emerald-300' : 'bg-rose-500/20 text-rose-300'
            }`}
          >
            {aiReady ? 'KEY VERIFIED' : 'NO KEY SET'}
          </span>
        </div>

        <p className="text-slate-400">
          AI Mode stays locked until a valid Gemini API key is verified here. Leave empty and save to
          clear the key.
        </p>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label className="block text-slate-400 mb-1">Gemini Model</label>
            <input
              value={model}
              onChange={(e) => setModel(e.target.value)}
              className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
            />
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Gemini API Key</label>
            <input
              type="password"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              placeholder="AIza..."
              className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
            />
          </div>
        </div>

        <button type="submit" className="px-4 py-2 rounded accent-btn font-semibold">
          Verify &amp; Save Gemini Key
        </button>

        {msg && <div className="text-emerald-400 font-mono-code">{msg}</div>}
        {err && <div className="text-rose-400 font-mono-code">{err}</div>}
      </form>
    </div>
  );
};
