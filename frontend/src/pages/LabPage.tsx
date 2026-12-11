import React, { useState } from 'react';
import {
  Activity,
  BarChart3,
  Globe,
  KeyRound,
  Play,
  ShieldAlert,
  ShieldCheck,
  Terminal
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis
} from 'recharts';
import { GlowingRingGauge, KpiSparkCard } from '../components/SocWidgets';
import type { OverviewData } from './OverviewPage';

interface LabPageProps {
  shieldActive: boolean;
  targetUrl: string;
  overview: OverviewData | null;
}

export const LabPage: React.FC<LabPageProps> = ({ shieldActive, targetUrl, overview }) => {
  const [attackerIp, setAttackerIp] = useState('10.10.10.55');
  const [customPayload, setCustomPayload] = useState('');
  const [output, setOutput] = useState<string>(
    'Ready. Click an attack below or run curl from Ubuntu WSL2.'
  );
  const [running, setRunning] = useState(false);

  const logs = overview?.logs ?? [];
  const totalReq = overview?.cards.total_requests ?? 0;
  const attacks = overview?.cards.detected_attacks ?? 0;
  const blockedReq = overview?.cards.blocked_requests ?? 0;

  const sqliCount = overview?.by_type.find((b) => b.name === 'SQL_INJECTION')?.count ?? 0;
  const travCount = overview?.by_type.find((b) => b.name === 'PATH_TRAVERSAL')?.count ?? 0;
  const bruteCount = overview?.by_type.find((b) => b.name === 'BRUTE_FORCE')?.count ?? 0;

  const shieldCoverage = attacks ? Math.round((blockedReq / attacks) * 100) : shieldActive ? 100 : 0;
  const attackRatio = totalReq ? Math.round((attacks / totalReq) * 100) : 0;
  const exposurePct = attacks ? Math.max(0, 100 - shieldCoverage) : 0;

  // Endpoint hit distribution on Target Web Server (:9000)
  const endpoints = ['/search', '/login', '/admin', '/files', '/upload', '/account', '/'];
  const endpointSeries = endpoints.map((ep) => {
    const matching = logs.filter((l) => (ep === '/' ? l.path === '/' : l.path.startsWith(ep)));
    return {
      endpoint: ep,
      normal: matching.filter((l) => l.predicted_attack === 'NORMAL').length,
      attacks: matching.filter((l) => l.predicted_attack !== 'NORMAL').length
    };
  });

  const runAttack = async (attackType: string) => {
    setRunning(true);
    try {
      const res = await fetch('/api/lab/run-attack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          attack_type: attackType,
          attacker_ip: attackerIp,
          custom_payload: customPayload
        })
      });
      const json = await res.json();
      setOutput(JSON.stringify(json, null, 2));
    } catch {
      setOutput('Error reaching Sovren API.');
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Target Web Server & Database Header Banner */}
      <div className="card-surface rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <Globe className="w-4 h-4 accent-text" />
            Target Web Server &amp; Database ({targetUrl})
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            {shieldActive
              ? 'SHIELD IS ON — Malicious requests are detected and blocked with HTTP 403.'
              : 'SHIELD IS OFF — Target app is unprotected; attacks will succeed until Shield is activated.'}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <a
            href={targetUrl}
            target="_blank"
            rel="noreferrer"
            className="px-3 py-1.5 rounded-lg accent-btn text-xs font-semibold"
          >
            Open Target Website (:9000)
          </a>
          <a
            href={`${targetUrl}/uploads`}
            target="_blank"
            rel="noreferrer"
            className="px-3 py-1.5 rounded-lg border border-slate-600 text-slate-200 hover:text-white text-xs font-semibold"
          >
            Upload Portal
          </a>
          <span
            className={`px-3 py-1 rounded-full text-xs font-mono-code font-semibold ${
              shieldActive
                ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                : 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
            }`}
          >
            SHIELD: {shieldActive ? 'ACTIVE' : 'OFF'}
          </span>
        </div>
      </div>

      {/* Target Server KPI Sparkline Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <KpiSparkCard
          title="Target :9000 Requests"
          value={totalReq.toLocaleString()}
          delta="Live HTTP traffic"
          deltaPositive
          color="#00e5ff"
          icon={<Activity className="w-5 h-5" />}
          sparkData={logs.slice(0, 10).reverse().map(() => 3)}
        />
        <KpiSparkCard
          title="SQLi & Path Traversal"
          value={(sqliCount + travCount).toLocaleString()}
          delta={`${sqliCount} SQLi / ${travCount} LFI`}
          deltaPositive={sqliCount + travCount === 0}
          color="#f43f5e"
          icon={<ShieldAlert className="w-5 h-5" />}
          sparkData={logs
            .slice(0, 10)
            .reverse()
            .map((l) =>
              l.predicted_attack === 'SQL_INJECTION' || l.predicted_attack === 'PATH_TRAVERSAL'
                ? 5
                : 1
            )}
        />
        <KpiSparkCard
          title="Brute Force Attempts"
          value={bruteCount.toLocaleString()}
          delta="/login & /admin bursts"
          deltaPositive={bruteCount === 0}
          color="#f59e0b"
          icon={<KeyRound className="w-5 h-5" />}
          sparkData={logs
            .slice(0, 10)
            .reverse()
            .map((l) => (l.predicted_attack === 'BRUTE_FORCE' ? 5 : 1))}
        />
        <KpiSparkCard
          title="Blocked on :9000"
          value={blockedReq.toLocaleString()}
          delta={shieldActive ? 'HTTP 403 Enforced' : 'Monitor Only'}
          deltaPositive={shieldActive}
          color="#10b981"
          icon={<ShieldCheck className="w-5 h-5" />}
          sparkData={logs
            .slice(0, 10)
            .reverse()
            .map((l) => (l.action_taken === 'BLOCKED' ? 5 : 1))}
        />
      </div>

      {/* Glowing Circles + Target Endpoint BarChart */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-5 card-surface rounded-xl p-5 flex flex-col justify-between">
          <div className="text-sm font-semibold text-white mb-2">
            Target (:9000) Security Gauges
          </div>
          <div className="grid grid-cols-3 gap-2 my-auto py-2">
            <GlowingRingGauge
              label="Shield Coverage"
              pct={shieldCoverage}
              trend={`${blockedReq}/${Math.max(1, attacks)}`}
              trendPositive
              color="#10b981"
              sublabel="Attacks blocked on :9000"
              size={104}
            />
            <GlowingRingGauge
              label="Attack Share"
              pct={attackRatio}
              trend={`${attacks} threats`}
              trendPositive={attacks === 0}
              color="#00e5ff"
              sublabel="Malicious traffic ratio"
              size={104}
            />
            <GlowingRingGauge
              label="Exposure Risk"
              pct={exposurePct}
              trend={shieldActive ? 'Protected' : 'Unprotected'}
              trendPositive={exposurePct === 0}
              color={exposurePct > 0 ? '#f43f5e' : '#64748b'}
              sublabel="Unblocked attack rate"
              size={104}
            />
          </div>
        </div>

        <div className="xl:col-span-7 card-surface rounded-xl p-5">
          <div className="flex items-center justify-between mb-3">
            <span className="text-sm font-semibold text-white flex items-center gap-2">
              <BarChart3 className="w-4 h-4 accent-text" />
              Endpoint Activity on Target Web Server (:9000)
            </span>
            <div className="flex items-center gap-3 text-[11px] text-slate-400">
              <span className="flex items-center gap-1">
                <span className="w-2 h-2 rounded-full bg-cyan-400" /> Normal
              </span>
              <span className="flex items-center gap-1">
                <span className="w-2 h-2 rounded-full bg-rose-400" /> Attacks
              </span>
            </div>
          </div>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={endpointSeries}>
                <CartesianGrid stroke="#16243b" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="endpoint"
                  tick={{ fill: '#94a3b8', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  tick={{ fill: '#64748b', fontSize: 10 }}
                  axisLine={false}
                  tickLine={false}
                  width={26}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#09111e',
                    borderColor: '#1e3252',
                    borderRadius: '8px',
                    fontSize: '11px'
                  }}
                />
                <Bar dataKey="normal" fill="#00e5ff" radius={[4, 4, 0, 0]} />
                <Bar dataKey="attacks" fill="#f43f5e" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Attacker Console + Ubuntu WSL2 Commands */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="card-surface rounded-xl p-4 space-y-4 text-xs">
          <h3 className="font-semibold text-white flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 accent-text" />
            Built-In Attacker Console
          </h3>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-slate-400 mb-1">Simulated Attacker IP</label>
              <input
                value={attackerIp}
                onChange={(e) => setAttackerIp(e.target.value)}
                className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Custom Payload (Optional)</label>
              <input
                value={customPayload}
                onChange={(e) => setCustomPayload(e.target.value)}
                placeholder="Default payload used if empty"
                className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2.5">
            <button
              disabled={running}
              onClick={() => runAttack('NORMAL')}
              className="p-2.5 rounded border border-emerald-500/40 bg-emerald-500/10 text-emerald-300 font-semibold flex items-center justify-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" /> Normal Search
            </button>
            <button
              disabled={running}
              onClick={() => runAttack('SQL_INJECTION')}
              className="p-2.5 rounded border border-rose-500/40 bg-rose-500/10 text-rose-300 font-semibold flex items-center justify-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" /> SQL Injection
            </button>
            <button
              disabled={running}
              onClick={() => runAttack('BRUTE_FORCE')}
              className="p-2.5 rounded border border-amber-500/40 bg-amber-500/10 text-amber-300 font-semibold flex items-center justify-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" /> Brute Force Login
            </button>
            <button
              disabled={running}
              onClick={() => runAttack('PATH_TRAVERSAL')}
              className="p-2.5 rounded border border-rose-500/40 bg-rose-500/10 text-rose-300 font-semibold flex items-center justify-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" /> Path Traversal
            </button>
            <button
              disabled={running}
              onClick={() => runAttack('XSS')}
              className="p-2.5 rounded border border-rose-500/40 bg-rose-500/10 text-rose-300 font-semibold flex items-center justify-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" /> XSS Probe
            </button>
            <button
              disabled={running}
              onClick={() => runAttack('COMMAND_INJECTION')}
              className="p-2.5 rounded border border-rose-500/40 bg-rose-500/10 text-rose-300 font-semibold flex items-center justify-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" /> Command Injection
            </button>
            <button
              disabled={running}
              onClick={() => runAttack('CUSTOM')}
              className="col-span-2 p-2.5 rounded accent-btn font-semibold flex items-center justify-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" /> Send Custom Payload (XSS / Command / Custom)
            </button>
          </div>

          <pre className="bg-black/60 border border-slate-800 rounded p-3 h-48 overflow-y-auto font-mono-code text-[11px] text-slate-200">
            {output}
          </pre>
        </div>

        <div className="card-surface rounded-xl p-4 space-y-3 text-xs">
          <h3 className="font-semibold text-white flex items-center gap-2">
            <Terminal className="w-4 h-4 accent-text" />
            Or Attack from a 2nd Ubuntu WSL2 Terminal
          </h3>
          <p className="text-slate-400">
            Run any of these real commands in a separate Ubuntu WSL2 terminal against the Target Web
            Server on port <code className="text-white">9000</code>:
          </p>
          <div className="space-y-2.5 font-mono-code text-[11px]">
            <div className="p-2.5 rounded bg-black/50 border border-slate-800">
              <div className="text-emerald-400 mb-1"># 1. Normal Request</div>
              <div className="text-slate-200 break-all">
                curl &quot;http://127.0.0.1:9000/search?q=laptop&quot;
              </div>
            </div>
            <div className="p-2.5 rounded bg-black/50 border border-slate-800">
              <div className="text-rose-400 mb-1"># 2. SQL Injection Attack</div>
              <div className="text-slate-200 break-all">
                curl -G &quot;http://127.0.0.1:9000/search&quot; --data-urlencode &quot;q=' OR
                '1'='1&quot;
              </div>
            </div>
            <div className="p-2.5 rounded bg-black/50 border border-slate-800">
              <div className="text-rose-400 mb-1"># 3. Path Traversal Attack</div>
              <div className="text-slate-200 break-all">
                curl &quot;http://127.0.0.1:9000/files?name=../../etc/passwd&quot;
              </div>
            </div>
            <div className="p-2.5 rounded bg-black/50 border border-slate-800">
              <div className="text-amber-400 mb-1"># 4. Brute Force Login Burst</div>
              <div className="text-slate-200 break-all">
                for p in 123456 password admin123 qwerty; do curl -s -X POST
                http://127.0.0.1:9000/login -H &quot;Content-Type: application/json&quot; -d
                &quot;&#123;\&quot;username\&quot;:\&quot;admin\&quot;,\&quot;password\&quot;:\&quot;$p\&quot;&#125;&quot;;
                echo; done
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
