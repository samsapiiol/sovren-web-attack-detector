import React, { useEffect, useState } from 'react';
import {
  Bell,
  BrainCircuit,
  FlaskConical,
  Globe,
  LayoutDashboard,
  Search,
  Settings,
  Shield,
  ShieldCheck,
  ShieldOff,
  Sliders,
  User
} from 'lucide-react';
import { OverviewData, OverviewPage } from './pages/OverviewPage';
import { LabPage } from './pages/LabPage';
import { MLModelPage } from './pages/MLModelPage';
import { ShieldPage } from './pages/ShieldPage';
import { DefenseControlPage } from './pages/DefenseControlPage';
import { SettingsPage, ThemeId } from './pages/SettingsPage';
import { IpCollectorPage } from './pages/IpCollectorPage';

type TabId = 'overview' | 'defense-control' | 'lab' | 'ip-collector' | 'ml' | 'shield' | 'settings';

export const App: React.FC = () => {
  const [token, setToken] = useState<string | null>(() => localStorage.getItem('sovren.token'));
  const [loginUser, setLoginUser] = useState('admin');
  const [loginPass, setLoginPass] = useState('');
  const [loginErr, setLoginErr] = useState<string | null>(null);

  const [tab, setTab] = useState<TabId>('overview');
  const [theme, setTheme] = useState<ThemeId>(
    () => (localStorage.getItem('sovren.theme') as ThemeId) || 'cyan'
  );
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [modeErr, setModeErr] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [clock, setClock] = useState(() => new Date().toLocaleString());

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('sovren.theme', theme);
  }, [theme]);

  useEffect(() => {
    const t = setInterval(() => setClock(new Date().toLocaleString()), 1000);
    return () => clearInterval(t);
  }, []);

  const loadOverview = async () => {
    try {
      const res = await fetch('/api/overview');
      if (res.ok) setOverview(await res.json());
    } catch {
      // backend offline
    }
  };

  useEffect(() => {
    if (!token) return;
    loadOverview();
    const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
    const ws = new WebSocket(`${proto}://${window.location.host}/ws/live`);
    ws.onmessage = () => loadOverview();
    const id = setInterval(loadOverview, 4000);
    return () => {
      clearInterval(id);
      ws.close();
    };
  }, [token]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginErr(null);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: loginUser, password: loginPass })
      });
      if (!res.ok) {
        setLoginErr('Invalid username or password');
        return;
      }
      const j = await res.json();
      localStorage.setItem('sovren.token', j.token);
      setToken(j.token);
      setLoginPass('');
    } catch {
      setLoginErr('Backend offline — start Ubuntu WSL2 backend first.');
    }
  };

  const switchMode = async (mode: 'ml' | 'ai') => {
    setModeErr(null);
    const res = await fetch('/api/settings/mode', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode })
    });
    if (!res.ok) {
      const j = await res.json();
      setModeErr(j.detail || 'Could not switch mode');
      return;
    }
    loadOverview();
  };

  const toggleShield = async () => {
    await fetch('/api/shield/toggle', { method: 'POST' });
    loadOverview();
  };

  const blockIp = async (ip: string) => {
    await fetch('/api/shield/toggle', { method: 'POST' });
    await fetch('/api/lab/run-attack', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ attack_type: 'SQL_INJECTION', attacker_ip: ip, custom_payload: '' })
    });
    loadOverview();
  };

  if (!token) {
    return (
      <div className="min-h-screen flex items-center justify-center p-4">
        <form onSubmit={handleLogin} className="card-surface rounded-xl w-full max-w-sm p-6 space-y-4 text-xs">
          <div>
            <h1 className="text-base font-bold text-white tracking-wider">SOVREN SOC</h1>
            <p className="accent-text font-mono-code text-[11px]">SECURITY OPERATIONS CENTER</p>
          </div>
          {loginErr && <div className="text-rose-400 font-mono-code">{loginErr}</div>}
          <input
            value={loginUser}
            onChange={(e) => setLoginUser(e.target.value)}
            placeholder="Username"
            className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 text-white"
            required
          />
          <input
            type="password"
            value={loginPass}
            onChange={(e) => setLoginPass(e.target.value)}
            placeholder="Password"
            className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 text-white"
            required
          />
          <button type="submit" className="w-full py-2 rounded accent-btn font-semibold">
            Sign In
          </button>
        </form>
      </div>
    );
  }

  const navItems: { id: TabId; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
    { id: 'overview', label: 'Overview', icon: LayoutDashboard },
    { id: 'defense-control', label: 'Defense Control', icon: Sliders },
    { id: 'lab', label: 'Target & Attack Lab', icon: FlaskConical },
    { id: 'ip-collector', label: 'IP Collector', icon: Globe },
    { id: 'ml', label: 'ML Model & Dataset', icon: BrainCircuit },
    { id: 'shield', label: 'Shield & Blocked IPs', icon: Shield },
    { id: 'settings', label: 'Settings & Themes', icon: Settings }
  ];

  const shieldActive = Boolean(overview?.shield_active);
  const mode = overview?.mode || 'ml';
  const attacks = overview?.cards.detected_attacks ?? 0;

  return (
    <div className="min-h-screen flex">
      {/* Left Sidebar (Sentinel SOC Style) */}
      <aside className="w-60 shrink-0 card-surface border-y-0 border-l-0 flex flex-col justify-between p-4">
        <div className="space-y-6">
          <div className="flex items-center gap-3 px-1">
            <div className="w-9 h-9 rounded-lg flex items-center justify-center accent-btn">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <div className="text-sm font-bold text-white tracking-wider">SOVREN SOC</div>
              <div className="text-[10px] text-slate-400">Security Operations Center</div>
            </div>
          </div>

          <nav className="space-y-1.5">
            {navItems.map((n) => {
              const Icon = n.icon;
              const active = tab === n.id;
              return (
                <button
                  key={n.id}
                  onClick={() => setTab(n.id)}
                  className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-xs font-medium transition-all ${
                    active
                      ? 'bg-gradient-to-r from-cyan-500/20 to-transparent border border-cyan-500/40 text-white shadow-[0_0_20px_rgba(0,229,255,0.14)]'
                      : 'text-slate-400 hover:text-white hover:bg-white/5 border border-transparent'
                  }`}
                >
                  <Icon className={`w-4 h-4 ${active ? 'accent-text' : ''}`} />
                  <span>{n.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        {/* Bottom System Status Pill */}
        <div
          className={`rounded-xl p-3 border text-xs flex items-center gap-3 ${
            shieldActive
              ? 'bg-emerald-500/10 border-emerald-500/35'
              : 'bg-amber-500/10 border-amber-500/35'
          }`}
        >
          <div
            className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 ${
              shieldActive ? 'bg-emerald-500/20 text-emerald-400' : 'bg-amber-500/20 text-amber-400'
            }`}
          >
            {shieldActive ? <ShieldCheck className="w-4 h-4" /> : <ShieldOff className="w-4 h-4" />}
          </div>
          <div className="min-w-0">
            <div className="font-semibold text-white truncate">
              {shieldActive ? 'All Systems Secure' : 'Shield Standby'}
            </div>
            <div className="text-[10px] text-slate-400 font-mono-code truncate">
              {shieldActive ? 'Active 403 Blocking' : 'Monitoring Mode'}
            </div>
          </div>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Header */}
        <header className="h-16 px-6 card-surface border-x-0 border-t-0 flex items-center justify-between gap-4">
          <div className="relative flex-1 max-w-md">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search threats, IPs, or payloads..."
              className="w-full bg-[#070e1a] border border-slate-800 rounded-lg pl-9 pr-3 py-2 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500/50"
            />
          </div>

          <div className="flex items-center gap-3 text-xs font-mono-code">
            <div className="hidden lg:flex items-center gap-2 text-slate-300">
              <span className="w-2 h-2 rounded-full bg-emerald-400 shadow-[0_0_8px_#10b981]" />
              <span>System Online</span>
              <span className="text-slate-600">|</span>
              <span className="text-slate-400">{clock}</span>
            </div>

            <button
              onClick={toggleShield}
              className={`px-3 py-1.5 rounded-lg border font-semibold flex items-center gap-1.5 ${
                shieldActive
                  ? 'bg-emerald-500/20 border-emerald-400 text-emerald-300'
                  : 'bg-rose-500/20 border-rose-400 text-rose-300'
              }`}
            >
              {shieldActive ? <Shield className="w-3.5 h-3.5" /> : <ShieldOff className="w-3.5 h-3.5" />}
              SHIELD: {shieldActive ? 'ON' : 'OFF'}
            </button>

            <div className="flex border border-slate-700 rounded-lg overflow-hidden">
              <button
                onClick={() => switchMode('ml')}
                className={`px-2.5 py-1.5 ${
                  mode === 'ml' ? 'accent-btn font-semibold' : 'text-slate-400'
                }`}
              >
                ML MODE
              </button>
              <button
                onClick={() => switchMode('ai')}
                className={`px-2.5 py-1.5 ${
                  mode === 'ai' ? 'accent-btn font-semibold' : 'text-slate-400'
                }`}
              >
                AI MODE
              </button>
            </div>

            <div className="relative p-1.5 rounded-lg border border-slate-800 bg-[#070e1a] text-slate-300">
              <Bell className="w-4 h-4" />
              {attacks > 0 && (
                <span className="absolute -top-1.5 -right-1.5 px-1.5 py-0.2 rounded-full bg-rose-500 text-white text-[9px] font-bold">
                  {attacks}
                </span>
              )}
            </div>

            <button
              onClick={() => {
                localStorage.removeItem('sovren.token');
                setToken(null);
              }}
              className="px-2.5 py-1.5 rounded-lg border border-slate-700 text-xs text-slate-300 hover:border-rose-400 flex items-center gap-1.5"
            >
              <User className="w-3.5 h-3.5 accent-text" />
              Admin · Logout
            </button>
          </div>
        </header>

        {modeErr && (
          <div className="mx-6 mt-4 p-3 rounded bg-rose-500/15 border border-rose-500/40 text-rose-300 text-xs font-mono-code">
            {modeErr}
          </div>
        )}

        <main className="flex-1 p-6 overflow-y-auto">
          {tab === 'overview' && (
            <OverviewPage data={overview} searchQuery={searchQuery} onBlockIp={blockIp} />
          )}
          {tab === 'defense-control' && (
            <DefenseControlPage overview={overview} onRefresh={loadOverview} />
          )}
          {tab === 'lab' && (
            <LabPage
              shieldActive={shieldActive}
              targetUrl={overview?.target_url || 'http://127.0.0.1:9000'}
              overview={overview}
            />
          )}
          {tab === 'ip-collector' && (
            <IpCollectorPage searchQuery={searchQuery} onRefresh={loadOverview} />
          )}
          {tab === 'ml' && <MLModelPage />}
          {tab === 'shield' && <ShieldPage onRefresh={loadOverview} overview={overview} />}
          {tab === 'settings' && (
            <SettingsPage
              theme={theme}
              onChangeTheme={setTheme}
              aiReady={Boolean(overview?.ai_ready)}
              shieldActive={shieldActive}
              onRefresh={loadOverview}
            />
          )}
        </main>
      </div>
    </div>
  );
};
