import React, { useEffect, useState } from 'react';
import {
  Activity,
  Clock,
  Globe,
  MapPin,
  Network,
  Radio,
  Search,
  ShieldAlert,
  ShieldCheck,
  Unlock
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

interface IpProfile {
  ip_address: string;
  first_seen: string;
  last_seen: string;
  total_hits: number;
  attack_hits: number;
  blocked_hits: number;
  protocols: string;
  ports_seen: string;
  geo_country: string;
  geo_city: string;
  lat: number;
  lon: number;
  isp: string;
  asn: string;
  last_user_agent: string;
  last_path: string;
  last_attack_type: string;
  risk_score: number;
  is_blocked: boolean;
}

interface PacketLog {
  id: number;
  source_ip: string;
  method: string;
  path: string;
  payload: string;
  predicted_attack: string;
  action_taken: string;
  status_code: number;
  created_at: string;
  protocol: string;
  src_port: number;
  dst_port: number;
  user_agent: string;
  geo_country: string;
  geo_city: string;
  isp: string;
  latency_ms: number;
}

interface IpCollectorData {
  summary: {
    unique_ips: number;
    public_ips: number;
    private_ips: number;
    high_risk_ips: number;
    tcp_count: number;
    udp_count: number;
  };
  profiles: IpProfile[];
  protocol_breakdown: { name: string; count: number }[];
  recent_packets: PacketLog[];
}

export const IpCollectorPage: React.FC<{
  searchQuery?: string;
  onRefresh?: () => void;
}> = ({ searchQuery = '', onRefresh }) => {
  const [data, setData] = useState<IpCollectorData | null>(null);
  const [lookupIp, setLookupIp] = useState('8.8.8.8');
  const [lookupResult, setLookupResult] = useState<string | null>(null);

  const [probeIp, setProbeIp] = useState('45.33.32.156');
  const [probeProto, setProbeProto] = useState<'TCP' | 'UDP' | 'HTTP/TCP'>('UDP');
  const [probeSrcPort, setProbeSrcPort] = useState(51820);
  const [probeDstPort, setProbeDstPort] = useState(53);
  const [probePayload, setProbePayload] = useState('DNS/UDP telemetry probe');
  const [probeMsg, setProbeMsg] = useState<string | null>(null);

  const load = async () => {
    try {
      const res = await fetch('/api/ip-collector');
      if (res.ok) setData(await res.json());
    } catch {
      // ignore offline
    }
  };

  useEffect(() => {
    load();
    const id = setInterval(load, 4000);
    return () => clearInterval(id);
  }, []);

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    setLookupResult(null);
    const res = await fetch('/api/ip-collector/lookup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip_address: lookupIp })
    });
    if (res.ok) {
      const j = await res.json();
      const g = j.geo;
      setLookupResult(
        `${j.ip_address} → ${g.city}, ${g.country} | ISP: ${g.isp} (${g.asn}) | Coords: ${g.lat}, ${g.lon}`
      );
    }
  };

  const handleProbe = async (e: React.FormEvent) => {
    e.preventDefault();
    setProbeMsg(null);
    const res = await fetch('/api/ip-collector/probe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        source_ip: probeIp,
        protocol: probeProto,
        src_port: Number(probeSrcPort) || 0,
        dst_port: Number(probeDstPort) || 9000,
        payload: probePayload
      })
    });
    if (res.ok) {
      const j = await res.json();
      setProbeMsg(
        `Captured ${j.protocol} from ${j.ip} (${j.geo.city}, ${j.geo.country}) → ${j.label} [${j.action}]`
      );
      load();
      onRefresh?.();
    }
  };

  const unblock = async (ip: string) => {
    await fetch(`/api/shield/blocked/${encodeURIComponent(ip)}`, { method: 'DELETE' });
    load();
    onRefresh?.();
  };

  const s = data?.summary;
  const uniqueIps = s?.unique_ips ?? 0;
  const publicIps = s?.public_ips ?? 0;
  const highRisk = s?.high_risk_ips ?? 0;
  const tcpCount = s?.tcp_count ?? 0;
  const udpCount = s?.udp_count ?? 0;
  const totalFlows = Math.max(1, tcpCount + udpCount);

  const publicShare = uniqueIps ? Math.round((publicIps / uniqueIps) * 100) : 0;
  const tcpShare = Math.round((tcpCount / totalFlows) * 100);
  const udpShare = Math.round((udpCount / totalFlows) * 100);

  const q = searchQuery.trim().toLowerCase();
  const profiles = (data?.profiles ?? []).filter((p) =>
    !q
      ? true
      : `${p.ip_address} ${p.geo_country} ${p.geo_city} ${p.isp} ${p.protocols} ${p.last_attack_type}`
          .toLowerCase()
          .includes(q)
  );
  const packets = (data?.recent_packets ?? []).filter((pkt) =>
    !q
      ? true
      : `${pkt.source_ip} ${pkt.protocol} ${pkt.geo_country} ${pkt.geo_city} ${pkt.path} ${pkt.user_agent}`
          .toLowerCase()
          .includes(q)
  );

  return (
    <div className="space-y-5">
      {/* KPI Sparkline Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <KpiSparkCard
          title="Unique IPs Collected"
          value={uniqueIps}
          delta={`${publicIps} public · ${s?.private_ips ?? 0} private`}
          deltaPositive
          color="#00e5ff"
          icon={<Globe className="w-5 h-5" />}
        />
        <KpiSparkCard
          title="High-Risk IPs"
          value={highRisk}
          delta="Risk score >= 50"
          deltaPositive={highRisk === 0}
          color="#f43f5e"
          icon={<ShieldAlert className="w-5 h-5" />}
        />
        <KpiSparkCard
          title="TCP / HTTP Flows"
          value={tcpCount}
          delta={`${tcpShare}% of traffic`}
          deltaPositive
          color="#10b981"
          icon={<Network className="w-5 h-5" />}
        />
        <KpiSparkCard
          title="UDP Telemetry Flows"
          value={udpCount}
          delta={`${udpShare}% of traffic`}
          deltaPositive
          color="#f59e0b"
          icon={<Radio className="w-5 h-5" />}
        />
      </div>

      {/* Ring Gauges + Protocol Breakdown Chart */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-5 card-surface rounded-xl p-5">
          <div className="text-sm font-semibold text-white mb-4">IP &amp; Protocol Telemetry</div>
          <div className="grid grid-cols-3 gap-2">
            <GlowingRingGauge
              label="Public IPs"
              pct={publicShare}
              trend={`${publicIps}/${uniqueIps} IPs`}
              color="#00e5ff"
              size={104}
            />
            <GlowingRingGauge
              label="TCP / HTTP"
              pct={tcpShare}
              trend={`${tcpCount} pkts`}
              color="#10b981"
              size={104}
            />
            <GlowingRingGauge
              label="UDP Share"
              pct={udpShare}
              trend={`${udpCount} pkts`}
              color="#f59e0b"
              size={104}
            />
          </div>
        </div>

        <div className="lg:col-span-7 card-surface rounded-xl p-5">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Activity className="w-4 h-4 accent-text" />
              Protocol Distribution (TCP / UDP / HTTP)
            </h3>
            <span className="text-[11px] font-mono-code text-slate-400">Live SQLite Telemetry</span>
          </div>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data?.protocol_breakdown ?? []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#16243b" />
                <XAxis dataKey="name" stroke="#64748b" tick={{ fontSize: 11 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 11 }} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0a1322',
                    border: '1px solid #1e293b',
                    borderRadius: '8px',
                    fontSize: '11px'
                  }}
                />
                <Bar dataKey="count" name="Packets" fill="#00e5ff" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Live IP Lookup & TCP/UDP Packet Probe */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <form onSubmit={handleLookup} className="card-surface rounded-xl p-5 space-y-3 text-xs">
          <div className="text-sm font-semibold text-white flex items-center gap-2">
            <MapPin className="w-4 h-4 accent-text" />
            Live IP Geolocation &amp; ASN Lookup
          </div>
          <div className="flex gap-2">
            <input
              value={lookupIp}
              onChange={(e) => setLookupIp(e.target.value)}
              placeholder="Enter IP (e.g. 8.8.8.8 or 172.20.10.1)"
              className="flex-1 bg-[#070e1a] border border-slate-700 rounded-lg px-3 py-2 font-mono-code text-white"
            />
            <button type="submit" className="px-4 py-2 rounded-lg accent-btn font-semibold flex items-center gap-1.5">
              <Search className="w-3.5 h-3.5" /> Lookup
            </button>
          </div>
          {lookupResult && (
            <div className="p-2.5 rounded-lg bg-black/40 border border-cyan-500/30 font-mono-code text-cyan-300">
              {lookupResult}
            </div>
          )}
        </form>

        <form onSubmit={handleProbe} className="card-surface rounded-xl p-5 space-y-3 text-xs">
          <div className="text-sm font-semibold text-white flex items-center gap-2">
            <Radio className="w-4 h-4 text-amber-400" />
            Record TCP / UDP / HTTP Packet Probe
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
            <input
              value={probeIp}
              onChange={(e) => setProbeIp(e.target.value)}
              placeholder="Source IP"
              className="bg-[#070e1a] border border-slate-700 rounded-lg px-2.5 py-2 font-mono-code text-white"
            />
            <select
              value={probeProto}
              onChange={(e) => setProbeProto(e.target.value as 'TCP' | 'UDP' | 'HTTP/TCP')}
              className="bg-[#070e1a] border border-slate-700 rounded-lg px-2.5 py-2 font-mono-code text-white"
            >
              <option value="UDP">UDP</option>
              <option value="TCP">TCP</option>
              <option value="HTTP/TCP">HTTP/TCP</option>
            </select>
            <input
              type="number"
              value={probeSrcPort}
              onChange={(e) => setProbeSrcPort(Number(e.target.value))}
              placeholder="Src Port"
              className="bg-[#070e1a] border border-slate-700 rounded-lg px-2.5 py-2 font-mono-code text-white"
            />
            <input
              type="number"
              value={probeDstPort}
              onChange={(e) => setProbeDstPort(Number(e.target.value))}
              placeholder="Dst Port"
              className="bg-[#070e1a] border border-slate-700 rounded-lg px-2.5 py-2 font-mono-code text-white"
            />
          </div>
          <div className="flex gap-2">
            <input
              value={probePayload}
              onChange={(e) => setProbePayload(e.target.value)}
              placeholder="Packet payload / signature"
              className="flex-1 bg-[#070e1a] border border-slate-700 rounded-lg px-3 py-2 font-mono-code text-white"
            />
            <button type="submit" className="px-4 py-2 rounded-lg accent-btn font-semibold">
              Capture
            </button>
          </div>
          {probeMsg && (
            <div className="p-2.5 rounded-lg bg-black/40 border border-emerald-500/30 font-mono-code text-emerald-300">
              {probeMsg}
            </div>
          )}
        </form>
      </div>

      {/* Collected IP Intelligence Table */}
      <div className="card-surface rounded-xl p-5 overflow-x-auto">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-sm font-semibold text-white">
            Collected IP Intelligence ({profiles.length})
          </h3>
          <span className="text-[11px] font-mono-code text-slate-400">
            GeoIP · ISP/ASN · Protocols · Ports · Time Log
          </span>
        </div>
        <table className="w-full text-left text-xs font-mono-code">
          <thead className="text-slate-400 border-b border-slate-800">
            <tr>
              <th className="py-2 pr-3">IP Address</th>
              <th className="py-2 pr-3">Location</th>
              <th className="py-2 pr-3">ISP / ASN</th>
              <th className="py-2 pr-3">Protocols &amp; Ports</th>
              <th className="py-2 pr-3">First / Last Seen</th>
              <th className="py-2 pr-3">Hits / Attacks</th>
              <th className="py-2 pr-3">Risk</th>
              <th className="py-2">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {profiles.length === 0 ? (
              <tr>
                <td colSpan={8} className="py-6 text-center text-slate-500">
                  No IP telemetry collected yet. Send traffic to :9000 or capture a probe above.
                </td>
              </tr>
            ) : (
              profiles.map((p) => (
                <tr key={p.ip_address} className="hover:bg-white/[0.02]">
                  <td className="py-2.5 pr-3 text-cyan-300 font-semibold">{p.ip_address}</td>
                  <td className="py-2.5 pr-3 text-slate-200">
                    <div>{p.geo_city}, {p.geo_country}</div>
                    {(p.lat !== 0 || p.lon !== 0) && (
                      <div className="text-[10px] text-slate-500">
                        {p.lat.toFixed(2)}, {p.lon.toFixed(2)}
                      </div>
                    )}
                  </td>
                  <td className="py-2.5 pr-3 text-slate-300">
                    <div>{p.isp}</div>
                    <div className="text-[10px] text-slate-500">{p.asn}</div>
                  </td>
                  <td className="py-2.5 pr-3">
                    <div className="text-emerald-300">{p.protocols}</div>
                    <div className="text-[10px] text-slate-500">Ports: {p.ports_seen}</div>
                  </td>
                  <td className="py-2.5 pr-3 text-[11px] text-slate-400">
                    <div>1st: {p.first_seen.slice(11, 19)}</div>
                    <div>Last: {p.last_seen.slice(11, 19)}</div>
                  </td>
                  <td className="py-2.5 pr-3">
                    <span className="text-white">{p.total_hits}</span>
                    <span className="text-slate-500"> / </span>
                    <span className={p.attack_hits > 0 ? 'text-rose-400' : 'text-emerald-400'}>
                      {p.attack_hits}
                    </span>
                  </td>
                  <td className="py-2.5 pr-3">
                    <div className="flex items-center gap-1.5">
                      <div className="w-14 h-1.5 rounded-full bg-slate-800 overflow-hidden">
                        <div
                          className="h-full rounded-full"
                          style={{
                            width: `${p.risk_score}%`,
                            backgroundColor:
                              p.risk_score >= 60 ? '#f43f5e' : p.risk_score >= 25 ? '#f59e0b' : '#10b981'
                          }}
                        />
                      </div>
                      <span className="text-[11px]">{p.risk_score}</span>
                    </div>
                  </td>
                  <td className="py-2.5">
                    {p.is_blocked ? (
                      <button
                        onClick={() => unblock(p.ip_address)}
                        className="px-2 py-1 rounded border border-rose-500/40 bg-rose-500/15 text-rose-300 flex items-center gap-1 text-[11px]"
                      >
                        <Unlock className="w-3 h-3" /> Blocked
                      </button>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-emerald-400 text-[11px]">
                        <ShieldCheck className="w-3.5 h-3.5" /> Active
                      </span>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Raw Time & Protocol Packet Log */}
      <div className="card-surface rounded-xl p-5 overflow-x-auto">
        <h3 className="text-sm font-semibold text-white flex items-center gap-2 mb-3">
          <Clock className="w-4 h-4 accent-text" />
          Protocol &amp; Time Log Stream (TCP / UDP / HTTP)
        </h3>
        <table className="w-full text-left text-xs font-mono-code">
          <thead className="text-slate-400 border-b border-slate-800">
            <tr>
              <th className="py-2 pr-3">Time (UTC)</th>
              <th className="py-2 pr-3">Proto</th>
              <th className="py-2 pr-3">Source → Dest Port</th>
              <th className="py-2 pr-3">Geo</th>
              <th className="py-2 pr-3">Latency</th>
              <th className="py-2 pr-3">User-Agent / Path</th>
              <th className="py-2">Result</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {packets.slice(0, 25).map((pkt) => (
              <tr key={pkt.id} className="hover:bg-white/[0.02]">
                <td className="py-2 pr-3 text-slate-400">{pkt.created_at.replace('T', ' ').replace('Z', '')}</td>
                <td className="py-2 pr-3">
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                      pkt.protocol.includes('UDP')
                        ? 'bg-amber-500/20 text-amber-300'
                        : 'bg-cyan-500/20 text-cyan-300'
                    }`}
                  >
                    {pkt.protocol}
                  </span>
                </td>
                <td className="py-2 pr-3 text-slate-200">
                  {pkt.source_ip}:{pkt.src_port || 0} → :{pkt.dst_port || 9000}
                </td>
                <td className="py-2 pr-3 text-slate-400">{pkt.geo_city}</td>
                <td className="py-2 pr-3 text-slate-400">{pkt.latency_ms ?? 0} ms</td>
                <td className="py-2 pr-3 max-w-xs truncate text-slate-300">
                  {pkt.path} {pkt.user_agent ? `· ${pkt.user_agent}` : ''}
                </td>
                <td className="py-2">
                  <span
                    className={
                      pkt.action_taken === 'BLOCKED'
                        ? 'text-rose-400'
                        : pkt.predicted_attack !== 'NORMAL'
                        ? 'text-amber-300'
                        : 'text-emerald-400'
                    }
                  >
                    {pkt.action_taken} ({pkt.status_code})
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
