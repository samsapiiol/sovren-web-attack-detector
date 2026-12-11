import React, { useEffect, useState } from 'react';
import { BarChart3, BrainCircuit, RefreshCw, Upload } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis
} from 'recharts';
import { GlowingRingGauge } from '../components/SocWidgets';

interface ModelMeta {
  classes: string[];
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  per_class: Record<string, { precision: number; recall: number; f1: number }>;
  sample_count: number;
  vocab_size: number;
  trained_at: string;
}

export const MLModelPage: React.FC = () => {
  const [model, setModel] = useState<ModelMeta | null>(null);
  const [samples, setSamples] = useState<{ payload: string; label: string }[]>([]);
  const [testPayload, setTestPayload] = useState("GET /search?q=' OR 1=1-- HTTP/1.1");
  const [prediction, setPrediction] = useState<{ label: string; confidence: number; source?: string } | null>(null);
  const [newPayload, setNewPayload] = useState('');
  const [newLabel, setNewLabel] = useState('SQL_INJECTION');
  const [csvText, setCsvText] = useState('');
  const [notice, setNotice] = useState<string | null>(null);

  const loadInfo = async () => {
    const res = await fetch('/api/ml/info');
    if (res.ok) {
      const j = await res.json();
      setModel(j.model);
      setSamples(j.sample_preview || []);
    }
  };

  useEffect(() => {
    loadInfo();
  }, []);

  const retrain = async () => {
    const res = await fetch('/api/ml/train', { method: 'POST' });
    if (res.ok) {
      const j = await res.json();
      setModel(j.model);
      setNotice(
        `Retrained on ${j.model.sample_count} samples — Accuracy: ${j.model.accuracy}%, F1: ${j.model.f1_score}%`
      );
    }
  };

  const runPredict = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await fetch('/api/ml/predict', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ payload: testPayload })
    });
    if (res.ok) setPrediction(await res.json());
  };

  const addSample = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newPayload.trim()) return;
    const res = await fetch('/api/ml/sample', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ payload: newPayload, label: newLabel })
    });
    if (res.ok) {
      const j = await res.json();
      setModel(j.model);
      setNewPayload('');
      setNotice('Sample added and model retrained.');
      loadInfo();
    }
  };

  const importCsv = async () => {
    if (!csvText.trim()) return;
    const res = await fetch('/api/ml/import-csv', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ csv_text: csvText })
    });
    if (res.ok) {
      const j = await res.json();
      setModel(j.model);
      setCsvText('');
      setNotice(`Imported ${j.added} rows and retrained model.`);
      loadInfo();
    }
  };

  const perClassChart = Object.entries(model?.per_class || {}).map(([cls, scores]) => ({
    cls: cls.replace('_', ' '),
    precision: scores.precision,
    recall: scores.recall,
    f1: scores.f1
  }));

  return (
    <div className="space-y-5">
      <div className="card-surface rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-white flex items-center gap-2">
            <BrainCircuit className="w-5 h-5 accent-text" />
            Trained Attack Detection ML Model (TF-IDF Cosine Classifier)
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Trained on {model?.sample_count ?? 0} labeled HTTP samples ({model?.vocab_size ?? 0}{' '}
            tokens)
          </p>
        </div>
        <button
          onClick={retrain}
          className="px-3 py-2 rounded-lg accent-btn text-xs font-semibold flex items-center gap-2"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Retrain Model
        </button>
      </div>

      {notice && (
        <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/40 text-emerald-300 text-xs font-mono-code">
          {notice}
        </div>
      )}

      {/* Glowing Ring Gauges + Per-Class BarChart */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-6 card-surface rounded-xl p-5 flex flex-col justify-between">
          <div className="text-sm font-semibold text-white mb-2">
            Model Evaluation Metrics (80/20 Split)
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 my-auto py-2">
            <GlowingRingGauge
              label="Accuracy"
              pct={model?.accuracy ?? 0}
              trend={`${model?.sample_count ?? 0} rows`}
              trendPositive
              color="#00e5ff"
              size={100}
            />
            <GlowingRingGauge
              label="Precision"
              pct={model?.precision ?? 0}
              trend="Macro Avg"
              trendPositive
              color="#10b981"
              size={100}
            />
            <GlowingRingGauge
              label="Recall"
              pct={model?.recall ?? 0}
              trend="Macro Avg"
              trendPositive
              color="#38bdf8"
              size={100}
            />
            <GlowingRingGauge
              label="F1-Score"
              pct={model?.f1_score ?? 0}
              trend={`${model?.vocab_size ?? 0} vocab`}
              trendPositive
              color="#a855f7"
              size={100}
            />
          </div>
        </div>

        <div className="xl:col-span-6 card-surface rounded-xl p-5">
          <div className="flex items-center justify-between mb-3">
            <span className="text-sm font-semibold text-white flex items-center gap-2">
              <BarChart3 className="w-4 h-4 accent-text" />
              Per-Class Precision / Recall / F1 (%)
            </span>
            <div className="flex items-center gap-3 text-[11px] text-slate-400">
              <span className="flex items-center gap-1">
                <span className="w-2 h-2 rounded-full bg-cyan-400" /> Precision
              </span>
              <span className="flex items-center gap-1">
                <span className="w-2 h-2 rounded-full bg-emerald-400" /> Recall
              </span>
              <span className="flex items-center gap-1">
                <span className="w-2 h-2 rounded-full bg-violet-400" /> F1
              </span>
            </div>
          </div>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={perClassChart}>
                <CartesianGrid stroke="#16243b" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="cls"
                  tick={{ fill: '#94a3b8', fontSize: 10 }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  domain={[0, 100]}
                  tick={{ fill: '#64748b', fontSize: 10 }}
                  axisLine={false}
                  tickLine={false}
                  width={28}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#09111e',
                    borderColor: '#1e3252',
                    borderRadius: '8px',
                    fontSize: '11px'
                  }}
                />
                <Bar dataKey="precision" fill="#00e5ff" radius={[3, 3, 0, 0]} />
                <Bar dataKey="recall" fill="#10b981" radius={[3, 3, 0, 0]} />
                <Bar dataKey="f1" fill="#a855f7" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 text-xs">
        {/* Live Payload Tester */}
        <form onSubmit={runPredict} className="card-surface rounded-xl p-4 space-y-3">
          <h3 className="font-semibold text-white">Test Model on Any Payload</h3>
          <input
            value={testPayload}
            onChange={(e) => setTestPayload(e.target.value)}
            className="w-full bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
          />
          <button type="submit" className="px-4 py-2 rounded accent-btn font-semibold">
            Predict Class
          </button>
          {prediction && (
            <div className="p-3 rounded bg-black/50 border border-slate-800 font-mono-code">
              Prediction: <span className="accent-text font-bold">{prediction.label}</span> (
              {Math.round(prediction.confidence * 100)}% confidence
              {prediction.source ? ` • ${prediction.source}` : ''})
            </div>
          )}
        </form>

        {/* Add Sample or Import CSV */}
        <div className="card-surface rounded-xl p-4 space-y-3">
          <h3 className="font-semibold text-white">Expand Dataset &amp; Retrain</h3>
          <form onSubmit={addSample} className="flex gap-2">
            <input
              value={newPayload}
              onChange={(e) => setNewPayload(e.target.value)}
              placeholder="HTTP payload string..."
              className="flex-1 bg-black/40 border border-slate-700 rounded px-3 py-2 font-mono-code text-white"
            />
            <select
              value={newLabel}
              onChange={(e) => setNewLabel(e.target.value)}
              className="bg-black/40 border border-slate-700 rounded px-2 py-2 text-white"
            >
              <option>SQL_INJECTION</option>
              <option>XSS</option>
              <option>COMMAND_INJECTION</option>
              <option>BRUTE_FORCE</option>
              <option>PATH_TRAVERSAL</option>
              <option>NORMAL</option>
            </select>
            <button type="submit" className="px-3 py-2 rounded accent-btn font-semibold">
              Add
            </button>
          </form>

          <textarea
            rows={2}
            value={csvText}
            onChange={(e) => setCsvText(e.target.value)}
            placeholder={
              'Paste CSV with header:\npayload,label\nGET /search?q=1 OR 1=1,SQL_INJECTION'
            }
            className="w-full bg-black/40 border border-slate-700 rounded p-2 font-mono-code text-white"
          />
          <button
            type="button"
            onClick={importCsv}
            className="px-3 py-1.5 rounded border border-slate-600 text-slate-200 flex items-center gap-1.5"
          >
            <Upload className="w-3.5 h-3.5" /> Import CSV &amp; Retrain
          </button>
        </div>
      </div>

      {/* Dataset Preview */}
      <div className="card-surface rounded-xl p-4">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2">
          Dataset Sample Preview (Latest 15 Rows)
        </h3>
        <div className="max-h-48 overflow-y-auto divide-y divide-slate-800 text-xs font-mono-code">
          {samples.map((s, i) => (
            <div key={i} className="py-1.5 flex justify-between gap-4">
              <span className="truncate text-slate-300">{s.payload}</span>
              <span className="shrink-0 accent-text">{s.label}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
