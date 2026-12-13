import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { DashboardSummaryResponse, NavTab } from '../types/leaklock.ts';
import { DailyActivityChart, RiskTrendChart } from './Charts.tsx';

interface UserDashboardProps {
  summary: DashboardSummaryResponse | null;
  loading: boolean;
  onRefresh: () => void;
  onNavigate: (tab: NavTab) => void;
}

export function UserDashboard({ summary, loading, onRefresh, onNavigate }: UserDashboardProps) {
  const kpis = summary?.kpis;
  const remaining = kpis?.remainingEpsilon ?? 5.0;
  const totalEps = kpis?.totalEpsilon ?? 5.0;
  const consumptionPct = kpis?.consumptionPct ?? 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-display text-lg font-semibold text-slate-900">
            Analytical Posture
          </h2>
          <p className="text-xs text-slate-500">
            Live metrics across your differentially private query executions and leakage blocks.
          </p>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">Total Queries Submitted</span>
            <Activity className="h-4 w-4 text-blue-600" />
          </div>
          <p className="mt-2 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {kpis?.totalQueries ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {kpis?.allowedQueries ?? 0} allowed · {kpis?.blockedQueries ?? 0} blocked
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">Remaining Privacy Budget</span>
            <ShieldCheck className="h-4 w-4 text-emerald-600" />
          </div>
          <p className="mt-2 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {remaining.toFixed(2)} <span className="text-sm font-normal text-slate-500">/ {totalEps.toFixed(1)} ε</span>
          </p>
          <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
            <div
              className={`h-full rounded-full transition-all ${
                consumptionPct >= 85 ? 'bg-rose-600' : consumptionPct >= 60 ? 'bg-amber-500' : 'bg-blue-600'
              }`}
              style={{ width: `${Math.min(100, consumptionPct)}%` }}
            />
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">Mean Leakage Risk</span>
            <AlertTriangle className="h-4 w-4 text-amber-600" />
          </div>
          <p className="mt-2 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {kpis?.avgRiskScore ?? 0} <span className="text-sm font-normal text-slate-500">/ 100</span>
          </p>
          <p className="mt-1 text-xs text-slate-500">Peak score: {kpis?.peakRiskScore ?? 0}</p>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">Unread Security Alerts</span>
            <ShieldAlert className="h-4 w-4 text-rose-600" />
          </div>
          <p className="mt-2 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {kpis?.unreadAlertCount ?? 0}
          </p>
          <button
            type="button"
            onClick={() => onNavigate('alerts')}
            className="mt-1 inline-flex items-center gap-1 text-xs font-medium text-blue-600 hover:text-blue-700"
          >
            Review alerts <ArrowRight className="h-3 w-3" />
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="mb-4">
            <h3 className="font-display text-sm font-semibold text-slate-900">Daily Query Outcomes</h3>
            <p className="text-xs text-slate-500">Allowed Laplace executions vs. policy-blocked probes</p>
          </div>
          <DailyActivityChart data={summary?.charts.dailyActivity ?? []} />
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="mb-4">
            <h3 className="font-display text-sm font-semibold text-slate-900">
              Cumulative Risk & Similarity Trend
            </h3>
            <p className="text-xs text-slate-500">Recent query similarity overlap and risk scoring</p>
          </div>
          <RiskTrendChart data={summary?.charts.riskTrends ?? []} />
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="font-display text-sm font-semibold text-slate-900">Recent Queries</h3>
            <button
              type="button"
              onClick={() => onNavigate('history')}
              className="text-xs font-medium text-blue-600 hover:text-blue-700"
            >
              View all
            </button>
          </div>
          {!summary || summary.recentQueries.length === 0 ? (
            <div className="py-8 text-center">
              <p className="text-xs text-slate-500">No analytical queries recorded yet.</p>
              <button
                type="button"
                onClick={() => onNavigate('query')}
                className="mt-3 rounded-lg bg-[#2563EB] px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700"
              >
                Open Query Workspace
              </button>
            </div>
          ) : (
            <div className="divide-y divide-slate-100">
              {summary.recentQueries.map((q) => (
                <div key={q.id} className="py-2.5 flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <p className="truncate font-mono text-xs text-slate-800">{q.queryText}</p>
                    <p className="mt-0.5 text-[11px] text-slate-500">
                      #{q.id} · Risk {q.riskScore} ({q.riskLevel}) · Sim{' '}
                      {Math.round(q.similarityScore * 100)}%
                    </p>
                  </div>
                  <span
                    className={`shrink-0 text-xs font-medium ${
                      q.status === 'Allowed' ? 'text-emerald-700' : 'text-rose-700'
                    }`}
                  >
                    {q.status}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="font-display text-sm font-semibold text-slate-900">
              Recent Leakage Alerts
            </h3>
            <button
              type="button"
              onClick={() => onNavigate('alerts')}
              className="text-xs font-medium text-blue-600 hover:text-blue-700"
            >
              Manage alerts
            </button>
          </div>
          {!summary || summary.recentAlerts.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-8 text-center">
              <CheckCircle2 className="h-6 w-6 text-emerald-600 mb-2" />
              <p className="text-xs text-slate-500">No cumulative leakage alerts triggered.</p>
            </div>
          ) : (
            <div className="divide-y divide-slate-100">
              {summary.recentAlerts.map((a) => (
                <div key={a.id} className="py-2.5">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-medium text-slate-900">{a.alertType}</span>
                    <span
                      className={`font-medium ${
                        a.severity === 'Critical'
                          ? 'text-rose-700'
                          : a.severity === 'High'
                            ? 'text-amber-700'
                            : 'text-slate-600'
                      }`}
                    >
                      {a.severity}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-slate-600">{a.description}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
