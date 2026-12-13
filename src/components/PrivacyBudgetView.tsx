import { useEffect, useState } from 'react';
import { AlertCircle, Gauge } from 'lucide-react';
import { apiFetch } from '../api/client.ts';
import type { PrivacyBudgetResponse } from '../types/leaklock.ts';

export function PrivacyBudgetView() {
  const [data, setData] = useState<PrivacyBudgetResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setLoading(true);
    apiFetch<PrivacyBudgetResponse>('/api/privacy/budget')
      .then((res) => setData(res))
      .catch((err) => setError(err instanceof Error ? err.message : 'Unable to load privacy budget.'))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return <div className="py-12 text-center text-xs text-slate-500">Loading privacy ledger...</div>;
  }

  if (error || !data) {
    return (
      <div className="flex items-start gap-2 rounded-xl border border-rose-200 bg-rose-50 p-4 text-xs text-rose-800">
        <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
        <span>{error || 'Privacy budget unavailable.'}</span>
      </div>
    );
  }

  const { budget, transactions } = data;

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-blue-50 text-blue-600">
              <Gauge className="h-5 w-5" />
            </div>
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900">
                Cumulative Privacy Budget (ε)
              </h2>
              <p className="text-xs text-slate-500">
                Max per-query spend cap: {budget.maxQueryEpsilon.toFixed(1)} ε · Atomic transaction deduction
              </p>
            </div>
          </div>

          <div className="text-right font-mono tabular-nums">
            <p className="text-2xl font-bold text-slate-900">
              {budget.remainingEpsilon.toFixed(2)} ε{' '}
              <span className="text-sm font-normal text-slate-500">remaining</span>
            </p>
            <p className="text-xs text-slate-500">
              {budget.usedEpsilon.toFixed(2)} used of {budget.totalEpsilon.toFixed(1)} ε ({budget.consumptionPct}%)
            </p>
          </div>
        </div>

        <div className="mt-4 h-2.5 w-full overflow-hidden rounded-full bg-slate-100">
          <div
            className={`h-full rounded-full ${
              budget.consumptionPct >= 85
                ? 'bg-rose-600'
                : budget.consumptionPct >= 60
                  ? 'bg-amber-500'
                  : 'bg-blue-600'
            }`}
            style={{ width: `${Math.min(100, budget.consumptionPct)}%` }}
          />
        </div>
      </div>

      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <div className="border-b border-slate-200 px-5 py-3.5">
          <h3 className="font-display text-sm font-semibold text-slate-900">
            Epsilon Deduction Ledger ({transactions.length})
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-medium uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Reason / Query</th>
                <th className="px-4 py-3 text-right">Delta (ε)</th>
                <th className="px-4 py-3 text-right">Before → After</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {transactions.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-4 py-8 text-center text-slate-500">
                    No epsilon deductions recorded yet.
                  </td>
                </tr>
              ) : (
                transactions.map((tx) => (
                  <tr key={tx.id} className="hover:bg-slate-50/70">
                    <td className="px-4 py-3 text-slate-500 whitespace-nowrap">
                      {new Date(tx.createdAt).toLocaleString()}
                    </td>
                    <td className="px-4 py-3">
                      <p className="font-medium text-slate-800">{tx.reason}</p>
                      {tx.queryText && (
                        <p className="mt-0.5 truncate max-w-md font-mono text-[11px] text-slate-500">
                          {tx.queryText}
                        </p>
                      )}
                    </td>
                    <td className="px-4 py-3 text-right font-mono font-semibold text-rose-700 tabular-nums">
                      -{tx.epsilonDelta.toFixed(2)} ε
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-slate-700 tabular-nums">
                      {tx.balanceBefore.toFixed(2)} → {tx.balanceAfter.toFixed(2)} ε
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
}
