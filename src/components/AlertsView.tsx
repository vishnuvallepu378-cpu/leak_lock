import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, CheckCheck, CheckCircle2, ShieldAlert } from 'lucide-react';
import { apiFetch } from '../api/client.ts';
import type { LeakageAlertItem } from '../types/leaklock.ts';

interface AlertsViewProps {
  onAlertsUpdated: () => void;
}

export function AlertsView({ onAlertsUpdated }: AlertsViewProps) {
  const [alerts, setAlerts] = useState<LeakageAlertItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ alerts: LeakageAlertItem[] }>('/api/alerts');
      setAlerts(res.alerts || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load leakage alerts.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAlerts();
  }, [loadAlerts]);

  async function markOneRead(id: number) {
    try {
      await apiFetch(`/api/alerts/${id}/read`, { method: 'POST', body: JSON.stringify({}) });
      setAlerts((prev) => prev.map((a) => (a.id === id ? { ...a, isRead: 1 } : a)));
      onAlertsUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to mark alert read.');
    }
  }

  async function markAllRead() {
    try {
      await apiFetch('/api/alerts/read-all', { method: 'POST', body: JSON.stringify({}) });
      setAlerts((prev) => prev.map((a) => ({ ...a, isRead: 1 })));
      onAlertsUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to mark all alerts read.');
    }
  }

  const unreadCount = alerts.filter((a) => !a.isRead).length;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-display text-base font-semibold text-slate-900">
            Security & Leakage Alerts
          </h2>
          <p className="text-xs text-slate-500">
            {unreadCount} unread alert{unreadCount === 1 ? '' : 's'} across SQL firewall and similarity policies.
          </p>
        </div>

        {unreadCount > 0 && (
          <button
            type="button"
            onClick={markAllRead}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <CheckCheck className="h-3.5 w-3.5" />
            Mark All Read
          </button>
        )}
      </div>

      {error && (
        <div className="flex items-start gap-2 rounded-xl border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800">
          <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      {loading ? (
        <div className="py-12 text-center text-xs text-slate-500">Loading alerts...</div>
      ) : alerts.length === 0 ? (
        <div className="rounded-xl border border-slate-200 bg-white p-10 text-center shadow-sm">
          <CheckCircle2 className="mx-auto h-7 w-7 text-emerald-600 mb-2" />
          <p className="text-sm font-medium text-slate-800">No leakage alerts on record</p>
          <p className="mt-1 text-xs text-slate-500">
            Policy violations such as partition differencing or k &lt; 5 probes appear here.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {alerts.map((alert) => (
            <div
              key={alert.id}
              className={`rounded-xl border p-4 shadow-sm transition-colors ${
                alert.isRead
                  ? 'border-slate-200 bg-white'
                  : 'border-rose-200 bg-rose-50/40'
              }`}
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="flex items-start gap-3">
                  <ShieldAlert
                    className={`h-4 w-4 shrink-0 mt-0.5 ${
                      alert.severity === 'Critical' ? 'text-rose-600' : 'text-amber-600'
                    }`}
                  />
                  <div>
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="font-semibold text-slate-900">{alert.alertType}</span>
                      <span className="text-slate-400">·</span>
                      <span
                        className={`font-medium ${
                          alert.severity === 'Critical' ? 'text-rose-700' : 'text-amber-700'
                        }`}
                      >
                        {alert.severity}
                      </span>
                      <span className="text-slate-400">·</span>
                      <span className="text-slate-500">
                        {new Date(alert.createdAt).toLocaleString()}
                      </span>
                    </div>
                    <p className="mt-1 text-xs text-slate-700">{alert.description}</p>
                    <p className="mt-1 text-[11px] text-slate-500">
                      Action: {alert.recommendedAction}
                    </p>
                  </div>
                </div>

                {!alert.isRead && (
                  <button
                    type="button"
                    onClick={() => markOneRead(alert.id)}
                    className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    Mark Read
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
