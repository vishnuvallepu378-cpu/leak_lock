import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Download,
  Eye,
  EyeOff,
  History,
  KeyRound,
  Lock,
  ShieldCheck,
  Trash2,
  Users,
  X,
} from 'lucide-react';
import { apiFetch, encodeJsonBody } from '../api/client.ts';
import type {
  AdminOverviewResponse,
  AdminUserSummary,
  AuditChainVerification,
  AuditLogEntry,
  AuthUser,
} from '../types/leaklock.ts';

interface AdminDashboardProps {
  currentUser: AuthUser;
  onBudgetChanged: () => void;
  onOpenFullHistory: () => void;
}

type AdminTab = 'users' | 'queries' | 'audit';

export function AdminDashboard({
  currentUser,
  onBudgetChanged,
  onOpenFullHistory,
}: AdminDashboardProps) {
  const [tab, setTab] = useState<AdminTab>('users');
  const [overview, setOverview] = useState<AdminOverviewResponse | null>(null);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [verification, setVerification] = useState<AuditChainVerification | null>(null);

  const [envPasscodeActive, setEnvPasscodeActive] = useState(false);
  const [dbPasscodeSet, setDbPasscodeSet] = useState(false);
  const [passcodeUpdatedAt, setPasscodeUpdatedAt] = useState<string | null>(null);
  const [newServerPasscode, setNewServerPasscode] = useState('');
  const [showServerPasscode, setShowServerPasscode] = useState(false);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [passcodeModalUser, setPasscodeModalUser] = useState<{
    id: number;
    email: string;
    name: string;
  } | null>(null);
  const [targetUserPasscode, setTargetUserPasscode] = useState('');
  const [showTargetPasscode, setShowTargetPasscode] = useState(false);
  const [savingAction, setSavingAction] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [ov, audit, setting] = await Promise.all([
        apiFetch<AdminOverviewResponse>('/api/admin/overview'),
        apiFetch<{ logs: AuditLogEntry[]; verification: AuditChainVerification }>(
          '/api/admin/audit-logs'
        ),
        apiFetch<{
          envPasscodeActive: boolean;
          dbPasscodeSet: boolean;
          updatedAt: string | null;
        }>('/api/admin/settings/admin-passcode'),
      ]);
      setOverview(ov);
      setAuditLogs(audit.logs || []);
      setVerification(audit.verification || null);
      setEnvPasscodeActive(setting.envPasscodeActive);
      setDbPasscodeSet(setting.dbPasscodeSet);
      setPasscodeUpdatedAt(setting.updatedAt);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load Admin Console.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function handleRoleChange(user: AdminUserSummary, role: 'Admin' | 'User') {
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`/api/admin/users/${user.id}/role`, {
        method: 'PATCH',
        body: JSON.stringify({ role }),
      });
      setNotice(`Updated role for ${user.email} to ${role}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update role.');
    }
  }

  async function handleToggleActive(user: AdminUserSummary) {
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`/api/admin/users/${user.id}/status`, {
        method: 'PATCH',
        body: JSON.stringify({ isActive: !user.isActive }),
      });
      setNotice(`${user.email} ${user.isActive ? 'deactivated' : 'activated'}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update user status.');
    }
  }

  async function handleGrantEpsilon(user: AdminUserSummary) {
    setError(null);
    setNotice(null);
    const nextBudget = Math.min(50, Number((user.totalEpsilon + 2.0).toFixed(1)));
    try {
      await apiFetch(`/api/admin/users/${user.id}/budget`, {
        method: 'PATCH',
        body: JSON.stringify({ totalEpsilon: nextBudget }),
      });
      setNotice(`Expanded privacy budget for ${user.email} to ${nextBudget.toFixed(1)} ε.`);
      await loadAll();
      onBudgetChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update privacy budget.');
    }
  }

  async function handleSetUserPasscode(e: React.FormEvent) {
    e.preventDefault();
    if (!passcodeModalUser) return;
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{ message: string }>(
        `/api/admin/users/${passcodeModalUser.id}/passcode`,
        {
          method: 'POST',
          body: JSON.stringify({ newPasscode: targetUserPasscode }),
        }
      );
      setNotice(res.message);
      setPasscodeModalUser(null);
      setTargetUserPasscode('');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to set user passcode.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleDismissResetRequest(reqId: number) {
    setError(null);
    try {
      await apiFetch(`/api/admin/passcode-requests/${reqId}/dismiss`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to dismiss reset request.');
    }
  }

  async function handleSaveServerAdminPasscode(e: React.FormEvent) {
    e.preventDefault();
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{
        envPasscodeActive: boolean;
        dbPasscodeSet: boolean;
        message: string;
      }>('/api/admin/settings/admin-passcode', {
        method: 'POST',
        body: encodeJsonBody({ newPasscode: newServerPasscode }),
      });
      setEnvPasscodeActive(res.envPasscodeActive);
      setDbPasscodeSet(res.dbPasscodeSet);
      setNewServerPasscode('');
      setNotice(res.message);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update Server Admin Passcode.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleDeleteQuery(id: number) {
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`/api/admin/queries/${id}/delete`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      setNotice(`Query #${id} removed from active query history.`);
      await loadAll();
      onBudgetChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete query record.');
    }
  }

  async function handleVerifyAuditChain() {
    setError(null);
    try {
      const res = await apiFetch<{ verification: AuditChainVerification }>(
        '/api/admin/audit-logs/verify',
        { method: 'POST', body: JSON.stringify({}) }
      );
      setVerification(res.verification);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to verify SHA-256 chain.');
    }
  }

  async function handleExportReport() {
    try {
      const report = await apiFetch<Record<string, unknown>>('/api/admin/report');
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `leaklock-audit-report-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to export compliance report.');
    }
  }

  if (loading && !overview) {
    return <div className="py-12 text-center text-xs text-slate-500">Loading Admin Console...</div>;
  }

  const kpis = overview?.kpis;
  const pendingReqs = overview?.passcodeRequests ?? [];

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <p className="text-xs text-slate-500">Active Analysts</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {kpis?.activeUsers ?? 0} / {kpis?.totalUsers ?? 0}
          </p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <p className="text-xs text-slate-500">Total Queries</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {kpis?.totalQueries ?? 0}
          </p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <p className="text-xs text-slate-500">Leakage Blocks</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-rose-700 tabular-nums">
            {kpis?.blockedQueries ?? 0}
          </p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <p className="text-xs text-slate-500">Global Epsilon Consumed</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {(kpis?.totalEpsilonConsumed ?? 0).toFixed(2)} ε
          </p>
        </div>
      </div>

      {error && (
        <div className="flex items-start gap-2 rounded-xl border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800">
          <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      {notice && (
        <div className="flex items-start gap-2 rounded-xl border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800">
          <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{notice}</span>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3">
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setTab('users')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ${
              tab === 'users'
                ? 'bg-[#0B1528] text-white'
                : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
            }`}
          >
            <Users className="h-3.5 w-3.5" />
            User & Budget Control
            {pendingReqs.length > 0 && (
              <span className="ml-1 font-mono text-[11px] font-semibold text-amber-400">
                ({pendingReqs.length})
              </span>
            )}
          </button>
          <button
            type="button"
            onClick={() => setTab('queries')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ${
              tab === 'queries'
                ? 'bg-[#0B1528] text-white'
                : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
            }`}
          >
            <History className="h-3.5 w-3.5" />
            Query Metadata Monitor
          </button>
          <button
            type="button"
            onClick={() => setTab('audit')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ${
              tab === 'audit'
                ? 'bg-[#0B1528] text-white'
                : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
            }`}
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            SHA-256 Audit Ledger
          </button>
        </div>

        <button
          type="button"
          onClick={handleExportReport}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
        >
          <Download className="h-3.5 w-3.5" />
          Export Report
        </button>
      </div>

      {tab === 'users' && overview && (
        <div className="space-y-6">
          {pendingReqs.length > 0 && (
            <div className="rounded-xl border border-amber-200 bg-amber-50/50 p-5 shadow-sm space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="font-display text-sm font-semibold text-slate-900">
                  Pending Passcode Reset Requests ({pendingReqs.length})
                </h3>
              </div>
              <div className="divide-y divide-amber-200/70">
                {pendingReqs.map((req) => (
                  <div
                    key={req.id}
                    className="py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs"
                  >
                    <div>
                      <p className="font-medium text-slate-900">
                        {req.userName} ({req.userEmail}) · {req.role}
                      </p>
                      <p className="text-slate-600">
                        {req.reason || 'No note provided'} ·{' '}
                        {new Date(req.createdAt).toLocaleString()}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() =>
                          setPasscodeModalUser({
                            id: req.userId,
                            email: req.userEmail,
                            name: req.userName,
                          })
                        }
                        className="rounded-lg bg-[#2563EB] px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700"
                      >
                        Set Passcode
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDismissResetRequest(req.id)}
                        className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                      >
                        Dismiss
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-medium uppercase tracking-wider text-slate-500">
                  <tr>
                    <th className="px-4 py-3">User</th>
                    <th className="px-4 py-3">Role</th>
                    <th className="px-4 py-3">Budget (Used / Total)</th>
                    <th className="px-4 py-3">Queries · Blocked</th>
                    <th className="px-4 py-3 text-right">Governance Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {overview.users.map((u) => (
                    <tr key={u.id} className="hover:bg-slate-50/70">
                      <td className="px-4 py-3">
                        <p className="font-medium text-slate-900">{u.fullName}</p>
                        <p className="text-[11px] text-slate-500">
                          {u.email} · {u.isActive ? 'Active' : 'Deactivated'}
                        </p>
                      </td>
                      <td className="px-4 py-3">
                        <select
                          value={u.role}
                          disabled={u.id === currentUser.id}
                          onChange={(e) =>
                            handleRoleChange(u, e.target.value as 'Admin' | 'User')
                          }
                          className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-800 disabled:bg-slate-50"
                        >
                          <option value="User">User</option>
                          <option value="Admin">Admin</option>
                        </select>
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums text-slate-700">
                        {(u.usedEpsilon ?? 0).toFixed(2)} / {(u.totalEpsilon ?? 5).toFixed(1)} ε
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums text-slate-700">
                        {u.queryCount} · {u.blockedCount}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                          <button
                            type="button"
                            onClick={() => handleGrantEpsilon(u)}
                            className="rounded-md border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                          >
                            +2.0 ε
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              setPasscodeModalUser({
                                id: u.id,
                                email: u.email,
                                name: u.fullName,
                              })
                            }
                            className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                          >
                            <KeyRound className="h-3 w-3" />
                            Set Passcode
                          </button>
                          {u.id !== currentUser.id && (
                            <button
                              type="button"
                              onClick={() => handleToggleActive(u)}
                              className={`rounded-md border px-2.5 py-1 text-xs font-medium ${
                                u.isActive
                                  ? 'border-rose-200 text-rose-700 hover:bg-rose-50'
                                  : 'border-emerald-200 text-emerald-700 hover:bg-emerald-50'
                              }`}
                            >
                              {u.isActive ? 'Deactivate' : 'Activate'}
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-3">
                <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-slate-100 text-slate-700 shrink-0">
                  <Lock className="h-4 w-4" />
                </div>
                <div>
                  <h3 className="font-display text-sm font-semibold text-slate-900">
                    Server Admin Passcode (Admin-Only)
                  </h3>
                  <p className="text-xs text-slate-500">
                    Used for Admin Setup bootstrap and Administrator account recovery.{' '}
                    {dbPasscodeSet
                      ? `Custom database passcode active${passcodeUpdatedAt ? ` (updated ${new Date(passcodeUpdatedAt).toLocaleString()})` : ''}.`
                      : envPasscodeActive
                        ? 'Environment fallback passcode active.'
                        : 'No Server Admin Passcode currently configured.'}
                  </p>
                </div>
              </div>
            </div>

            <form
              onSubmit={handleSaveServerAdminPasscode}
              className="flex flex-col gap-3 sm:flex-row sm:items-center"
            >
              <div className="relative flex-1 max-w-sm">
                <input
                  type={showServerPasscode ? 'text' : 'password'}
                  required
                  minLength={8}
                  value={newServerPasscode}
                  onChange={(e) => setNewServerPasscode(e.target.value)}
                  placeholder="Enter new Server Admin Passcode (min 8 chars)"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 pr-9 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowServerPasscode((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600"
                >
                  {showServerPasscode ? (
                    <EyeOff className="h-4 w-4" />
                  ) : (
                    <Eye className="h-4 w-4" />
                  )}
                </button>
              </div>
              <button
                type="submit"
                disabled={savingAction}
                className="rounded-lg bg-[#0B1528] px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
              >
                Rotate Server Admin Passcode
              </button>
            </form>
          </div>
        </div>
      )}

      {tab === 'queries' && overview && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <p className="text-xs text-slate-500">
              Latest 40 system-wide analytical evaluations (sensitive DP outputs remain private).
            </p>
            <button
              type="button"
              onClick={onOpenFullHistory}
              className="text-xs font-medium text-blue-600 hover:text-blue-700"
            >
              Open Full Query History →
            </button>
          </div>

          <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-medium uppercase tracking-wider text-slate-500">
                  <tr>
                    <th className="px-4 py-3">ID · Operation</th>
                    <th className="px-4 py-3">Analyst</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Risk · Sim</th>
                    <th className="px-4 py-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {overview.recentActivity.map((act) => (
                    <tr key={act.id} className="hover:bg-slate-50/70">
                      <td className="px-4 py-3">
                        <p className="font-mono text-slate-900">
                          #{act.id} · {act.operationType}({act.targetAttribute})
                        </p>
                        <p className="text-[11px] text-slate-500">
                          {new Date(act.createdAt).toLocaleString()}
                        </p>
                      </td>
                      <td className="px-4 py-3 text-slate-700">{act.userEmail}</td>
                      <td className="px-4 py-3">
                        <span
                          className={`font-medium ${
                            act.status === 'Allowed' ? 'text-emerald-700' : 'text-rose-700'
                          }`}
                        >
                          {act.status}
                        </span>
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums text-slate-700">
                        {act.riskScore} ({act.riskLevel}) · {Math.round(act.similarityScore * 100)}%
                      </td>
                      <td className="px-4 py-3 text-right">
                        <button
                          type="button"
                          onClick={() => handleDeleteQuery(act.id)}
                          className="inline-flex items-center gap-1 rounded-md border border-rose-200 px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          Delete
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {tab === 'audit' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
            <div>
              <p className="text-xs font-semibold text-slate-900">
                Hash Chain Verification:{' '}
                <span className={verification?.valid ? 'text-emerald-700' : 'text-rose-700'}>
                  {verification?.valid
                    ? `Verified (${verification.verifiedRecords}/${verification.totalRecords} records)`
                    : verification?.failureReason || 'Tampering detected'}
                </span>
              </p>
              <p className="text-[11px] text-slate-500">
                AES-256-GCM encrypted metadata envelopes linked with sequential SHA-256 digests.
              </p>
            </div>
            <button
              type="button"
              onClick={handleVerifyAuditChain}
              className="rounded-lg bg-[#2563EB] px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700"
            >
              Verify Hash Chain
            </button>
          </div>

          <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-medium uppercase tracking-wider text-slate-500">
                  <tr>
                    <th className="px-4 py-3">ID · Action</th>
                    <th className="px-4 py-3">Actor</th>
                    <th className="px-4 py-3">Envelope & Digest</th>
                    <th className="px-4 py-3">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {auditLogs.map((log) => (
                    <tr key={log.id} className="hover:bg-slate-50/70">
                      <td className="px-4 py-3">
                        <p className="font-mono font-medium text-slate-900">
                          #{log.id} · {log.action}
                        </p>
                      </td>
                      <td className="px-4 py-3 text-slate-700">{log.userEmail || 'system'}</td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-500">
                        <div>{log.encryptedEnvelopePreview}</div>
                        <div>sha256:{log.currentHash.slice(0, 16)}…</div>
                      </td>
                      <td className="px-4 py-3 text-slate-500 whitespace-nowrap">
                        {new Date(log.timestamp).toLocaleString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {passcodeModalUser && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4">
          <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 shadow-xl space-y-4">
            <div className="flex items-start justify-between">
              <div>
                <h3 className="font-display text-base font-semibold text-slate-900">
                  Set User Passcode
                </h3>
                <p className="text-xs text-slate-500">
                  {passcodeModalUser.name} ({passcodeModalUser.email})
                </p>
              </div>
              <button
                type="button"
                onClick={() => setPasscodeModalUser(null)}
                className="rounded-md p-1 text-slate-400 hover:bg-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleSetUserPasscode} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  New Account Passcode
                </label>
                <div className="relative">
                  <input
                    type={showTargetPasscode ? 'text' : 'password'}
                    required
                    value={targetUserPasscode}
                    onChange={(e) => setTargetUserPasscode(e.target.value)}
                    placeholder="Minimum 8 chars (A-Z, a-z, 0-9)"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 pr-9 text-sm text-slate-900 focus:border-blue-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowTargetPasscode((v) => !v)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600"
                  >
                    {showTargetPasscode ? (
                      <EyeOff className="h-4 w-4" />
                    ) : (
                      <Eye className="h-4 w-4" />
                    )}
                  </button>
                </div>
              </div>

              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setPasscodeModalUser(null)}
                  className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={savingAction}
                  className="rounded-lg bg-[#2563EB] px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-60"
                >
                  {savingAction ? 'Updating...' : 'Save Passcode'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
