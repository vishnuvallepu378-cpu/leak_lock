import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Copy,
  Database,
  Download,
  Eye,
  EyeOff,
  History,
  KeyRound,
  Lock,
  Mail,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Users,
  X,
} from 'lucide-react';
import { apiFetch, encodeJsonBody, formatDpValue } from '../api/client.ts';
import type {
  AdminOverviewResponse,
  AdminUserDossierResponse,
  AdminUserSummary,
  AuditChainVerification,
  AuditLogEntry,
  AuthUser,
  BranchPasscodeStatus,
  DatabaseConnectionsResponse,
} from '../types/leaklock.ts';

interface AdminDashboardProps {
  currentUser: AuthUser;
  onBudgetChanged: () => void;
  onOpenFullHistory: (userId?: number) => void;
}

type AdminTab = 'users' | 'queries' | 'audit' | 'database';

const DEFAULT_BRANCHES = [
  'Headquarters',
  'North Branch',
  'South Branch',
  'East Branch',
  'West Branch',
];

function generateUniquePasscodeSample(branch: string): string {
  const prefix = branch.replace(/[^A-Za-z0-9]/g, '').slice(0, 6) || 'Branch';
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789';
  const rand = new Uint8Array(6);
  crypto.getRandomValues(rand);
  const suffix = Array.from(rand, (b) => chars[b % chars.length]).join('');
  return `${prefix}#${suffix}9`;
}

export function AdminDashboard({
  currentUser,
  onBudgetChanged,
  onOpenFullHistory,
}: AdminDashboardProps) {
  const [tab, setTab] = useState<AdminTab>('users');
  const [activityBranchFilter, setActivityBranchFilter] = useState('ALL');
  const [overview, setOverview] = useState<AdminOverviewResponse | null>(null);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [verification, setVerification] = useState<AuditChainVerification | null>(null);
  const [dbData, setDbData] = useState<DatabaseConnectionsResponse | null>(null);

  const [envPasscodeActive, setEnvPasscodeActive] = useState(false);
  const [dbPasscodeSet, setDbPasscodeSet] = useState(false);
  const [passcodeUpdatedAt, setPasscodeUpdatedAt] = useState<string | null>(null);
  const [branchPasscodes, setBranchPasscodes] = useState<BranchPasscodeStatus[]>([]);
  const [selectedPasscodeBranch, setSelectedPasscodeBranch] = useState('Headquarters');
  const [newBranchPasscode, setNewBranchPasscode] = useState('');
  const [showBranchPasscode, setShowBranchPasscode] = useState(false);
  const [newServerPasscode, setNewServerPasscode] = useState('');
  const [showServerPasscode, setShowServerPasscode] = useState(false);

  const [dbName, setDbName] = useState('');
  const [dbEngine, setDbEngine] = useState<'sqlite' | 'sqlite-memory' | 'tcp' | 'website'>('sqlite');
  const [dbTarget, setDbTarget] = useState('./data/branch_vault.db');
  const [dbBranch, setDbBranch] = useState('All Branches');
  const [dbTestMsg, setDbTestMsg] = useState<string | null>(null);
  const [testingDb, setTestingDb] = useState(false);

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
  const [issuedResetLink, setIssuedResetLink] = useState<{
    email: string;
    link: string;
  } | null>(null);
  const [dossier, setDossier] = useState<AdminUserDossierResponse | null>(null);
  const [dossierLoading, setDossierLoading] = useState(false);
  const [dossierTab, setDossierTab] = useState<
    'queries' | 'budget' | 'alerts' | 'datasets' | 'audit'
  >('queries');

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [ov, audit, setting, dbRes] = await Promise.all([
        apiFetch<AdminOverviewResponse>('/api/admin/overview'),
        apiFetch<{ logs: AuditLogEntry[]; verification: AuditChainVerification }>(
          '/api/admin/audit-logs'
        ),
        apiFetch<{
          envPasscodeActive: boolean;
          dbPasscodeSet: boolean;
          updatedAt: string | null;
          branchPasscodes?: BranchPasscodeStatus[];
        }>('/api/admin/settings/admin-passcode'),
        apiFetch<DatabaseConnectionsResponse>('/api/admin/database-connections'),
      ]);
      setOverview(ov);
      setAuditLogs(audit.logs || []);
      setVerification(audit.verification || null);
      setEnvPasscodeActive(setting.envPasscodeActive);
      setDbPasscodeSet(setting.dbPasscodeSet);
      setPasscodeUpdatedAt(setting.updatedAt);
      setBranchPasscodes(setting.branchPasscodes || []);
      setDbData(dbRes);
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

  async function handleBranchChange(user: AdminUserSummary, branch: string) {
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`/api/admin/users/${user.id}/branch`, {
        method: 'PATCH',
        body: JSON.stringify({ branch }),
      });
      setNotice(`Assigned ${user.email} to ${branch}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update branch.');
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

  async function handleSendResetEmail(reqId: number) {
    setError(null);
    setNotice(null);
    setIssuedResetLink(null);
    setSavingAction(true);
    try {
      const res = await apiFetch<{
        ok: boolean;
        emailSent: boolean;
        recipientEmail: string;
        resetLink: string;
        message: string;
      }>(`/api/admin/passcode-requests/${reqId}/send-reset-email`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      setNotice(res.message);
      if (!res.emailSent && res.resetLink) {
        setIssuedResetLink({ email: res.recipientEmail, link: res.resetLink });
      }
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to dispatch reset email.');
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
        branchPasscodes?: BranchPasscodeStatus[];
        message: string;
      }>('/api/admin/settings/admin-passcode', {
        method: 'POST',
        body: encodeJsonBody({ newPasscode: newServerPasscode }),
      });
      setEnvPasscodeActive(res.envPasscodeActive);
      setDbPasscodeSet(res.dbPasscodeSet);
      if (res.branchPasscodes) setBranchPasscodes(res.branchPasscodes);
      setNewServerPasscode('');
      setNotice(res.message);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update Server Admin Passcode.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleSaveBranchPasscode(e: React.FormEvent) {
    e.preventDefault();
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{
        branchPasscodes?: BranchPasscodeStatus[];
        message: string;
      }>('/api/admin/settings/admin-passcode', {
        method: 'POST',
        body: encodeJsonBody({
          branch: selectedPasscodeBranch,
          newPasscode: newBranchPasscode,
        }),
      });
      if (res.branchPasscodes) setBranchPasscodes(res.branchPasscodes);
      setNewBranchPasscode('');
      setNotice(res.message);
      await loadAll();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Unable to update branch Server Admin Passcode.'
      );
    } finally {
      setSavingAction(false);
    }
  }

  async function handleTestDbForm() {
    setTestingDb(true);
    setError(null);
    setDbTestMsg(null);
    try {
      const res = await apiFetch<{ message: string }>('/api/admin/database-connections/test', {
        method: 'POST',
        body: JSON.stringify({
          engine: dbEngine,
          connectionTarget: dbEngine === 'sqlite-memory' ? ':memory:' : dbTarget,
        }),
      });
      setDbTestMsg(res.message);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Database connection test failed.');
    } finally {
      setTestingDb(false);
    }
  }

  async function handleSaveDbConnection(e: React.FormEvent) {
    e.preventDefault();
    setSavingAction(true);
    setError(null);
    setNotice(null);
    setDbTestMsg(null);
    try {
      const res = await apiFetch<{ message: string; test?: { message?: string } }>(
        '/api/admin/database-connections',
        {
          method: 'POST',
          body: JSON.stringify({
            name: dbName,
            engine: dbEngine,
            connectionTarget: dbEngine === 'sqlite-memory' ? ':memory:' : dbTarget,
            branch: dbBranch,
          }),
        }
      );
      setDbName('');
      setNotice(res.message);
      if (res.test?.message) setDbTestMsg(res.test.message);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save database connection.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleTestSavedDb(id: number) {
    setError(null);
    setNotice(null);
    setDbTestMsg(null);
    try {
      const res = await apiFetch<{ message: string }>('/api/admin/database-connections/test', {
        method: 'POST',
        body: JSON.stringify({ id }),
      });
      setDbTestMsg(res.message);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Connection test failed.');
    }
  }

  async function handleActivateDb(id: number) {
    setSavingAction(true);
    setError(null);
    setNotice(null);
    setDbTestMsg(null);
    try {
      const res = await apiFetch<{ message: string }>(
        `/api/admin/database-connections/${id}/activate`,
        {
          method: 'POST',
          body: JSON.stringify({}),
        }
      );
      setNotice(res.message);
      await loadAll();
      onBudgetChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to switch database connection.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleDeleteDb(id: number) {
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`/api/admin/database-connections/${id}`, {
        method: 'DELETE',
      });
      setNotice('Database connection profile removed.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete database connection.');
    }
  }

  async function handleLoadWebsiteIntoAnalysis(conn: { name: string; connectionTarget: string }) {
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{ message: string }>('/api/datasets/connect', {
        method: 'POST',
        body: JSON.stringify({
          name: conn.name,
          sourceType: 'website',
          url: conn.connectionTarget,
        }),
      });
      setNotice(res.message);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Unable to load website dataset into Query Analysis.'
      );
    } finally {
      setSavingAction(false);
    }
  }

  async function handleInspectUser(userId: number) {
    setError(null);
    setDossierLoading(true);
    setDossierTab('queries');
    try {
      const res = await apiFetch<AdminUserDossierResponse>(`/api/admin/users/${userId}`);
      setDossier(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load user data and history.');
    } finally {
      setDossierLoading(false);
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
      if (dossier) {
        const refreshed = await apiFetch<AdminUserDossierResponse>(
          `/api/admin/users/${dossier.user.id}`
        );
        setDossier(refreshed);
      }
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
  const branchOptions =
    overview?.branches && overview.branches.length > 0 ? overview.branches : DEFAULT_BRANCHES;
  const filteredActivity = (overview?.recentActivity ?? []).filter(
    (act) => activityBranchFilter === 'ALL' || (act.userBranch || 'Headquarters') === activityBranchFilter
  );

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
          <button
            type="button"
            onClick={() => setTab('database')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ${
              tab === 'database'
                ? 'bg-[#0B1528] text-white'
                : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
            }`}
          >
            <Database className="h-3.5 w-3.5" />
            Database Connection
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
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="font-display text-sm font-semibold text-slate-900">
                  Pending Passcode Reset Requests ({pendingReqs.length})
                </h3>
                <span className="text-[11px] text-slate-600">
                  {overview.smtpStatus?.configured
                    ? `SMTP Active (${overview.smtpStatus.host})`
                    : 'SMTP not configured — manual mail link available'}
                </span>
              </div>
              {issuedResetLink && (
                <div className="rounded-lg border border-blue-200 bg-white p-3 text-xs space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-900">
                      One-time reset link for {issuedResetLink.email} (valid 30 min)
                    </span>
                    <button
                      type="button"
                      onClick={() => setIssuedResetLink(null)}
                      className="text-slate-400 hover:text-slate-700"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  </div>
                  <p className="font-mono text-[11px] text-slate-600 break-all">
                    {issuedResetLink.link}
                  </p>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        void navigator.clipboard?.writeText(issuedResetLink.link);
                        setNotice(`Copied reset link for ${issuedResetLink.email}.`);
                      }}
                      className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-100"
                    >
                      <Copy className="h-3 w-3" />
                      Copy Reset Link
                    </button>
                    <a
                      href={`mailto:${encodeURIComponent(issuedResetLink.email)}?subject=${encodeURIComponent('Leak Lock — Password Reset Link')}&body=${encodeURIComponent(`Hello,\n\nUse this one-time link to reset your Leak Lock account passcode (valid for 30 minutes):\n\n${issuedResetLink.link}\n`)}`}
                      className="inline-flex items-center gap-1 rounded-md bg-[#2563EB] px-2.5 py-1 font-medium text-white hover:bg-blue-700"
                    >
                      <Mail className="h-3 w-3" />
                      Open in Mail App
                    </a>
                  </div>
                </div>
              )}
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
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        disabled={savingAction}
                        onClick={() => void handleSendResetEmail(req.id)}
                        className="inline-flex items-center gap-1 rounded-lg border border-blue-200 bg-white px-3 py-1.5 text-xs font-medium text-blue-700 hover:bg-blue-50 disabled:opacity-60"
                      >
                        <Mail className="h-3.5 w-3.5" />
                        Send Reset Email
                      </button>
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
                    <th className="px-4 py-3">Branch</th>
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
                          value={u.branch || 'Headquarters'}
                          onChange={(e) => handleBranchChange(u, e.target.value)}
                          aria-label={`Branch for ${u.email}`}
                          className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-800"
                        >
                          {branchOptions.map((b) => (
                            <option key={b} value={b}>
                              {b}
                            </option>
                          ))}
                        </select>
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
                            onClick={() => handleInspectUser(u.id)}
                            className="inline-flex items-center gap-1 rounded-md border border-blue-200 bg-blue-50 px-2.5 py-1 text-xs font-medium text-blue-700 hover:bg-blue-100"
                          >
                            <Eye className="h-3 w-3" />
                            Data &amp; History
                          </button>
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

          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-5">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-3">
                <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-slate-100 text-slate-700 shrink-0">
                  <Lock className="h-4 w-4" />
                </div>
                <div>
                  <h3 className="font-display text-sm font-semibold text-slate-900">
                    Unique Server Admin Passcode per Branch
                  </h3>
                  <p className="text-xs text-slate-500">
                    Every branch has its own unique Server Admin Passcode for branch Admin Setup and account passcode recovery. Two branches cannot share the same passcode.
                  </p>
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
              {(branchPasscodes.length > 0
                ? branchPasscodes
                : branchOptions.map((b) => ({ branch: b, configured: false, updatedAt: null }))
              ).map((bp) => (
                <div
                  key={bp.branch}
                  onClick={() => setSelectedPasscodeBranch(bp.branch)}
                  className={`cursor-pointer rounded-lg border p-3 text-xs transition-colors ${
                    selectedPasscodeBranch === bp.branch
                      ? 'border-blue-500 bg-blue-50/50'
                      : 'border-slate-200 bg-slate-50/70 hover:bg-slate-100/70'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-900 truncate">{bp.branch}</span>
                    <span
                      className={`font-medium ${
                        bp.configured ? 'text-emerald-700' : 'text-amber-700'
                      }`}
                    >
                      {bp.configured ? 'Unique Set' : 'Fallback'}
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] text-slate-500">
                    {bp.updatedAt
                      ? `Updated ${new Date(bp.updatedAt).toLocaleString()}`
                      : 'Click to assign a unique passcode'}
                  </p>
                </div>
              ))}
            </div>

            <form
              onSubmit={handleSaveBranchPasscode}
              className="flex flex-col gap-3 rounded-lg border border-slate-200 bg-slate-50/70 p-4 sm:flex-row sm:items-center"
            >
              <select
                value={selectedPasscodeBranch}
                onChange={(e) => setSelectedPasscodeBranch(e.target.value)}
                aria-label="Select branch for Server Admin Passcode"
                className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
              >
                {branchOptions.map((b) => (
                  <option key={b} value={b}>
                    {b}
                  </option>
                ))}
              </select>

              <div className="relative flex-1 max-w-sm">
                <input
                  type={showBranchPasscode ? 'text' : 'password'}
                  required
                  minLength={8}
                  value={newBranchPasscode}
                  onChange={(e) => setNewBranchPasscode(e.target.value)}
                  placeholder={`Unique passcode for ${selectedPasscodeBranch} (min 8 chars)`}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 pr-9 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowBranchPasscode((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600"
                >
                  {showBranchPasscode ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>

              <button
                type="button"
                onClick={() => {
                  setNewBranchPasscode(generateUniquePasscodeSample(selectedPasscodeBranch));
                  setShowBranchPasscode(true);
                }}
                className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                Generate Unique
              </button>

              <button
                type="submit"
                disabled={savingAction}
                className="rounded-lg bg-[#2563EB] px-4 py-2 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-60"
              >
                Save Branch Passcode
              </button>
            </form>

            <div className="border-t border-slate-200 pt-4 space-y-3">
              <div>
                <h4 className="text-xs font-semibold text-slate-900">
                  Global Fallback Server Admin Passcode
                </h4>
                <p className="text-[11px] text-slate-500">
                  Used only for branches that do not yet have a custom branch passcode.{' '}
                  {dbPasscodeSet
                    ? `Custom global fallback active${passcodeUpdatedAt ? ` (updated ${new Date(passcodeUpdatedAt).toLocaleString()})` : ''}.`
                    : envPasscodeActive
                      ? 'Environment fallback passcode active.'
                      : 'No global fallback passcode currently configured.'}
                </p>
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
                    placeholder="Enter global fallback passcode (min 8 chars)"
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
                  Rotate Global Fallback Passcode
                </button>
              </form>
            </div>
          </div>
        </div>
      )}

      {tab === 'queries' && overview && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-xs text-slate-500">
              Latest 40 system-wide analytical evaluations across all branches (sensitive DP outputs remain private).
            </p>
            <div className="flex items-center gap-3">
              <select
                value={activityBranchFilter}
                onChange={(e) => setActivityBranchFilter(e.target.value)}
                aria-label="Filter recent activity by branch"
                className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-700"
              >
                <option value="ALL">All Branches</option>
                {branchOptions.map((b) => (
                  <option key={b} value={b}>
                    {b}
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={() => onOpenFullHistory()}
                className="text-xs font-medium text-blue-600 hover:text-blue-700"
              >
                Open Full Query History →
              </button>
            </div>
          </div>

          <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-medium uppercase tracking-wider text-slate-500">
                  <tr>
                    <th className="px-4 py-3">ID · Operation</th>
                    <th className="px-4 py-3">Analyst · Branch</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Risk · Sim</th>
                    <th className="px-4 py-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {filteredActivity.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                        No query evaluations recorded for the selected branch.
                      </td>
                    </tr>
                  ) : (
                    filteredActivity.map((act) => (
                      <tr key={act.id} className="hover:bg-slate-50/70">
                        <td className="px-4 py-3">
                          <p className="font-mono text-slate-900">
                            #{act.id} · {act.operationType}({act.targetAttribute})
                          </p>
                          <p className="text-[11px] text-slate-500">
                            {new Date(act.createdAt).toLocaleString()}
                          </p>
                        </td>
                        <td className="px-4 py-3 text-slate-700">
                          <p>{act.userEmail}</p>
                          <p className="text-[11px] text-slate-500">
                            {act.userBranch || 'Headquarters'}
                          </p>
                        </td>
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
                    ))
                  )}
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

      {tab === 'database' && dbData && (
        <div className="space-y-6">
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-start gap-3">
                <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-blue-50 text-blue-600 shrink-0">
                  <Database className="h-4 w-4" />
                </div>
                <div>
                  <h3 className="font-display text-sm font-semibold text-slate-900">
                    Active Python Database Connection
                  </h3>
                  <p className="text-xs text-slate-500">
                    SQLite {dbData.active.sqliteVersion} ({dbData.active.journalMode} mode) · Target:{' '}
                    <span className="font-mono text-slate-800">{dbData.active.target}</span>
                  </p>
                </div>
              </div>
              <button
                type="button"
                disabled={testingDb}
                onClick={async () => {
                  const activeConn = dbData.connections.find((c) => c.isActive);
                  if (activeConn) {
                    await handleTestSavedDb(activeConn.id);
                  } else {
                    setDbEngine(
                      dbData.active.engine === 'sqlite-memory' ? 'sqlite-memory' : 'sqlite'
                    );
                    setDbTarget(dbData.active.target);
                    await handleTestDbForm();
                  }
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${testingDb ? 'animate-spin' : ''}`} />
                Test Active Connection
              </button>
            </div>

            {dbTestMsg && (
              <div className="rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-xs font-mono text-emerald-900">
                {dbTestMsg}
              </div>
            )}

            <div className="grid grid-cols-2 gap-3 sm:grid-cols-5 text-xs">
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
                <span className="text-slate-500">Tables</span>
                <p className="mt-1 font-mono font-semibold text-slate-900">
                  {dbData.active.tableCount}
                </p>
              </div>
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
                <span className="text-slate-500">Users</span>
                <p className="mt-1 font-mono font-semibold text-slate-900">
                  {dbData.active.counts.users}
                </p>
              </div>
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
                <span className="text-slate-500">Queries</span>
                <p className="mt-1 font-mono font-semibold text-slate-900">
                  {dbData.active.counts.queries}
                </p>
              </div>
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
                <span className="text-slate-500">Employees Rows</span>
                <p className="mt-1 font-mono font-semibold text-slate-900">
                  {dbData.active.counts.employees}
                </p>
              </div>
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
                <span className="text-slate-500">Storage Size</span>
                <p className="mt-1 font-mono font-semibold text-slate-900">
                  {(dbData.active.fileSizeBytes / 1024).toFixed(1)} KB
                </p>
              </div>
            </div>
          </div>

          <form
            onSubmit={handleSaveDbConnection}
            className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-4"
          >
            <div>
              <h3 className="font-display text-sm font-semibold text-slate-900">
                Configure New Database or Website Connection
              </h3>
              <p className="text-xs text-slate-500">
                Add a SQLite branch vault file, in-memory database, remote TCP host, or external website dataset URL for DP analysis.
              </p>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Connection Name
                </label>
                <input
                  type="text"
                  required
                  minLength={2}
                  maxLength={80}
                  value={dbName}
                  onChange={(e) => setDbName(e.target.value)}
                  placeholder="North Branch Vault"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Database Engine
                </label>
                <select
                  value={dbEngine}
                  onChange={(e) => {
                    const next = e.target.value as 'sqlite' | 'sqlite-memory' | 'tcp' | 'website';
                    setDbEngine(next);
                    if (next === 'sqlite-memory') {
                      setDbTarget(':memory:');
                    } else if (next === 'sqlite' && (dbTarget === ':memory:' || dbTarget.startsWith('http'))) {
                      setDbTarget('./data/branch_vault.db');
                    } else if (next === 'tcp' && (dbTarget === ':memory:' || dbTarget.endsWith('.db') || dbTarget.startsWith('http'))) {
                      setDbTarget('127.0.0.1:5432');
                    } else if (next === 'website' && !dbTarget.startsWith('http')) {
                      setDbTarget('https://example.org/dataset.json');
                    }
                  }}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
                >
                  <option value="sqlite">Local SQLite File (.db)</option>
                  <option value="sqlite-memory">In-Memory SQLite</option>
                  <option value="tcp">Remote DB Host (TCP Probe)</option>
                  <option value="website">External Website / Data Feed (URL)</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Branch Scope
                </label>
                <select
                  value={dbBranch}
                  onChange={(e) => setDbBranch(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
                >
                  <option value="All Branches">All Branches</option>
                  {branchOptions.map((b) => (
                    <option key={b} value={b}>
                      {b}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  {dbEngine === 'tcp'
                    ? 'Host : Port or URI'
                    : dbEngine === 'website'
                      ? 'Website Data URL (JSON / CSV / HTML)'
                      : 'File Path / Target'}
                </label>
                <input
                  type="text"
                  required
                  disabled={dbEngine === 'sqlite-memory'}
                  value={dbEngine === 'sqlite-memory' ? ':memory:' : dbTarget}
                  onChange={(e) => setDbTarget(e.target.value)}
                  placeholder={
                    dbEngine === 'tcp'
                      ? 'db.internal:5432'
                      : dbEngine === 'website'
                        ? 'https://example.org/dataset.json'
                        : './data/north_branch.db'
                  }
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-500 focus:outline-none disabled:bg-slate-50"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                disabled={testingDb}
                onClick={handleTestDbForm}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${testingDb ? 'animate-spin' : ''}`} />
                Test Connection
              </button>
              <button
                type="submit"
                disabled={savingAction}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#2563EB] px-4 py-2 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-60"
              >
                <Plus className="h-3.5 w-3.5" />
                Save Connection
              </button>
            </div>
          </form>

          <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-medium uppercase tracking-wider text-slate-500">
                  <tr>
                    <th className="px-4 py-3">Connection Profile</th>
                    <th className="px-4 py-3">Engine · Target</th>
                    <th className="px-4 py-3">Branch</th>
                    <th className="px-4 py-3">Status · Latency</th>
                    <th className="px-4 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {dbData.connections.map((conn) => (
                    <tr key={conn.id} className="hover:bg-slate-50/70">
                      <td className="px-4 py-3 font-medium text-slate-900">{conn.name}</td>
                      <td className="px-4 py-3 font-mono text-slate-700">
                        {conn.engine} · {conn.connectionTarget}
                      </td>
                      <td className="px-4 py-3 text-slate-700">{conn.branch}</td>
                      <td className="px-4 py-3">
                        <span
                          className={`font-medium ${
                            conn.isActive
                              ? 'text-emerald-700'
                              : conn.status === 'Error'
                                ? 'text-rose-700'
                                : 'text-slate-700'
                          }`}
                        >
                          {conn.isActive ? 'Connected (Active)' : conn.status}
                        </span>
                        {conn.lastLatencyMs !== null && (
                          <span className="ml-1.5 font-mono text-[11px] text-slate-500">
                            ({conn.lastLatencyMs} ms)
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => handleTestSavedDb(conn.id)}
                            className="rounded-md border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                          >
                            Test
                          </button>
                          {!conn.isActive && conn.engine !== 'tcp' && conn.engine !== 'website' && (
                            <button
                              type="button"
                              disabled={savingAction}
                              onClick={() => handleActivateDb(conn.id)}
                              className="rounded-md bg-[#0B1528] px-2.5 py-1 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
                            >
                              Connect
                            </button>
                          )}
                          {conn.engine === 'website' && (
                            <button
                              type="button"
                              disabled={savingAction}
                              onClick={() => handleLoadWebsiteIntoAnalysis(conn)}
                              className="rounded-md bg-[#2563EB] px-2.5 py-1 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-60"
                            >
                              Load into Analysis
                            </button>
                          )}
                          {!conn.isActive && (
                            <button
                              type="button"
                              onClick={() => handleDeleteDb(conn.id)}
                              className="rounded-md border border-rose-200 px-2 py-1 text-xs text-rose-700 hover:bg-rose-50"
                              aria-label={`Delete connection ${conn.name}`}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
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

      {(dossier || dossierLoading) && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4">
          <div className="flex max-h-[90vh] w-full max-w-4xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl">
            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 bg-slate-50/80 px-6 py-4">
              {dossier ? (
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="font-display text-base font-semibold text-slate-900">
                      {dossier.user.fullName}
                    </h3>
                    <span className="rounded-md border border-slate-200 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700">
                      {dossier.user.role}
                    </span>
                    <span className="rounded-md border border-slate-200 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700">
                      {dossier.user.branch || 'Headquarters'}
                    </span>
                    <span
                      className={`text-[11px] font-semibold ${
                        dossier.user.isActive ? 'text-emerald-700' : 'text-rose-700'
                      }`}
                    >
                      {dossier.user.isActive ? 'Active' : 'Deactivated'}
                    </span>
                  </div>
                  <p className="mt-0.5 text-xs text-slate-500">
                    {dossier.user.email} · Provider: {dossier.user.authProvider} · Active Sessions:{' '}
                    {dossier.user.activeSessions} · Joined{' '}
                    {new Date(dossier.user.createdAt).toLocaleDateString()}
                  </p>
                </div>
              ) : (
                <div className="text-xs text-slate-500">Loading user data and history...</div>
              )}

              <div className="flex items-center gap-2">
                {dossier && (
                  <button
                    type="button"
                    onClick={() => {
                      const uid = dossier.user.id;
                      setDossier(null);
                      onOpenFullHistory(uid);
                    }}
                    className="rounded-lg border border-blue-200 bg-blue-50 px-3 py-1.5 text-xs font-medium text-blue-700 hover:bg-blue-100"
                  >
                    Open in Query History →
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setDossier(null)}
                  className="rounded-md p-1.5 text-slate-400 hover:bg-slate-200/70 hover:text-slate-700"
                  aria-label="Close user inspector"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>

            {dossier && (
              <div className="flex-1 overflow-y-auto p-6 space-y-5">
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-5 text-xs">
                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                    <span className="text-slate-500">Total Queries</span>
                    <p className="mt-1 font-mono text-lg font-semibold text-slate-900 tabular-nums">
                      {dossier.kpis.totalQueries}
                    </p>
                  </div>
                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                    <span className="text-slate-500">Allowed · Blocked</span>
                    <p className="mt-1 font-mono text-lg font-semibold text-slate-900 tabular-nums">
                      {dossier.kpis.allowedQueries} · {dossier.kpis.blockedQueries}
                    </p>
                  </div>
                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                    <span className="text-slate-500">Avg / Peak Risk</span>
                    <p className="mt-1 font-mono text-lg font-semibold text-slate-900 tabular-nums">
                      {dossier.kpis.avgRiskScore} / {dossier.kpis.peakRiskScore}
                    </p>
                  </div>
                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                    <span className="text-slate-500">Privacy Budget</span>
                    <p className="mt-1 font-mono text-sm font-semibold text-slate-900 tabular-nums">
                      {dossier.budget.usedEpsilon.toFixed(2)} / {dossier.budget.totalEpsilon.toFixed(1)} ε
                    </p>
                    <p className="text-[11px] text-slate-500">
                      {dossier.budget.remainingEpsilon.toFixed(2)} ε left
                    </p>
                  </div>
                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                    <span className="text-slate-500">Alerts · Datasets</span>
                    <p className="mt-1 font-mono text-lg font-semibold text-slate-900 tabular-nums">
                      {dossier.kpis.totalAlertCount} · {dossier.kpis.datasetCount}
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap gap-2 border-b border-slate-200 pb-2 text-xs">
                  {(
                    [
                      ['queries', `Query History (${dossier.queries.length})`],
                      ['budget', `Budget Ledger (${dossier.budgetTransactions.length})`],
                      ['alerts', `Leakage Alerts (${dossier.alerts.length})`],
                      ['datasets', `Connected Datasets (${dossier.datasets.length})`],
                      ['audit', `Audit Trail (${dossier.auditLogs.length})`],
                    ] as const
                  ).map(([key, label]) => (
                    <button
                      key={key}
                      type="button"
                      onClick={() => setDossierTab(key)}
                      className={`rounded-lg px-3 py-1.5 font-medium transition-colors ${
                        dossierTab === key
                          ? 'bg-[#0B1528] text-white'
                          : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                {dossierTab === 'queries' && (
                  <div className="overflow-x-auto rounded-xl border border-slate-200">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-medium uppercase tracking-wider text-slate-500">
                        <tr>
                          <th className="px-3 py-2.5">Query · Dataset</th>
                          <th className="px-3 py-2.5">Status</th>
                          <th className="px-3 py-2.5">Risk · Sim</th>
                          <th className="px-3 py-2.5">DP Output</th>
                          <th className="px-3 py-2.5 text-right">Action</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {dossier.queries.length === 0 ? (
                          <tr>
                            <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                              No queries recorded for this user.
                            </td>
                          </tr>
                        ) : (
                          dossier.queries.map((q) => (
                            <tr key={q.id} className="hover:bg-slate-50/70">
                              <td className="px-3 py-2.5 max-w-md">
                                <p className="truncate font-mono text-slate-900">{q.queryText}</p>
                                <p className="text-[11px] text-slate-500">
                                  #{q.id} · {q.datasetName} ·{' '}
                                  {new Date(q.createdAt).toLocaleString()}
                                </p>
                                {q.blockReason && (
                                  <p className="mt-0.5 text-[11px] text-rose-700">{q.blockReason}</p>
                                )}
                              </td>
                              <td className="px-3 py-2.5">
                                <span
                                  className={`font-medium ${
                                    q.status === 'Allowed' ? 'text-emerald-700' : 'text-rose-700'
                                  }`}
                                >
                                  {q.status}
                                </span>
                              </td>
                              <td className="px-3 py-2.5 font-mono tabular-nums text-slate-700">
                                {q.riskScore} ({q.riskLevel}) · {Math.round(q.similarityScore * 100)}%
                              </td>
                              <td className="px-3 py-2.5 font-mono tabular-nums">
                                {q.dpResult ? (
                                  <span className="font-semibold text-slate-900">
                                    {formatDpValue(q.dpResult.noisyValue, q.dpResult.unit)}
                                  </span>
                                ) : (
                                  <span className="text-slate-400">—</span>
                                )}
                              </td>
                              <td className="px-3 py-2.5 text-right">
                                <button
                                  type="button"
                                  onClick={() => handleDeleteQuery(q.id)}
                                  className="inline-flex items-center gap-1 rounded-md border border-rose-200 px-2 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-50"
                                >
                                  <Trash2 className="h-3 w-3" />
                                  Delete
                                </button>
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                )}

                {dossierTab === 'budget' && (
                  <div className="overflow-x-auto rounded-xl border border-slate-200">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-medium uppercase tracking-wider text-slate-500">
                        <tr>
                          <th className="px-3 py-2.5">Reason</th>
                          <th className="px-3 py-2.5">Delta</th>
                          <th className="px-3 py-2.5">Used Before → After</th>
                          <th className="px-3 py-2.5">Timestamp</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {dossier.budgetTransactions.length === 0 ? (
                          <tr>
                            <td colSpan={4} className="px-4 py-8 text-center text-slate-500">
                              No privacy budget transactions recorded.
                            </td>
                          </tr>
                        ) : (
                          dossier.budgetTransactions.map((tx) => (
                            <tr key={tx.id}>
                              <td className="px-3 py-2.5">
                                <p className="font-medium text-slate-900">{tx.reason}</p>
                                {tx.queryText && (
                                  <p className="truncate font-mono text-[11px] text-slate-500 max-w-md">
                                    {tx.queryText}
                                  </p>
                                )}
                              </td>
                              <td className="px-3 py-2.5 font-mono text-rose-700 tabular-nums">
                                +{tx.epsilonDelta.toFixed(2)} ε
                              </td>
                              <td className="px-3 py-2.5 font-mono text-slate-700 tabular-nums">
                                {tx.balanceBefore.toFixed(2)} → {tx.balanceAfter.toFixed(2)} ε
                              </td>
                              <td className="px-3 py-2.5 text-slate-500">
                                {new Date(tx.createdAt).toLocaleString()}
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                )}

                {dossierTab === 'alerts' && (
                  <div className="space-y-2.5">
                    {dossier.alerts.length === 0 ? (
                      <div className="rounded-xl border border-slate-200 p-8 text-center text-xs text-slate-500">
                        No leakage alerts triggered by this user.
                      </div>
                    ) : (
                      dossier.alerts.map((al) => (
                        <div key={al.id} className="rounded-xl border border-slate-200 p-3.5 text-xs">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-semibold text-slate-900">
                              {al.alertType} · {al.severity}
                            </span>
                            <span className="text-[11px] text-slate-500">
                              {new Date(al.createdAt).toLocaleString()}
                            </span>
                          </div>
                          <p className="mt-1 text-slate-700">{al.description}</p>
                          <p className="mt-1 text-[11px] text-slate-500">
                            Action: {al.recommendedAction}
                          </p>
                        </div>
                      ))
                    )}
                  </div>
                )}

                {dossierTab === 'datasets' && (
                  <div className="space-y-2.5">
                    {dossier.datasets.length === 0 ? (
                      <div className="rounded-xl border border-slate-200 p-8 text-center text-xs text-slate-500">
                        No external websites or custom datasets connected by this user.
                      </div>
                    ) : (
                      dossier.datasets.map((ds) => (
                        <div key={ds.id} className="rounded-xl border border-slate-200 p-3.5 text-xs">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-semibold text-slate-900">
                              {ds.displayName} ({ds.tableName})
                            </span>
                            <span className="font-mono text-[11px] text-slate-600">
                              {ds.format.toUpperCase()} · {ds.rowCount} rows
                            </span>
                          </div>
                          {ds.sourceUrl && (
                            <p className="mt-1 truncate font-mono text-[11px] text-slate-500">
                              {ds.sourceUrl}
                            </p>
                          )}
                        </div>
                      ))
                    )}
                  </div>
                )}

                {dossierTab === 'audit' && (
                  <div className="overflow-x-auto rounded-xl border border-slate-200">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-medium uppercase tracking-wider text-slate-500">
                        <tr>
                          <th className="px-3 py-2.5">Action</th>
                          <th className="px-3 py-2.5">Summary</th>
                          <th className="px-3 py-2.5">Envelope · Hash</th>
                          <th className="px-3 py-2.5">Timestamp</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {dossier.auditLogs.length === 0 ? (
                          <tr>
                            <td colSpan={4} className="px-4 py-8 text-center text-slate-500">
                              No audit events recorded for this user.
                            </td>
                          </tr>
                        ) : (
                          dossier.auditLogs.map((log) => (
                            <tr key={log.id}>
                              <td className="px-3 py-2.5 font-mono font-medium text-slate-900">
                                #{log.id} · {log.action}
                              </td>
                              <td className="px-3 py-2.5 font-mono text-[11px] text-slate-600 max-w-xs truncate">
                                {JSON.stringify(log.summary)}
                              </td>
                              <td className="px-3 py-2.5 font-mono text-[11px] text-slate-500">
                                {log.currentHash.slice(0, 14)}…
                              </td>
                              <td className="px-3 py-2.5 text-slate-500 whitespace-nowrap">
                                {new Date(log.timestamp).toLocaleString()}
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
