import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckSquare,
  ChevronLeft,
  ChevronRight,
  Eye,
  Lock,
  Search,
  Square,
  Trash2,
  X,
} from 'lucide-react';
import { apiFetch, formatDpValue, toBase64Utf8 } from '../api/client.ts';
import type {
  AuthUser,
  QueryHistoryItem,
  QueryHistoryResponse,
} from '../types/leaklock.ts';

interface QueryHistoryProps {
  user: AuthUser;
  initialUserId?: number | null;
  onDataChanged: () => void;
}

const DEFAULT_BRANCHES = [
  'Headquarters',
  'North Branch',
  'South Branch',
  'East Branch',
  'West Branch',
];

export function QueryHistory({ user, initialUserId = null, onDataChanged }: QueryHistoryProps) {
  const isAdmin = user.role === 'Admin';
  const [scope, setScope] = useState<'mine' | 'all'>(isAdmin ? 'all' : 'mine');
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [riskFilter, setRiskFilter] = useState('ALL');
  const [branchFilter, setBranchFilter] = useState('ALL');
  const [userFilter, setUserFilter] = useState<string>(
    initialUserId ? String(initialUserId) : 'ALL'
  );
  const [page, setPage] = useState(1);

  const [data, setData] = useState<QueryHistoryResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [selectedIds, setSelectedIds] = useState<number[]>([]);
  const [detailItem, setDetailItem] = useState<QueryHistoryItem | null>(null);
  const [detailSims, setDetailSims] = useState<Array<Record<string, unknown>>>([]);
  const [confirmDeleteIds, setConfirmDeleteIds] = useState<number[] | null>(null);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    if (initialUserId) {
      setScope('all');
      setUserFilter(String(initialUserId));
      setPage(1);
    } else {
      setUserFilter('ALL');
    }
  }, [initialUserId]);

  const fetchHistory = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({
        status: statusFilter,
        risk: riskFilter,
        page: String(page),
        pageSize: '10',
      });
      if (search.trim()) {
        params.set('encodedSearch', toBase64Utf8(search.trim()));
      }
      if (scope === 'all' && isAdmin && branchFilter !== 'ALL') {
        params.set('branch', branchFilter);
      }
      if (scope === 'all' && isAdmin && userFilter !== 'ALL') {
        params.set('userId', userFilter);
      }
      const endpoint =
        scope === 'all' && isAdmin
          ? `/api/admin/queries/history?${params.toString()}`
          : `/api/queries/history?${params.toString()}`;
      const res = await apiFetch<QueryHistoryResponse>(endpoint);
      setData(res);
      setSelectedIds([]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load query history.');
    } finally {
      setLoading(false);
    }
  }, [branchFilter, isAdmin, page, riskFilter, scope, search, statusFilter, userFilter]);

  useEffect(() => {
    void fetchHistory();
  }, [fetchHistory]);

  async function openDetail(id: number) {
    try {
      const endpoint =
        scope === 'all' && isAdmin
          ? `/api/admin/queries/${id}${userFilter !== 'ALL' ? '?includeUserResults=1' : ''}`
          : `/api/queries/${id}`;
      const res = await apiFetch<{
        query: QueryHistoryItem;
        similarities: Array<Record<string, unknown>>;
      }>(endpoint);
      setDetailItem(res.query);
      setDetailSims(res.similarities || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load query details.');
    }
  }

  async function executeConfirmedDelete() {
    if (!confirmDeleteIds || confirmDeleteIds.length === 0) return;
    setDeleting(true);
    setError(null);
    try {
      if (confirmDeleteIds.length === 1) {
        await apiFetch(`/api/admin/queries/${confirmDeleteIds[0]}/delete`, {
          method: 'POST',
          body: JSON.stringify({}),
        });
      } else {
        await apiFetch('/api/admin/queries/delete-batch', {
          method: 'POST',
          body: JSON.stringify({ ids: confirmDeleteIds }),
        });
      }
      if (detailItem && confirmDeleteIds.includes(detailItem.id)) {
        setDetailItem(null);
      }
      setConfirmDeleteIds(null);
      await fetchHistory();
      onDataChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete query history record(s).');
    } finally {
      setDeleting(false);
    }
  }

  function toggleId(id: number) {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  }

  const items = data?.items ?? [];
  const branchOptions = data?.branches && data.branches.length > 0 ? data.branches : DEFAULT_BRANCHES;
  const allSelected = items.length > 0 && items.every((it) => selectedIds.includes(it.id));

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
        <div className="flex flex-wrap items-center gap-3 flex-1">
          {isAdmin && (
            <div className="flex rounded-lg border border-slate-200 bg-slate-50 p-0.5 text-xs font-medium">
              <button
                type="button"
                onClick={() => {
                  setScope('mine');
                  setPage(1);
                }}
                className={`rounded-md px-3 py-1.5 transition-colors ${
                  scope === 'mine' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600'
                }`}
              >
                My Queries
              </button>
              <button
                type="button"
                onClick={() => {
                  setScope('all');
                  setPage(1);
                }}
                className={`rounded-md px-3 py-1.5 transition-colors ${
                  scope === 'all' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600'
                }`}
              >
                All Users (Admin)
              </button>
            </div>
          )}

          <div className="relative flex-1 min-w-[200px] max-w-xs">
            <Search className="absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Filter attribute or SQL..."
              className="w-full rounded-lg border border-slate-300 py-1.5 pl-8 pr-3 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
            />
          </div>

          <select
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value);
              setPage(1);
            }}
            className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-700"
          >
            <option value="ALL">All Statuses</option>
            <option value="Allowed">Allowed</option>
            <option value="Blocked">Blocked</option>
          </select>

          <select
            value={riskFilter}
            onChange={(e) => {
              setRiskFilter(e.target.value);
              setPage(1);
            }}
            className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-700"
          >
            <option value="ALL">All Risk Levels</option>
            <option value="Low">Low</option>
            <option value="Medium">Medium</option>
            <option value="High">High</option>
            <option value="Critical">Critical</option>
          </select>

          {isAdmin && scope === 'all' && (
            <>
              <select
                value={branchFilter}
                onChange={(e) => {
                  setBranchFilter(e.target.value);
                  setPage(1);
                }}
                aria-label="Filter by branch"
                className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-700"
              >
                <option value="ALL">All Branches</option>
                {branchOptions.map((b) => (
                  <option key={b} value={b}>
                    {b}
                  </option>
                ))}
              </select>

              <select
                value={userFilter}
                onChange={(e) => {
                  setUserFilter(e.target.value);
                  setPage(1);
                }}
                aria-label="Filter by user"
                className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-700 max-w-[220px]"
              >
                <option value="ALL">All Users</option>
                {(data?.users || []).map((u) => (
                  <option key={u.id} value={String(u.id)}>
                    {u.fullName} ({u.email})
                  </option>
                ))}
              </select>
            </>
          )}
        </div>

        {isAdmin && scope === 'all' && selectedIds.length > 0 && (
          <button
            type="button"
            onClick={() => setConfirmDeleteIds(selectedIds)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-rose-700"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Delete Selected ({selectedIds.length})
          </button>
        )}
      </div>

      {error && (
        <div className="flex items-start gap-2 rounded-xl border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800">
          <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-medium uppercase tracking-wider text-slate-500">
              <tr>
                {isAdmin && scope === 'all' && (
                  <th className="px-4 py-3 w-10">
                    <button
                      type="button"
                      onClick={() =>
                        setSelectedIds(allSelected ? [] : items.map((it) => it.id))
                      }
                      aria-label="Toggle select all"
                      className="text-slate-500 hover:text-slate-900"
                    >
                      {allSelected ? (
                        <CheckSquare className="h-4 w-4 text-blue-600" />
                      ) : (
                        <Square className="h-4 w-4" />
                      )}
                    </button>
                  </th>
                )}
                <th className="px-4 py-3">Query</th>
                {scope === 'all' && <th className="px-4 py-3">Analyst</th>}
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Risk · Sim</th>
                <th className="px-4 py-3">DP Output</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {loading ? (
                <tr>
                  <td colSpan={scope === 'all' ? 7 : 6} className="px-4 py-10 text-center text-slate-500">
                    Loading query history...
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={scope === 'all' ? 7 : 6} className="px-4 py-10 text-center text-slate-500">
                    No matching query records found.
                  </td>
                </tr>
              ) : (
                items.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-50/70">
                    {isAdmin && scope === 'all' && (
                      <td className="px-4 py-3">
                        <button
                          type="button"
                          onClick={() => toggleId(item.id)}
                          aria-label={`Select query #${item.id}`}
                          className="text-slate-500 hover:text-slate-900"
                        >
                          {selectedIds.includes(item.id) ? (
                            <CheckSquare className="h-4 w-4 text-blue-600" />
                          ) : (
                            <Square className="h-4 w-4" />
                          )}
                        </button>
                      </td>
                    )}
                    <td className="px-4 py-3 max-w-md">
                      <p className="truncate font-mono text-xs text-slate-900">{item.queryText}</p>
                      <p className="mt-0.5 text-[11px] text-slate-500">
                        #{item.id} · {item.operationType}({item.targetAttribute}) ·{' '}
                        {new Date(item.createdAt).toLocaleString()}
                      </p>
                    </td>
                    {scope === 'all' && (
                      <td className="px-4 py-3 text-slate-700">
                        <p className="font-medium">{item.userName}</p>
                        <p className="text-[11px] text-slate-500">
                          {item.userEmail} · {item.userBranch || 'Headquarters'}
                        </p>
                      </td>
                    )}
                    <td className="px-4 py-3">
                      <span
                        className={`font-medium ${
                          item.status === 'Allowed' ? 'text-emerald-700' : 'text-rose-700'
                        }`}
                      >
                        {item.status}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono tabular-nums text-slate-700">
                      {item.riskScore} ({item.riskLevel}) · {Math.round(item.similarityScore * 100)}%
                    </td>
                    <td className="px-4 py-3 font-mono tabular-nums">
                      {item.sensitiveResultRedacted ? (
                        <span className="inline-flex items-center gap-1 text-slate-500 font-sans">
                          <Lock className="h-3 w-3" /> Redacted
                        </span>
                      ) : item.dpResult ? (
                        <span className="font-semibold text-slate-900">
                          {formatDpValue(item.dpResult.noisyValue, item.dpResult.unit)}
                        </span>
                      ) : (
                        <span className="text-slate-400">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => openDetail(item.id)}
                          className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2 py-1 text-slate-700 hover:bg-slate-100"
                        >
                          <Eye className="h-3.5 w-3.5" />
                          Inspect
                        </button>
                        {isAdmin && scope === 'all' && (
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteIds([item.id])}
                            className="inline-flex items-center gap-1 rounded-md border border-rose-200 px-2 py-1 text-rose-700 hover:bg-rose-50"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {data && data.totalPages > 1 && (
          <div className="flex items-center justify-between border-t border-slate-200 px-4 py-3 text-xs text-slate-600">
            <span>
              Page {data.page} of {data.totalPages} ({data.total} total)
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="rounded-md border border-slate-200 p-1 hover:bg-slate-50 disabled:opacity-40"
              >
                <ChevronLeft className="h-4 w-4" />
              </button>
              <button
                type="button"
                disabled={page >= data.totalPages}
                onClick={() => setPage((p) => p + 1)}
                className="rounded-md border border-slate-200 p-1 hover:bg-slate-50 disabled:opacity-40"
              >
                <ChevronRight className="h-4 w-4" />
              </button>
            </div>
          </div>
        )}
      </div>

      {detailItem && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4">
          <div className="w-full max-w-xl rounded-xl border border-slate-200 bg-white p-6 shadow-xl space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="font-display text-base font-semibold text-slate-900">
                  Query #{detailItem.id} Inspection
                </h3>
                <p className="text-xs text-slate-500">
                  {detailItem.status} · Risk {detailItem.riskScore} ({detailItem.riskLevel}) ·{' '}
                  {detailItem.epsilonCost.toFixed(2)} ε
                  {detailItem.userEmail
                    ? ` · ${detailItem.userEmail} (${detailItem.userBranch || 'Headquarters'})`
                    : ''}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setDetailItem(null)}
                className="rounded-md p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <pre className="overflow-x-auto rounded-lg bg-slate-950 p-3 font-mono text-xs text-slate-100">
              {detailItem.queryText}
            </pre>

            {detailItem.sensitiveResultRedacted ? (
              <div className="flex items-start gap-2 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs text-slate-700">
                <Lock className="h-4 w-4 text-slate-500 shrink-0 mt-0.5" />
                <span>
                  Differentially private output for another analyst&apos;s query is redacted in global
                  Administrator review.
                </span>
              </div>
            ) : detailItem.dpResult ? (
              <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 p-3 text-xs">
                <p className="text-emerald-800 font-medium">Differentially Private Output</p>
                <p className="mt-1 font-mono text-lg font-bold text-slate-900 tabular-nums">
                  {formatDpValue(detailItem.dpResult.noisyValue, detailItem.dpResult.unit)}
                </p>
              </div>
            ) : null}

            {detailItem.blockReason && (
              <div className="rounded-lg border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800">
                {detailItem.blockReason}
              </div>
            )}

            {detailSims.length > 0 && (
              <div>
                <p className="text-xs font-semibold text-slate-800 mb-2">
                  Similarity Trace ({detailSims.length})
                </p>
                <div className="space-y-1.5 max-h-40 overflow-y-auto">
                  {detailSims.map((s, idx) => (
                    <div
                      key={idx}
                      className="rounded-lg border border-slate-200 p-2 text-[11px] flex items-center justify-between gap-2"
                    >
                      <span className="truncate font-mono text-slate-700">
                        #{String(s.compared_query_id)}: {String(s.query_text)}
                      </span>
                      <span className="shrink-0 font-mono font-semibold text-slate-900">
                        {Math.round(Number(s.composite_similarity) * 100)}%
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {confirmDeleteIds && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4">
          <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 shadow-xl space-y-4">
            <h3 className="font-display text-base font-semibold text-slate-900">
              Delete {confirmDeleteIds.length} Query Record{confirmDeleteIds.length > 1 ? 's' : ''}?
            </h3>
            <p className="text-xs leading-relaxed text-slate-600">
              This removes the selected records from Query History and redacts stored outputs while
              preserving consumed privacy budgets and SHA-256 audit trail integrity.
            </p>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setConfirmDeleteIds(null)}
                className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={deleting}
                onClick={executeConfirmedDelete}
                className="rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-rose-700 disabled:opacity-60"
              >
                {deleting ? 'Deleting...' : 'Confirm Delete'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
