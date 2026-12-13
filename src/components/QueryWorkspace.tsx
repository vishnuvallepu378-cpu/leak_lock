import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Database,
  Globe,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react';
import { ApiError, apiFetch, formatDpValue, toBase64Utf8 } from '../api/client.ts';
import type {
  DatasetSchemaInfo,
  QuerySubmitResponse,
  SchemaInfoResponse,
} from '../types/leaklock.ts';

interface QueryWorkspaceProps {
  remainingEpsilon: number;
  totalEpsilon: number;
  onQueryExecuted: () => void;
}

const FALLBACK_EMPLOYEES_DATASET: DatasetSchemaInfo = {
  id: null,
  tableName: 'employees',
  displayName: 'Protected Employees (Built-in)',
  sourceType: 'builtin',
  sourceUrl: null,
  format: 'sqlite',
  rowCount: 400,
  attributes: [
    { name: 'salary', label: 'Annual Salary (INR)', unit: 'INR', bounds: [30000, 350000] },
    { name: 'bonus', label: 'Annual Bonus (INR)', unit: 'INR', bounds: [0, 120000] },
    { name: 'performance_score', label: 'Performance Rating', unit: 'points', bounds: [1, 5] },
    { name: 'tenure_years', label: 'Tenure', unit: 'years', bounds: [0, 40] },
  ],
  filters: {
    department: ['Department A', 'Department B', 'Department C', 'Department D'],
    gender: ['Female', 'Male'],
    role_level: ['Associate', 'Senior', 'Manager', 'Director'],
    age_bracket: ['25-34', '35-44', '45-54', '55+'],
  },
  presets: [],
};

function formatFilterLabel(col: string): string {
  return col
    .split('_')
    .map((part) => (part ? part[0].toUpperCase() + part.slice(1) : ''))
    .join(' ');
}

export function QueryWorkspace({
  remainingEpsilon,
  totalEpsilon,
  onQueryExecuted,
}: QueryWorkspaceProps) {
  const [schema, setSchema] = useState<SchemaInfoResponse | null>(null);
  const [selectedTable, setSelectedTable] = useState('employees');
  const [operation, setOperation] = useState<'AVG' | 'COUNT' | 'SUM' | 'MIN' | 'MAX'>('AVG');
  const [attribute, setAttribute] = useState('salary');
  const [filterValues, setFilterValues] = useState<Record<string, string>>({});

  const [queryText, setQueryText] = useState(
    "SELECT AVG(salary) FROM employees WHERE department = 'Department A'"
  );
  const [epsilonCost, setEpsilonCost] = useState(0.5);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<QuerySubmitResponse | null>(null);

  const [showConnector, setShowConnector] = useState(false);
  const [connectMode, setConnectMode] = useState<'website' | 'paste'>('website');
  const [datasetName, setDatasetName] = useState('');
  const [datasetUrl, setDatasetUrl] = useState('');
  const [datasetRawData, setDatasetRawData] = useState('');
  const [connecting, setConnecting] = useState(false);
  const [syncingDataset, setSyncingDataset] = useState(false);
  const [connectorMsg, setConnectorMsg] = useState<string | null>(null);
  const [connectorError, setConnectorError] = useState<string | null>(null);

  const loadSchema = useCallback(async () => {
    try {
      const info = await apiFetch<SchemaInfoResponse>('/api/queries/schema-info');
      setSchema(info);
      return info;
    } catch {
      return null;
    }
  }, []);

  useEffect(() => {
    void loadSchema();
  }, [loadSchema]);

  const datasets: DatasetSchemaInfo[] =
    schema?.datasets && schema.datasets.length > 0
      ? schema.datasets
      : [
          {
            ...FALLBACK_EMPLOYEES_DATASET,
            attributes: schema?.attributes || FALLBACK_EMPLOYEES_DATASET.attributes,
            filters: schema?.filters || FALLBACK_EMPLOYEES_DATASET.filters,
            presets: schema?.presets || FALLBACK_EMPLOYEES_DATASET.presets,
          },
        ];

  const activeDataset =
    datasets.find((d) => d.tableName === selectedTable) || datasets[0];

  function buildSqlFromControls(
    nextTable: string,
    nextOp: typeof operation,
    nextAttr: string,
    nextFilters: Record<string, string>,
    targetDs?: DatasetSchemaInfo
  ) {
    const ds = targetDs || datasets.find((d) => d.tableName === nextTable) || activeDataset;
    const firstAttr = ds.attributes[0]?.name || '*';
    const resolvedOp: typeof operation =
      ds.attributes.length === 0 && nextOp !== 'COUNT' ? 'COUNT' : nextOp;
    const col =
      resolvedOp === 'COUNT'
        ? '*'
        : ds.attributes.some((a) => a.name === nextAttr)
          ? nextAttr
          : firstAttr;

    const clauses: string[] = [];
    for (const [fCol, fVal] of Object.entries(nextFilters)) {
      if (fVal && ds.filters[fCol]) {
        clauses.push(`${fCol} = '${fVal}'`);
      }
    }

    const sql =
      clauses.length > 0
        ? `SELECT ${resolvedOp}(${col}) FROM ${nextTable} WHERE ${clauses.join(' AND ')}`
        : `SELECT ${resolvedOp}(${col}) FROM ${nextTable}`;
    setQueryText(sql);
  }

  function selectDatasetSchema(ds: DatasetSchemaInfo) {
    setSelectedTable(ds.tableName);
    setFilterValues({});
    const hasAttrs = ds.attributes.length > 0;
    const nextOp: typeof operation = hasAttrs ? 'AVG' : 'COUNT';
    const nextAttr = hasAttrs ? ds.attributes[0].name : '*';
    setOperation(nextOp);
    setAttribute(nextAttr);
    buildSqlFromControls(ds.tableName, nextOp, nextAttr, {}, ds);
  }

  async function handleConnectDataset(e: React.FormEvent) {
    e.preventDefault();
    setConnectorError(null);
    setConnectorMsg(null);
    setConnecting(true);
    try {
      const res = await apiFetch<{
        ok: boolean;
        dataset: DatasetSchemaInfo;
        message: string;
      }>('/api/datasets/connect', {
        method: 'POST',
        body: JSON.stringify({
          name: datasetName.trim(),
          sourceType: connectMode,
          url: connectMode === 'website' ? datasetUrl.trim() : undefined,
          rawData: connectMode === 'paste' ? datasetRawData : undefined,
        }),
      });
      await loadSchema();
      selectDatasetSchema(res.dataset);
      setConnectorMsg(res.message);
      setDatasetName('');
      setDatasetUrl('');
      setDatasetRawData('');
      setShowConnector(false);
    } catch (err) {
      setConnectorError(
        err instanceof Error ? err.message : 'Unable to connect external website or dataset.'
      );
    } finally {
      setConnecting(false);
    }
  }

  async function handleSyncSelectedDataset() {
    if (!activeDataset.id) return;
    setConnectorError(null);
    setConnectorMsg(null);
    setSyncingDataset(true);
    try {
      const res = await apiFetch<{ ok: boolean; dataset: DatasetSchemaInfo }>(
        `/api/datasets/${activeDataset.id}/sync`,
        { method: 'POST', body: JSON.stringify({}) }
      );
      await loadSchema();
      selectDatasetSchema(res.dataset);
      setConnectorMsg(
        `Refreshed "${res.dataset.displayName}" (${res.dataset.rowCount} records).`
      );
    } catch (err) {
      setConnectorError(err instanceof Error ? err.message : 'Failed to refresh website data.');
    } finally {
      setSyncingDataset(false);
    }
  }

  async function handleDeleteSelectedDataset() {
    if (!activeDataset.id) return;
    setConnectorError(null);
    setConnectorMsg(null);
    try {
      await apiFetch(`/api/datasets/${activeDataset.id}`, { method: 'DELETE' });
      const info = await loadSchema();
      const builtin = info?.datasets?.[0] || FALLBACK_EMPLOYEES_DATASET;
      selectDatasetSchema(builtin);
      setConnectorMsg(`Removed "${activeDataset.displayName}".`);
    } catch (err) {
      setConnectorError(err instanceof Error ? err.message : 'Unable to remove dataset.');
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);

    try {
      const res = await apiFetch<QuerySubmitResponse>('/api/queries/submit', {
        method: 'POST',
        body: JSON.stringify({
          encodedQuery: toBase64Utf8(queryText),
          epsilonCost,
        }),
      });
      setResult(res);
      onQueryExecuted();
    } catch (err) {
      if (err instanceof ApiError && err.payload && typeof err.payload === 'object') {
        const p = err.payload as Partial<QuerySubmitResponse>;
        if (p.status === 'Blocked') {
          setResult(p as QuerySubmitResponse);
          onQueryExecuted();
          return;
        }
      }
      setError(err instanceof Error ? err.message : 'Unable to execute analytical query.');
    } finally {
      setSubmitting(false);
    }
  }

  const filterEntries = Object.entries(activeDataset.filters || {});
  const noNumericAttrs = activeDataset.attributes.length === 0;

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <div className="xl:col-span-7 space-y-5">
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
              <div>
                <h2 className="font-display text-sm font-semibold text-slate-900">
                  Visual Query Builder
                </h2>
                <p className="text-xs text-slate-500">
                  Construct approved single-aggregate SELECT queries over{' '}
                  <code className="font-mono">{activeDataset.tableName}</code>
                </p>
              </div>
              <div className="flex items-center gap-2.5">
                <button
                  type="button"
                  onClick={() => {
                    setConnectorError(null);
                    setShowConnector((v) => !v);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-blue-200 bg-blue-50 px-2.5 py-1.5 text-xs font-medium text-blue-700 hover:bg-blue-100"
                >
                  <Globe className="h-3.5 w-3.5" />
                  Connect Website / Dataset
                </button>
                <span className="font-mono text-xs text-slate-500 tabular-nums">
                  Budget: {remainingEpsilon.toFixed(2)} / {totalEpsilon.toFixed(1)} ε
                </span>
              </div>
            </div>

            {connectorMsg && (
              <div className="mb-4 flex items-center justify-between gap-2 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900">
                <span>{connectorMsg}</span>
                <button
                  type="button"
                  onClick={() => setConnectorMsg(null)}
                  className="text-emerald-700 hover:text-emerald-900"
                  aria-label="Dismiss dataset message"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            )}

            {connectorError && (
              <div className="mb-4 flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">
                <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
                <span>{connectorError}</span>
              </div>
            )}

            {showConnector && (
              <form
                onSubmit={handleConnectDataset}
                className="mb-5 rounded-xl border border-blue-200 bg-slate-50/80 p-4 space-y-3"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Database className="h-4 w-4 text-blue-600" />
                    <span className="text-xs font-semibold text-slate-900">
                      Connect External Website Feed or Pasted Data for DP Analysis
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setShowConnector(false)}
                    className="rounded p-1 text-slate-400 hover:bg-slate-200/70 hover:text-slate-700"
                    aria-label="Close website connector"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>

                <div className="inline-flex rounded-lg border border-slate-200 bg-white p-0.5 text-xs">
                  <button
                    type="button"
                    onClick={() => setConnectMode('website')}
                    className={`rounded-md px-3 py-1 font-medium ${
                      connectMode === 'website'
                        ? 'bg-[#2563EB] text-white'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    Website URL (JSON / CSV / HTML Table)
                  </button>
                  <button
                    type="button"
                    onClick={() => setConnectMode('paste')}
                    className={`rounded-md px-3 py-1 font-medium ${
                      connectMode === 'paste'
                        ? 'bg-[#2563EB] text-white'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    Paste JSON / CSV Data
                  </button>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">
                      Dataset Name
                    </label>
                    <input
                      type="text"
                      required
                      minLength={2}
                      maxLength={80}
                      value={datasetName}
                      onChange={(e) => setDatasetName(e.target.value)}
                      placeholder="Public Salary Survey"
                      className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                    />
                  </div>

                  {connectMode === 'website' && (
                    <div>
                      <label className="block text-xs font-medium text-slate-700 mb-1">
                        Website URL
                      </label>
                      <input
                        type="url"
                        required
                        value={datasetUrl}
                        onChange={(e) => setDatasetUrl(e.target.value)}
                        placeholder="https://example.org/dataset.json"
                        className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                      />
                    </div>
                  )}
                </div>

                {connectMode === 'paste' && (
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">
                      Raw JSON Array, CSV, or HTML Table (min 5 rows for k-anonymity)
                    </label>
                    <textarea
                      rows={4}
                      required
                      value={datasetRawData}
                      onChange={(e) => setDatasetRawData(e.target.value)}
                      placeholder={'region,salary,tenure_years\nNorth,82000,4\nSouth,76000,3\n...'}
                      className="w-full rounded-lg border border-slate-300 bg-white p-2.5 font-mono text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                      spellCheck={false}
                    />
                  </div>
                )}

                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-[11px] text-slate-500">
                    SSRF protection restricts fetches to public HTTP/HTTPS hosts (max 2 MB, min 5 records).
                  </p>
                  <button
                    type="submit"
                    disabled={connecting}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-[#2563EB] px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-60"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    {connecting ? 'Fetching & Profiling...' : 'Fetch & Connect Dataset'}
                  </button>
                </div>
              </form>
            )}

            <div className="mb-3 rounded-lg border border-slate-200 bg-slate-50/70 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex-1 min-w-[200px]">
                  <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-500 mb-1">
                    Active Dataset Source
                  </label>
                  <select
                    value={activeDataset.tableName}
                    onChange={(e) => {
                      const nextDs = datasets.find((d) => d.tableName === e.target.value);
                      if (nextDs) selectDatasetSchema(nextDs);
                    }}
                    aria-label="Active dataset source"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-900 focus:border-blue-500 focus:outline-none"
                  >
                    {datasets.map((ds) => (
                      <option key={ds.tableName} value={ds.tableName}>
                        {ds.displayName} ({ds.tableName} · {ds.rowCount} rows)
                      </option>
                    ))}
                  </select>
                </div>

                {activeDataset.id !== null && (
                  <div className="flex items-center gap-1.5 self-end">
                    {activeDataset.sourceType === 'website' && (
                      <button
                        type="button"
                        disabled={syncingDataset}
                        onClick={handleSyncSelectedDataset}
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60"
                      >
                        <RefreshCw className={`h-3 w-3 ${syncingDataset ? 'animate-spin' : ''}`} />
                        Sync
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={handleDeleteSelectedDataset}
                      className="inline-flex items-center gap-1 rounded-lg border border-rose-200 bg-white px-2.5 py-1.5 text-xs font-medium text-rose-700 hover:bg-rose-50"
                      aria-label={`Delete dataset ${activeDataset.displayName}`}
                    >
                      <Trash2 className="h-3 w-3" />
                      Remove
                    </button>
                  </div>
                )}
              </div>

              {activeDataset.sourceUrl && (
                <p className="mt-1.5 truncate font-mono text-[11px] text-slate-500">
                  Source ({activeDataset.format.toUpperCase()}): {activeDataset.sourceUrl}
                </p>
              )}
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Aggregate</label>
                <select
                  value={noNumericAttrs ? 'COUNT' : operation}
                  onChange={(e) => {
                    const nextOp = e.target.value as typeof operation;
                    setOperation(nextOp);
                    const nextAttr =
                      nextOp === 'COUNT'
                        ? '*'
                        : attribute === '*'
                          ? activeDataset.attributes[0]?.name || '*'
                          : attribute;
                    setAttribute(nextAttr);
                    buildSqlFromControls(activeDataset.tableName, nextOp, nextAttr, filterValues);
                  }}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                >
                  {(noNumericAttrs
                    ? (['COUNT'] as const)
                    : schema?.operations || ['AVG', 'COUNT', 'SUM', 'MIN', 'MAX']
                  ).map((op) => (
                    <option key={op} value={op}>
                      {op}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Target Attribute</label>
                <select
                  value={operation === 'COUNT' || noNumericAttrs ? '*' : attribute}
                  disabled={operation === 'COUNT' || noNumericAttrs}
                  onChange={(e) => {
                    const nextAttr = e.target.value;
                    setAttribute(nextAttr);
                    buildSqlFromControls(activeDataset.tableName, operation, nextAttr, filterValues);
                  }}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 disabled:bg-slate-50 focus:border-blue-500 focus:outline-none"
                >
                  {(operation === 'COUNT' || noNumericAttrs) && (
                    <option value="*">* (Record Count)</option>
                  )}
                  {activeDataset.attributes.map((attr) => (
                    <option key={attr.name} value={attr.name}>
                      {attr.label}
                    </option>
                  ))}
                </select>
              </div>

              {filterEntries.map(([col, vals]) => (
                <div key={col}>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    {formatFilterLabel(col)}
                  </label>
                  <select
                    value={filterValues[col] || ''}
                    onChange={(e) => {
                      const nextFilters = { ...filterValues, [col]: e.target.value };
                      setFilterValues(nextFilters);
                      buildSqlFromControls(activeDataset.tableName, operation, attribute, nextFilters);
                    }}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                  >
                    <option value="">All {formatFilterLabel(col)}</option>
                    {vals.map((val) => (
                      <option key={val} value={val}>
                        {val}
                      </option>
                    ))}
                  </select>
                </div>
              ))}
            </div>

            {activeDataset.presets && activeDataset.presets.length > 0 && (
              <div className="mt-4 pt-4 border-t border-slate-100">
                <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-2">
                  Leakage Test & Benchmark Presets
                </p>
                <div className="flex flex-wrap gap-2">
                  {activeDataset.presets.map((preset) => (
                    <button
                      key={preset.label}
                      type="button"
                      onClick={() => {
                        setQueryText(preset.query);
                        setEpsilonCost(preset.epsilonCost);
                      }}
                      className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100"
                    >
                      {preset.label}
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>

          <form
            onSubmit={handleSubmit}
            className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-4"
          >
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                SQL Statement
              </label>
              <textarea
                rows={3}
                value={queryText}
                onChange={(e) => setQueryText(e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-slate-950 p-3 font-mono text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
                spellCheck={false}
              />
            </div>

            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex-1 max-w-xs">
                <div className="flex items-center justify-between text-xs mb-1">
                  <span className="font-medium text-slate-700">Privacy Budget Allocation (ε)</span>
                  <span className="font-mono font-semibold text-blue-700 tabular-nums">
                    {epsilonCost.toFixed(1)} ε
                  </span>
                </div>
                <input
                  type="range"
                  min={0.1}
                  max={2.0}
                  step={0.1}
                  value={epsilonCost}
                  onChange={(e) => setEpsilonCost(Number(e.target.value))}
                  className="w-full accent-blue-600"
                />
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="inline-flex items-center justify-center gap-2 rounded-lg bg-[#2563EB] px-4 py-2.5 text-xs font-medium text-white shadow-sm hover:bg-blue-700 disabled:opacity-60"
              >
                <Play className="h-3.5 w-3.5" />
                {submitting ? 'Evaluating Policy...' : 'Execute DP Query'}
              </button>
            </div>

            {error && (
              <div className="flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800">
                <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
            )}
          </form>
        </div>

        <div className="xl:col-span-5">
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <h2 className="font-display text-sm font-semibold text-slate-900">
              Evaluation & Privacy Verdict
            </h2>
            <p className="text-xs text-slate-500 mb-4">
              Real-time leakage risk score, similarity inspection, and Laplace output.
            </p>

            {!result ? (
              <div className="rounded-lg border border-dashed border-slate-200 bg-slate-50/70 p-8 text-center">
                <Sparkles className="mx-auto h-6 w-6 text-slate-400 mb-2" />
                <p className="text-xs text-slate-500">
                  Run an aggregate query to inspect its differentially private output and cumulative
                  similarity analysis.
                </p>
              </div>
            ) : (
              <div className="space-y-4">
                <div
                  className={`rounded-lg border p-4 ${
                    result.status === 'Allowed'
                      ? 'border-emerald-200 bg-emerald-50/60'
                      : 'border-rose-200 bg-rose-50/70'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 text-xs font-semibold">
                      {result.status === 'Allowed' ? (
                        <>
                          <CheckCircle2 className="h-4 w-4 text-emerald-600" />
                          <span className="text-emerald-900">Query Allowed · DP Executed</span>
                        </>
                      ) : (
                        <>
                          <ShieldAlert className="h-4 w-4 text-rose-600" />
                          <span className="text-rose-900">Query Blocked · Leakage Policy</span>
                        </>
                      )}
                    </span>
                    <span className="font-mono text-xs text-slate-600 tabular-nums">
                      #{result.queryId} · {result.executionMs} ms
                    </span>
                  </div>

                  {result.dpResult && (
                    <div className="mt-3 pt-3 border-t border-emerald-200/70">
                      <p className="text-[11px] uppercase tracking-wider text-emerald-700 font-medium">
                        Noisy Aggregate Output
                      </p>
                      <p className="mt-1 font-mono text-2xl font-bold text-slate-900 tabular-nums">
                        {formatDpValue(result.dpResult.noisyValue, result.dpResult.unit)}
                      </p>
                      <p className="mt-1 text-[11px] text-slate-600">
                        {result.dpResult.mechanism} · Scale b = {result.dpResult.scaleB} · Sensitivity Δf ={' '}
                        {result.dpResult.sensitivity} · Noisy cohort ≈ {result.dpResult.cohortSizeNoisy}
                      </p>
                    </div>
                  )}

                  {result.blockReason && (
                    <p className="mt-2 text-xs text-rose-800">{result.blockReason}</p>
                  )}
                </div>

                <div className="grid grid-cols-3 gap-3 text-center">
                  <div className="rounded-lg border border-slate-200 p-3">
                    <p className="text-[11px] text-slate-500">Risk Score</p>
                    <p className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                      {result.riskScore} ({result.riskLevel})
                    </p>
                  </div>
                  <div className="rounded-lg border border-slate-200 p-3">
                    <p className="text-[11px] text-slate-500">Similarity</p>
                    <p className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                      {Math.round(result.similarityScore * 100)}%
                    </p>
                  </div>
                  <div className="rounded-lg border border-slate-200 p-3">
                    <p className="text-[11px] text-slate-500">Epsilon Cost</p>
                    <p className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                      {result.epsilonCost.toFixed(2)} ε
                    </p>
                  </div>
                </div>

                <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs text-slate-700">
                  <span className="font-semibold text-slate-900">Recommendation: </span>
                  {result.recommendedAction}
                </div>

                {result.relatedQueries && result.relatedQueries.length > 0 && (
                  <div>
                    <h3 className="text-xs font-semibold text-slate-800 mb-2">
                      Compared Historical Queries ({result.relatedQueries.length})
                    </h3>
                    <div className="space-y-2 max-h-56 overflow-y-auto">
                      {result.relatedQueries.map((rel) => (
                        <div
                          key={rel.comparedQueryId}
                          className="rounded-lg border border-slate-200 p-2.5 text-xs"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-[11px] text-slate-500">
                              Prior #{rel.comparedQueryId}
                            </span>
                            <span
                              className={`font-mono font-semibold tabular-nums ${
                                rel.differencingFlag ? 'text-rose-700' : 'text-slate-700'
                              }`}
                            >
                              {Math.round(rel.compositeSimilarity * 100)}% match
                              {rel.differencingFlag ? ' · Differencing' : ''}
                            </span>
                          </div>
                          <p className="mt-1 truncate font-mono text-[11px] text-slate-700">
                            {rel.comparedQueryText}
                          </p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
