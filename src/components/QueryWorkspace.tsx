import { useEffect, useState } from 'react';
import { AlertCircle, CheckCircle2, Play, ShieldAlert, Sparkles } from 'lucide-react';
import { ApiError, apiFetch, formatDpValue, toBase64Utf8 } from '../api/client.ts';
import type { QuerySubmitResponse, SchemaInfoResponse } from '../types/leaklock.ts';

interface QueryWorkspaceProps {
  remainingEpsilon: number;
  totalEpsilon: number;
  onQueryExecuted: () => void;
}

export function QueryWorkspace({
  remainingEpsilon,
  totalEpsilon,
  onQueryExecuted,
}: QueryWorkspaceProps) {
  const [schema, setSchema] = useState<SchemaInfoResponse | null>(null);
  const [operation, setOperation] = useState<'AVG' | 'COUNT' | 'SUM' | 'MIN' | 'MAX'>('AVG');
  const [attribute, setAttribute] = useState('salary');
  const [department, setDepartment] = useState('');
  const [gender, setGender] = useState('');
  const [roleLevel, setRoleLevel] = useState('');
  const [ageBracket, setAgeBracket] = useState('');

  const [queryText, setQueryText] = useState(
    "SELECT AVG(salary) FROM employees WHERE department = 'Department A'"
  );
  const [epsilonCost, setEpsilonCost] = useState(0.5);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<QuerySubmitResponse | null>(null);

  useEffect(() => {
    apiFetch<SchemaInfoResponse>('/api/queries/schema-info')
      .then((info) => setSchema(info))
      .catch(() => {});
  }, []);

  function buildSqlFromControls(
    nextOp = operation,
    nextAttr = attribute,
    nextDept = department,
    nextGender = gender,
    nextRole = roleLevel,
    nextAge = ageBracket
  ) {
    const col = nextOp === 'COUNT' ? '*' : nextAttr === '*' ? 'salary' : nextAttr;
    const clauses: string[] = [];
    if (nextDept) clauses.push(`department = '${nextDept}'`);
    if (nextGender) clauses.push(`gender = '${nextGender}'`);
    if (nextRole) clauses.push(`role_level = '${nextRole}'`);
    if (nextAge) clauses.push(`age_bracket = '${nextAge}'`);

    const sql =
      clauses.length > 0
        ? `SELECT ${nextOp}(${col}) FROM employees WHERE ${clauses.join(' AND ')}`
        : `SELECT ${nextOp}(${col}) FROM employees`;
    setQueryText(sql);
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
                  Construct approved single-aggregate SELECT queries over <code className="font-mono">employees</code>
                </p>
              </div>
              <span className="font-mono text-xs text-slate-500 tabular-nums">
                Budget: {remainingEpsilon.toFixed(2)} / {totalEpsilon.toFixed(1)} ε
              </span>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Aggregate</label>
                <select
                  value={operation}
                  onChange={(e) => {
                    const nextOp = e.target.value as typeof operation;
                    setOperation(nextOp);
                    const nextAttr = nextOp === 'COUNT' ? '*' : attribute === '*' ? 'salary' : attribute;
                    setAttribute(nextAttr);
                    buildSqlFromControls(nextOp, nextAttr);
                  }}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                >
                  {(schema?.operations || ['AVG', 'COUNT', 'SUM', 'MIN', 'MAX']).map((op) => (
                    <option key={op} value={op}>
                      {op}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Target Attribute</label>
                <select
                  value={operation === 'COUNT' ? '*' : attribute}
                  disabled={operation === 'COUNT'}
                  onChange={(e) => {
                    const nextAttr = e.target.value;
                    setAttribute(nextAttr);
                    buildSqlFromControls(operation, nextAttr);
                  }}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 disabled:bg-slate-50 focus:border-blue-500 focus:outline-none"
                >
                  {operation === 'COUNT' && <option value="*">* (Record Count)</option>}
                  {(
                    schema?.attributes || [
                      { name: 'salary', label: 'Annual Salary (INR)' },
                      { name: 'bonus', label: 'Annual Bonus (INR)' },
                      { name: 'performance_score', label: 'Performance Rating' },
                      { name: 'tenure_years', label: 'Tenure' },
                    ]
                  ).map((attr) => (
                    <option key={attr.name} value={attr.name}>
                      {attr.label}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Department Filter</label>
                <select
                  value={department}
                  onChange={(e) => {
                    const v = e.target.value;
                    setDepartment(v);
                    buildSqlFromControls(operation, attribute, v);
                  }}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                >
                  <option value="">All Departments</option>
                  {(schema?.filters.department || ['Department A', 'Department B', 'Department C', 'Department D']).map(
                    (d) => (
                      <option key={d} value={d}>
                        {d}
                      </option>
                    )
                  )}
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Gender Filter</label>
                <select
                  value={gender}
                  onChange={(e) => {
                    const v = e.target.value;
                    setGender(v);
                    buildSqlFromControls(operation, attribute, department, v);
                  }}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                >
                  <option value="">All Genders</option>
                  {(schema?.filters.gender || ['Female', 'Male']).map((g) => (
                    <option key={g} value={g}>
                      {g}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Role Level</label>
                <select
                  value={roleLevel}
                  onChange={(e) => {
                    const v = e.target.value;
                    setRoleLevel(v);
                    buildSqlFromControls(operation, attribute, department, gender, v);
                  }}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                >
                  <option value="">All Levels</option>
                  {(schema?.filters.role_level || ['Associate', 'Senior', 'Manager', 'Director']).map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Age Bracket</label>
                <select
                  value={ageBracket}
                  onChange={(e) => {
                    const v = e.target.value;
                    setAgeBracket(v);
                    buildSqlFromControls(operation, attribute, department, gender, roleLevel, v);
                  }}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                >
                  <option value="">All Ages</option>
                  {(schema?.filters.age_bracket || ['25-34', '35-44', '45-54', '55+']).map((a) => (
                    <option key={a} value={a}>
                      {a}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {schema?.presets && schema.presets.length > 0 && (
              <div className="mt-4 pt-4 border-t border-slate-100">
                <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-2">
                  Leakage Test & Benchmark Presets
                </p>
                <div className="flex flex-wrap gap-2">
                  {schema.presets.map((preset) => (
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
