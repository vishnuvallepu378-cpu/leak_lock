import { Menu, Plus } from 'lucide-react';
import type { NavTab } from '../types/leaklock.ts';

interface TopBarProps {
  activeTab: NavTab;
  remainingEpsilon: number;
  totalEpsilon: number;
  onOpenMobileNav: () => void;
  onNewQuery: () => void;
}

const TAB_TITLES: Record<NavTab, { title: string; subtitle: string }> = {
  dashboard: {
    title: 'Security & Privacy Overview',
    subtitle: 'Cumulative inference control and Laplace privacy telemetry',
  },
  query: {
    title: 'Analytical Query Workspace',
    subtitle: 'Single-aggregate differentially private queries on the employees dataset',
  },
  history: {
    title: 'Query Audit & History',
    subtitle: 'Inspect similarity verdicts, risk scores, and differential privacy metadata',
  },
  privacy: {
    title: 'Privacy Budget Ledger',
    subtitle: 'Epsilon allocation, cumulative expenditure, and transaction trace',
  },
  alerts: {
    title: 'Leakage Alerts',
    subtitle: 'Real-time notifications for small-cohort, repeat, and differencing blocks',
  },
  profile: {
    title: 'Profile & Account Security',
    subtitle: 'Manage display identity, profile photo, and administrator passcode policies',
  },
  admin: {
    title: 'Administrator Console',
    subtitle: 'Global user budgets, passcode governance, and SHA-256 tamper-evident ledger',
  },
};

export function TopBar({
  activeTab,
  remainingEpsilon,
  totalEpsilon,
  onOpenMobileNav,
  onNewQuery,
}: TopBarProps) {
  const meta = TAB_TITLES[activeTab];

  return (
    <header className="sticky top-0 z-30 flex h-16 items-center justify-between border-b border-slate-200 bg-white px-4 sm:px-6">
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileNav}
          className="rounded-lg border border-slate-200 p-2 text-slate-600 hover:bg-slate-50 lg:hidden"
          aria-label="Open menu"
        >
          <Menu className="h-4 w-4" />
        </button>
        <div className="min-w-0">
          <h1 className="font-display truncate text-base font-semibold text-slate-900 sm:text-lg">
            {meta.title}
          </h1>
          <p className="hidden truncate text-xs text-slate-500 sm:block">{meta.subtitle}</p>
        </div>
      </div>

      <div className="flex items-center gap-3 shrink-0">
        <div className="hidden sm:flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs">
          <span className="text-slate-500">Remaining Budget</span>
          <span className="font-mono font-semibold text-slate-900 tabular-nums">
            {remainingEpsilon.toFixed(2)} / {totalEpsilon.toFixed(1)} ε
          </span>
        </div>

        {activeTab !== 'query' && (
          <button
            type="button"
            onClick={onNewQuery}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#2563EB] px-3 py-1.5 text-xs font-medium text-white shadow-sm transition-colors hover:bg-blue-700"
          >
            <Plus className="h-3.5 w-3.5" />
            New Query
          </button>
        )}
      </div>
    </header>
  );
}
