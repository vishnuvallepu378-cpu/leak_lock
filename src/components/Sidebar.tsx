import {
  Activity,
  Bell,
  Database,
  Gauge,
  History,
  Lock,
  LogOut,
  ShieldCheck,
  UserCircle,
  X,
} from 'lucide-react';
import type { AuthUser, NavTab } from '../types/leaklock.ts';
import emblemImg from '../assets/images/leak_lock_emblem_1797061078198.jpg';

interface SidebarProps {
  user: AuthUser;
  activeTab: NavTab;
  unreadAlerts: number;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  onSelectTab: (tab: NavTab) => void;
  onLogout: () => void;
}

export function Sidebar({
  user,
  activeTab,
  unreadAlerts,
  mobileOpen,
  onCloseMobile,
  onSelectTab,
  onLogout,
}: SidebarProps) {
  const navItems: Array<{
    id: NavTab;
    label: string;
    icon: typeof Activity;
    badge?: number;
    adminOnly?: boolean;
  }> = [
    { id: 'dashboard', label: 'Overview', icon: Activity },
    { id: 'query', label: 'Query Workspace', icon: Database },
    { id: 'history', label: 'Query History', icon: History },
    { id: 'privacy', label: 'Privacy Budget', icon: Gauge },
    { id: 'alerts', label: 'Leakage Alerts', icon: Bell, badge: unreadAlerts },
    { id: 'profile', label: 'Profile & Security', icon: UserCircle },
    { id: 'admin', label: 'Admin Console', icon: ShieldCheck, adminOnly: true },
  ];

  const filteredItems = navItems.filter((item) => !item.adminOnly || user.role === 'Admin');

  const content = (
    <div className="flex h-full w-60 flex-col bg-[#0B1528] text-slate-200 select-none">
      <div className="flex h-16 items-center justify-between border-b border-slate-800/80 px-4">
        <div className="flex items-center gap-2.5">
          <div className="h-8 w-8 overflow-hidden rounded-lg border border-slate-700 bg-slate-900 flex items-center justify-center shrink-0">
            <img
              src={emblemImg}
              alt="Leak Lock"
              className="h-full w-full object-cover"
              onError={(e) => {
                e.currentTarget.style.display = 'none';
              }}
            />
            <Lock className="h-4 w-4 text-blue-400" />
          </div>
          <div className="min-w-0">
            <p className="font-display text-sm font-semibold tracking-tight text-white">Leak Lock</p>
            <p className="truncate text-[11px] text-slate-400">Privacy Analytics</p>
          </div>
        </div>
        <button
          type="button"
          onClick={onCloseMobile}
          className="rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-white lg:hidden"
          aria-label="Close navigation"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4">
        {filteredItems.map((item) => {
          const Icon = item.icon;
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                onSelectTab(item.id);
                onCloseMobile();
              }}
              className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                active
                  ? 'bg-blue-600/20 text-white border border-blue-500/30'
                  : 'text-slate-300 hover:bg-slate-800/70 hover:text-white border border-transparent'
              }`}
            >
              <span className="flex items-center gap-2.5 truncate">
                <Icon className={`h-4 w-4 shrink-0 ${active ? 'text-blue-400' : 'text-slate-400'}`} />
                <span className="truncate">{item.label}</span>
              </span>
              {typeof item.badge === 'number' && item.badge > 0 && (
                <span className="ml-2 font-mono text-xs font-semibold text-rose-400 tabular-nums">
                  {item.badge}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="border-t border-slate-800/80 p-3">
        <div className="flex items-center gap-2.5 rounded-lg bg-slate-900/70 px-2.5 py-2">
          {user.avatarUrl ? (
            <img
              src={user.avatarUrl}
              alt={user.fullName}
              className="h-8 w-8 rounded-full border border-slate-700 object-cover shrink-0"
            />
          ) : (
            <div className="flex h-8 w-8 items-center justify-center rounded-full border border-slate-700 bg-slate-800 text-slate-400 shrink-0">
              <UserCircle className="h-5 w-5" />
            </div>
          )}
          <div className="min-w-0 flex-1">
            <p className="truncate text-xs font-medium text-white">{user.fullName}</p>
            <p className="truncate text-[11px] text-slate-400">
              {user.role} · {user.branch || 'Headquarters'}
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={onLogout}
          className="mt-2 flex w-full items-center justify-center gap-2 rounded-lg border border-slate-800 px-3 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:bg-slate-800 hover:text-white"
        >
          <LogOut className="h-3.5 w-3.5" />
          Sign Out
        </button>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block lg:shrink-0">{content}</aside>
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="fixed inset-0 bg-slate-950/60" onClick={onCloseMobile} />
          <div className="relative z-10 flex h-full">{content}</div>
        </div>
      )}
    </>
  );
}
