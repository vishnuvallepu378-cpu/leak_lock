import { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  ShieldCheck,
} from 'lucide-react';
import { apiFetch, encodeJsonBody, setAuthToken } from '../api/client.ts';
import type { AuthConfig, AuthUser, NavTab } from '../types/leaklock.ts';
import emblemImg from '../assets/images/leak_lock_emblem_1797061078198.jpg';

interface AuthViewsProps {
  onAuthenticated: (
    user: AuthUser,
    token: string,
    verificationNotice?: string | null,
    preferredTab?: NavTab
  ) => void;
}

type AuthMode = 'login' | 'admin-login' | 'register' | 'bootstrap' | 'forgot';
type ForgotSubTab = 'request' | 'complete-reset' | 'admin-recover';

const DEFAULT_BRANCHES = [
  'Headquarters',
  'North Branch',
  'South Branch',
  'East Branch',
  'West Branch',
];

declare global {
  interface Window {
    google?: {
      accounts: {
        id: {
          initialize: (cfg: {
            client_id: string;
            callback: (res: { credential?: string }) => void;
          }) => void;
          renderButton: (el: HTMLElement, opts: Record<string, unknown>) => void;
        };
      };
    };
  }
}

export function AuthViews({ onAuthenticated }: AuthViewsProps) {
  const [mode, setMode] = useState<AuthMode>('login');
  const [forgotTab, setForgotTab] = useState<ForgotSubTab>('request');
  const [config, setConfig] = useState<AuthConfig | null>(null);
  const [configError, setConfigError] = useState<string | null>(null);

  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [branch, setBranch] = useState('Headquarters');
  const [customBranch, setCustomBranch] = useState('');
  const [password, setPassword] = useState('');
  const [passcode, setPasscode] = useState('');
  const [showPasscode, setShowPasscode] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(false);
  const [acceptTerms, setAcceptTerms] = useState(true);
  const [resetReason, setResetReason] = useState('');
  const [resetToken, setResetToken] = useState('');

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const googleBtnRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const urlToken = (params.get('resetToken') || '').trim();
    const urlEmail = (params.get('email') || '').trim();
    if (urlToken) {
      setMode('forgot');
      setForgotTab('complete-reset');
      setResetToken(urlToken);
      if (urlEmail) {
        setEmail(urlEmail);
      }
      window.history.replaceState({}, '', window.location.pathname);
    }

    let active = true;
    apiFetch<AuthConfig>('/api/auth/config')
      .then((cfg) => {
        if (!active) return;
        setConfig(cfg);
        setConfigError(null);
      })
      .catch((err) => {
        if (!active) return;
        setConfigError(err instanceof Error ? err.message : 'Unable to reach authentication server.');
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    const clientId = config?.googleClientId;
    if (!clientId || (mode !== 'login' && mode !== 'register') || !googleBtnRef.current) {
      return;
    }

    let cancelled = false;
    const renderGoogle = () => {
      if (cancelled || !window.google?.accounts?.id || !googleBtnRef.current) return;
      googleBtnRef.current.innerHTML = '';
      window.google.accounts.id.initialize({
        client_id: clientId,
        callback: async (response) => {
          if (!response.credential) return;
          setError(null);
          setSubmitting(true);
          try {
            const res = await apiFetch<{ token: string; user: AuthUser }>('/api/auth/google', {
              method: 'POST',
              body: JSON.stringify({ idToken: response.credential }),
            });
            setAuthToken(res.token);
            onAuthenticated(res.user, res.token);
          } catch (err) {
            setError(err instanceof Error ? err.message : 'Google Sign-In failed.');
          } finally {
            setSubmitting(false);
          }
        },
      });
      window.google.accounts.id.renderButton(googleBtnRef.current, {
        theme: 'outline',
        size: 'large',
        width: 340,
        text: mode === 'register' ? 'signup_with' : 'signin_with',
      });
    };

    if (window.google?.accounts?.id) {
      renderGoogle();
      return () => {
        cancelled = true;
      };
    }

    const scriptId = 'google-gsi-client';
    let script = document.getElementById(scriptId) as HTMLScriptElement | null;
    if (!script) {
      script = document.createElement('script');
      script.id = scriptId;
      script.src = 'https://accounts.google.com/gsi/client';
      script.async = true;
      script.defer = true;
      document.head.appendChild(script);
    }
    const onLoad = () => renderGoogle();
    script.addEventListener('load', onLoad);
    return () => {
      cancelled = true;
      script?.removeEventListener('load', onLoad);
    };
  }, [config?.googleClientId, mode, onAuthenticated]);

  const showAdminSetupTab = Boolean(
    config && (!config.hasAdminAccount || config.adminPasscodeConfigured)
  );

  const resolvedBranch =
    branch === '__custom__' ? customBranch.trim() || 'Headquarters' : branch;
  const availableBranches =
    config?.branches && config.branches.length > 0 ? config.branches : DEFAULT_BRANCHES;
  const branchPasscodeRequired = Boolean(
    config?.branchPasscodesConfigured?.[resolvedBranch] ||
      config?.globalAdminPasscodeConfigured
  );

  function switchMode(next: AuthMode) {
    setMode(next);
    setError(null);
    setSuccessMsg(null);
  }

  async function sendForgotEmail(targetEmail: string, note: string) {
    const res = await apiFetch<{
      ok: boolean;
      emailSent?: boolean;
      emailConfigured?: boolean;
      message: string;
    }>('/api/auth/forgot-password', {
      method: 'POST',
      body: JSON.stringify({ email: targetEmail, reason: note }),
    });
    setSuccessMsg(res.message);
    setResetReason('');
  }

  async function handleForgotPasswordClick() {
    switchMode('forgot');
    setForgotTab('request');
    const trimmed = email.trim();
    if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
      setSubmitting(true);
      try {
        await sendForgotEmail(trimmed, resetReason);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to send reset email.');
      } finally {
        setSubmitting(false);
      }
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSuccessMsg(null);
    setSubmitting(true);

    try {
      if (mode === 'login' || mode === 'admin-login') {
        const res = await apiFetch<{ token: string; user: AuthUser }>('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({
            email,
            password,
            branch: resolvedBranch,
            rememberMe,
            expectedRole: mode === 'admin-login' ? 'Admin' : undefined,
          }),
        });
        setAuthToken(res.token);
        onAuthenticated(res.user, res.token, null, mode === 'admin-login' ? 'admin' : 'dashboard');
        return;
      }

      if (mode === 'register') {
        const res = await apiFetch<{
          token: string;
          user: AuthUser;
          verificationToken?: string;
        }>('/api/auth/register', {
          method: 'POST',
          body: JSON.stringify({
            fullName,
            email,
            branch: resolvedBranch,
            password,
            acceptTerms,
          }),
        });
        setAuthToken(res.token);
        const notice = res.verificationToken
          ? `Account saved to database. Email verification code: ${res.verificationToken}`
          : null;
        onAuthenticated(res.user, res.token, notice, 'dashboard');
        return;
      }

      if (mode === 'bootstrap') {
        const res = await apiFetch<{ token: string; user: AuthUser }>('/api/auth/bootstrap', {
          method: 'POST',
          body: encodeJsonBody({
            fullName,
            email,
            branch: resolvedBranch,
            password,
            passcode,
          }),
        });
        setAuthToken(res.token);
        onAuthenticated(res.user, res.token, null, 'admin');
        return;
      }

      if (mode === 'forgot') {
        if (forgotTab === 'request') {
          await sendForgotEmail(email, resetReason);
        } else if (forgotTab === 'complete-reset') {
          const res = await apiFetch<{ ok: boolean; message: string }>(
            '/api/auth/reset-password',
            {
              method: 'POST',
              body: encodeJsonBody({ email, token: resetToken, newPassword: password }),
            }
          );
          setSuccessMsg(res.message);
          setPassword('');
          setResetToken('');
        } else {
          const res = await apiFetch<{ ok: boolean; message: string }>(
            '/api/auth/admin-recover-passcode',
            {
              method: 'POST',
              body: encodeJsonBody({ email, passcode, newPassword: password }),
            }
          );
          setSuccessMsg(res.message);
          setPassword('');
          setPasscode('');
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication request failed.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen bg-[#F4F6FA] flex flex-col lg:flex-row">
      <div className="lg:w-[44%] bg-[#0B1528] text-slate-100 p-8 sm:p-12 flex flex-col justify-between border-b lg:border-b-0 lg:border-r border-slate-800">
        <div>
          <div className="flex items-center gap-3">
            <div className="h-11 w-11 overflow-hidden rounded-xl border border-slate-700 bg-slate-900 flex items-center justify-center shrink-0">
              <img
                src={emblemImg}
                alt="Leak Lock"
                className="h-full w-full object-cover"
                onError={(e) => {
                  e.currentTarget.style.display = 'none';
                }}
              />
              <Lock className="h-5 w-5 text-blue-400" />
            </div>
            <div>
              <h1 className="font-display text-xl font-bold tracking-tight text-white">Leak Lock</h1>
              <p className="text-xs text-slate-400">
                Protecting Data. Controlling Information Leakage.
              </p>
            </div>
          </div>

          <div className="mt-12 max-w-md space-y-5">
            <h2 className="font-display text-2xl sm:text-3xl font-semibold tracking-tight text-white leading-snug">
              Privacy-preserving analytical governance with cumulative leakage defense.
            </h2>
            <p className="text-sm leading-relaxed text-slate-300">
              Every aggregate query passes SQL structural firewalling, multi-factor similarity scoring,
              k-anonymity cohort verification, and calibrated Laplace differential privacy noise before
              any result leaves the vault.
            </p>

            <div className="grid gap-3 pt-4 border-t border-slate-800/80 text-xs text-slate-300">
              <div className="flex items-start gap-2.5">
                <ShieldCheck className="h-4 w-4 text-blue-400 shrink-0 mt-0.5" />
                <span>
                  Detects complementary partition differencing, overlapping cohorts, and repeat
                  noise-averaging probes.
                </span>
              </div>
              <div className="flex items-start gap-2.5">
                <KeyRound className="h-4 w-4 text-emerald-400 shrink-0 mt-0.5" />
                <span>
                  Atomic epsilon privacy budgets paired with an AES-256-GCM and SHA-256 hash-chained
                  audit ledger.
                </span>
              </div>
            </div>
          </div>
        </div>

        <p className="mt-8 text-xs text-slate-500">
          Leak Lock Privacy Engine · Differential Privacy & Leakage Control
        </p>
      </div>

      <div className="flex-1 flex items-center justify-center p-6 sm:p-10">
        <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 sm:p-8 shadow-sm">
          <div className="flex flex-wrap rounded-lg border border-slate-200 bg-slate-50 p-1 text-xs font-medium gap-1">
            <button
              type="button"
              onClick={() => switchMode('login')}
              className={`flex-1 min-w-[70px] rounded-md py-2 px-2 transition-colors ${
                mode === 'login' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => switchMode('admin-login')}
              className={`flex-1 min-w-[90px] rounded-md py-2 px-2 transition-colors ${
                mode === 'admin-login'
                  ? 'bg-[#0B1528] text-white shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Admin Sign In
            </button>
            <button
              type="button"
              onClick={() => switchMode('register')}
              className={`flex-1 min-w-[96px] rounded-md py-2 px-2 transition-colors ${
                mode === 'register' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Create Account
            </button>
            {showAdminSetupTab && (
              <button
                type="button"
                onClick={() => switchMode('bootstrap')}
                className={`flex-1 min-w-[88px] rounded-md py-2 px-2 transition-colors ${
                  mode === 'bootstrap'
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Admin Setup
              </button>
            )}
          </div>

          {mode === 'admin-login' && (
            <div className="mt-4 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs text-slate-700">
              <p className="font-semibold text-slate-900">Administrator Sign In</p>
              <p className="mt-0.5 text-slate-600">
                Sign in with an Administrator account to manage users, privacy budgets, and SHA-256 audit logs.
              </p>
              {config && !config.hasAdminAccount && (
                <button
                  type="button"
                  onClick={() => switchMode('bootstrap')}
                  className="mt-2 font-medium text-blue-600 hover:text-blue-700"
                >
                  No Admin account created yet → Open Admin Setup
                </button>
              )}
            </div>
          )}

          {mode === 'bootstrap' && (
            <div className="mt-4 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs text-slate-700">
              <p className="font-semibold text-slate-900">
                {config && !config.hasAdminAccount && !branchPasscodeRequired
                  ? 'Initial Administrator Setup'
                  : 'Branch Administrator Claim'}
              </p>
              <p className="mt-0.5 text-slate-600">
                {config && !config.hasAdminAccount && !branchPasscodeRequired
                  ? `Create the first Administrator account for ${resolvedBranch}. You may also define a unique Server Admin Passcode (min 8 chars) below or configure branch passcodes later in Admin Console.`
                  : config?.branchPasscodesConfigured?.[resolvedBranch]
                    ? `Enter the unique Server Admin Passcode configured for ${resolvedBranch} to claim Administrator access.`
                    : `Enter the configured Server Admin Passcode to claim Administrator access for ${resolvedBranch}.`}
              </p>
            </div>
          )}

          {configError && (
            <div className="mt-4 flex items-start gap-2 rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-800">
              <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{configError}</span>
            </div>
          )}

          {error && (
            <div className="mt-4 flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800">
              <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {successMsg && (
            <div className="mt-4 flex items-start gap-2 rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800">
              <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{successMsg}</span>
            </div>
          )}

          {mode === 'forgot' && (
            <div className="mt-5">
              <div className="flex items-center justify-between">
                <h2 className="font-display text-lg font-semibold text-slate-900">
                  Forgot Password
                </h2>
                <button
                  type="button"
                  onClick={() => switchMode('login')}
                  className="text-xs font-medium text-blue-600 hover:text-blue-700"
                >
                  Back to Sign In
                </button>
              </div>
              <p className="mt-1 text-xs text-slate-500">
                Send a password reset link and one-time code to your account email, complete a reset with your emailed code, or recover via Server Admin Passcode.
              </p>

              <div className="mt-4 flex flex-wrap gap-3 border-b border-slate-200 text-xs font-medium">
                <button
                  type="button"
                  onClick={() => {
                    setForgotTab('request');
                    setError(null);
                    setSuccessMsg(null);
                  }}
                  className={`pb-2 border-b-2 transition-colors ${
                    forgotTab === 'request'
                      ? 'border-blue-600 text-blue-600'
                      : 'border-transparent text-slate-500 hover:text-slate-800'
                  }`}
                >
                  Send Reset Email
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setForgotTab('complete-reset');
                    setError(null);
                    setSuccessMsg(null);
                  }}
                  className={`pb-2 border-b-2 transition-colors ${
                    forgotTab === 'complete-reset'
                      ? 'border-blue-600 text-blue-600'
                      : 'border-transparent text-slate-500 hover:text-slate-800'
                  }`}
                >
                  Enter Reset Code
                </button>
                {config?.adminPasscodeConfigured && (
                  <button
                    type="button"
                    onClick={() => {
                      setForgotTab('admin-recover');
                      setError(null);
                      setSuccessMsg(null);
                    }}
                    className={`pb-2 border-b-2 transition-colors ${
                      forgotTab === 'admin-recover'
                        ? 'border-blue-600 text-blue-600'
                        : 'border-transparent text-slate-500 hover:text-slate-800'
                    }`}
                  >
                    Admin Passcode
                  </button>
                )}
              </div>
            </div>
          )}

          <form onSubmit={handleSubmit} className="mt-5 space-y-4">
            {(mode === 'register' || mode === 'bootstrap') && (
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Full Name</label>
                <input
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Dr. Aanya Sharma"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
                />
              </div>
            )}

            {mode !== 'forgot' && (
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Branch</label>
                <select
                  value={branch}
                  onChange={(e) => setBranch(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
                >
                  {availableBranches.map((b) => (
                    <option key={b} value={b}>
                      {b}
                    </option>
                  ))}
                  <option value="__custom__">Other (Custom Branch)</option>
                </select>
                {branch === '__custom__' && (
                  <input
                    type="text"
                    required
                    minLength={2}
                    maxLength={60}
                    value={customBranch}
                    onChange={(e) => setCustomBranch(e.target.value)}
                    placeholder="Enter branch name (e.g., Central Research)"
                    className="mt-2 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
                  />
                )}
              </div>
            )}

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                {mode === 'forgot' && forgotTab === 'admin-recover'
                  ? 'Account Email (User or Admin)'
                  : 'Email Address'}
              </label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="analyst@organization.org"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
              />
            </div>

            {mode === 'forgot' && forgotTab === 'request' && (
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Reason / Verification Note (Optional)
                </label>
                <textarea
                  rows={2}
                  value={resetReason}
                  onChange={(e) => setResetReason(e.target.value)}
                  placeholder="Device change or locked out after session expiry"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
                />
              </div>
            )}

            {mode === 'forgot' && forgotTab === 'complete-reset' && (
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  One-Time Reset Code (from Email)
                </label>
                <input
                  type="text"
                  required
                  value={resetToken}
                  onChange={(e) => setResetToken(e.target.value)}
                  placeholder="Paste the one-time reset code from your email"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
                />
              </div>
            )}

            {((mode !== 'forgot') ||
              (mode === 'forgot' && (forgotTab === 'complete-reset' || forgotTab === 'admin-recover'))) && (
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="block text-xs font-medium text-slate-700">
                    {mode === 'forgot' ? 'New Account Passcode' : 'Passcode'}
                  </label>
                  {(mode === 'login' || mode === 'admin-login') && (
                    <button
                      type="button"
                      onClick={() => void handleForgotPasswordClick()}
                      className="text-xs font-medium text-blue-600 hover:text-blue-700"
                    >
                      Forgot password?
                    </button>
                  )}
                </div>
                <div className="relative">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Minimum 8 chars (A-Z, a-z, 0-9)"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 pr-9 text-sm text-slate-900 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600"
                    aria-label={showPassword ? 'Hide passcode' : 'Show passcode'}
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
            )}

            {((mode === 'bootstrap' && (branchPasscodeRequired || (config && !config.hasAdminAccount))) ||
              (mode === 'forgot' && forgotTab === 'admin-recover')) && (
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  {mode === 'bootstrap'
                    ? branchPasscodeRequired
                      ? `Server Admin Passcode (${resolvedBranch})`
                      : `Set Unique Server Admin Passcode for ${resolvedBranch} (Optional)`
                    : 'Branch / Server Admin Passcode'}
                </label>
                <div className="relative">
                  <input
                    type={showPasscode ? 'text' : 'password'}
                    required={mode !== 'bootstrap' || branchPasscodeRequired}
                    minLength={mode === 'bootstrap' && !branchPasscodeRequired ? 8 : undefined}
                    value={passcode}
                    onChange={(e) => setPasscode(e.target.value)}
                    placeholder={
                      mode === 'bootstrap'
                        ? branchPasscodeRequired
                          ? `Enter passcode for ${resolvedBranch}`
                          : 'Min 8 chars, or leave blank to set later'
                        : "Enter the account's branch Server Admin Passcode"
                    }
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 pr-9 text-sm text-slate-900 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPasscode((v) => !v)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600"
                    aria-label={showPasscode ? 'Hide server passcode' : 'Show server passcode'}
                  >
                    {showPasscode ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
            )}

            {(mode === 'login' || mode === 'admin-login') && (
              <label className="flex items-center gap-2 text-xs text-slate-600">
                <input
                  type="checkbox"
                  checked={rememberMe}
                  onChange={(e) => setRememberMe(e.target.checked)}
                  className="rounded border-slate-300 text-blue-600 focus:ring-blue-500"
                />
                Keep session active for 30 days
              </label>
            )}

            {mode === 'register' && (
              <label className="flex items-start gap-2 text-xs text-slate-600">
                <input
                  type="checkbox"
                  checked={acceptTerms}
                  onChange={(e) => setAcceptTerms(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
                />
                <span>
                  I accept the Privacy Governance Policy and cumulative query auditing terms.
                </span>
              </label>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-lg bg-[#2563EB] px-4 py-2.5 text-sm font-medium text-white shadow-sm transition-colors hover:bg-blue-700 disabled:opacity-60"
            >
              {submitting
                ? 'Processing...'
                : mode === 'login'
                  ? 'Sign In to Workspace'
                  : mode === 'admin-login'
                    ? 'Sign In as Administrator'
                    : mode === 'register'
                      ? 'Create Analyst Account'
                      : mode === 'bootstrap'
                        ? 'Claim Administrator Access'
                        : forgotTab === 'request'
                          ? 'Send Password Reset Email'
                          : forgotTab === 'complete-reset'
                            ? 'Reset Password'
                            : 'Update User / Admin Passcode'}
            </button>
          </form>

          {config?.googleClientId && (mode === 'login' || mode === 'register') && (
            <div className="mt-5 pt-5 border-t border-slate-200">
              <p className="text-center text-xs text-slate-500 mb-3">Or continue with Google</p>
              <div ref={googleBtnRef} className="flex justify-center" />
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
