import { useRef, useState } from 'react';
import {
  AlertCircle,
  Camera,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Trash2,
  UserCircle,
} from 'lucide-react';
import { apiFetch } from '../api/client.ts';
import type { AuthUser } from '../types/leaklock.ts';

interface ProfileViewProps {
  user: AuthUser;
  onUserUpdated: (user: AuthUser) => void;
  onNavigateAdmin: () => void;
}

function resizeImageToJpegDataUrl(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error('Failed to read image file.'));
    reader.onload = () => {
      const img = new Image();
      img.onerror = () => reject(new Error('Unsupported or corrupted image file.'));
      img.onload = () => {
        const size = 256;
        const canvas = document.createElement('canvas');
        canvas.width = size;
        canvas.height = size;
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          reject(new Error('Canvas rendering unavailable.'));
          return;
        }
        const scale = Math.max(size / img.width, size / img.height);
        const w = img.width * scale;
        const h = img.height * scale;
        const dx = (size - w) / 2;
        const dy = (size - h) / 2;
        ctx.drawImage(img, dx, dy, w, h);
        resolve(canvas.toDataURL('image/jpeg', 0.85));
      };
      img.src = String(reader.result);
    };
    reader.readAsDataURL(file);
  });
}

export function ProfileView({ user, onUserUpdated, onNavigateAdmin }: ProfileViewProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [fullName, setFullName] = useState(user.fullName);
  const [savingProfile, setSavingProfile] = useState(false);
  const [profileMsg, setProfileMsg] = useState<string | null>(null);
  const [profileErr, setProfileErr] = useState<string | null>(null);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [showPasscodes, setShowPasscodes] = useState(false);
  const [savingPasscode, setSavingPasscode] = useState(false);
  const [passcodeMsg, setPasscodeMsg] = useState<string | null>(null);
  const [passcodeErr, setPasscodeErr] = useState<string | null>(null);

  async function handleProfileSave(e: React.FormEvent) {
    e.preventDefault();
    setSavingProfile(true);
    setProfileMsg(null);
    setProfileErr(null);
    try {
      const res = await apiFetch<{ user: AuthUser }>('/api/auth/profile', {
        method: 'PATCH',
        body: JSON.stringify({ fullName }),
      });
      onUserUpdated(res.user);
      setProfileMsg('Profile details saved.');
    } catch (err) {
      setProfileErr(err instanceof Error ? err.message : 'Unable to save profile.');
    } finally {
      setSavingProfile(false);
    }
  }

  async function handleFileSelected(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setProfileMsg(null);
    setProfileErr(null);

    if (!['image/png', 'image/jpeg', 'image/webp'].includes(file.type)) {
      setProfileErr('Please select a PNG, JPEG, or WebP photo.');
      return;
    }

    setSavingProfile(true);
    try {
      const dataUrl = await resizeImageToJpegDataUrl(file);
      const res = await apiFetch<{ user: AuthUser }>('/api/auth/profile', {
        method: 'PATCH',
        body: JSON.stringify({ avatarUrl: dataUrl }),
      });
      onUserUpdated(res.user);
      setProfileMsg('Profile photo updated.');
    } catch (err) {
      setProfileErr(err instanceof Error ? err.message : 'Unable to upload profile photo.');
    } finally {
      setSavingProfile(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  }

  async function handleRemovePhoto() {
    setSavingProfile(true);
    setProfileMsg(null);
    setProfileErr(null);
    try {
      const res = await apiFetch<{ user: AuthUser }>('/api/auth/profile', {
        method: 'PATCH',
        body: JSON.stringify({ avatarUrl: '' }),
      });
      onUserUpdated(res.user);
      setProfileMsg('Profile photo removed.');
    } catch (err) {
      setProfileErr(err instanceof Error ? err.message : 'Unable to remove profile photo.');
    } finally {
      setSavingProfile(false);
    }
  }

  async function handleAdminPasscodeChange(e: React.FormEvent) {
    e.preventDefault();
    setSavingPasscode(true);
    setPasscodeMsg(null);
    setPasscodeErr(null);
    try {
      const res = await apiFetch<{ message: string }>('/api/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ currentPassword, newPassword }),
      });
      setPasscodeMsg(res.message);
      setCurrentPassword('');
      setNewPassword('');
    } catch (err) {
      setPasscodeErr(err instanceof Error ? err.message : 'Unable to update passcode.');
    } finally {
      setSavingPasscode(false);
    }
  }

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm space-y-5">
        <div>
          <h2 className="font-display text-base font-semibold text-slate-900">Identity & Avatar</h2>
          <p className="text-xs text-slate-500">
            Update your analyst display name or upload a custom profile photo.
          </p>
        </div>

        <div className="flex items-center gap-4">
          {user.avatarUrl ? (
            <img
              src={user.avatarUrl}
              alt={user.fullName}
              className="h-16 w-16 rounded-full border border-slate-200 object-cover shrink-0"
            />
          ) : (
            <div className="flex h-16 w-16 items-center justify-center rounded-full border border-slate-200 bg-slate-100 text-slate-400 shrink-0">
              <UserCircle className="h-10 w-10" />
            </div>
          )}

          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <input
                ref={fileInputRef}
                type="file"
                accept="image/png,image/jpeg,image/webp"
                onChange={handleFileSelected}
                className="hidden"
              />
              <button
                type="button"
                disabled={savingProfile}
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <Camera className="h-3.5 w-3.5" />
                Upload Photo
              </button>
              {user.avatarUrl && (
                <button
                  type="button"
                  disabled={savingProfile}
                  onClick={handleRemovePhoto}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-rose-200 bg-white px-3 py-1.5 text-xs font-medium text-rose-700 hover:bg-rose-50"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Remove Photo
                </button>
              )}
            </div>
            <p className="text-[11px] text-slate-500">
              PNG, JPEG, or WebP · Automatically cropped to 256×256 JPEG.
            </p>
          </div>
        </div>

        {profileErr && (
          <div className="flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800">
            <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
            <span>{profileErr}</span>
          </div>
        )}

        {profileMsg && (
          <div className="flex items-start gap-2 rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800">
            <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" />
            <span>{profileMsg}</span>
          </div>
        )}

        <form onSubmit={handleProfileSave} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">Full Name</label>
            <input
              type="text"
              required
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-3">
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
              <span className="text-slate-500">Email</span>
              <p className="mt-0.5 font-medium text-slate-900 truncate">{user.email}</p>
            </div>
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
              <span className="text-slate-500">Assigned Role</span>
              <p className="mt-0.5 font-medium text-slate-900">{user.role}</p>
            </div>
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
              <span className="text-slate-500">Assigned Branch</span>
              <p className="mt-0.5 font-medium text-slate-900 truncate">
                {user.branch || 'Headquarters'}
              </p>
            </div>
          </div>

          <button
            type="submit"
            disabled={savingProfile}
            className="rounded-lg bg-[#2563EB] px-4 py-2 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-60"
          >
            {savingProfile ? 'Saving...' : 'Save Profile'}
          </button>
        </form>
      </div>

      {user.role === 'Admin' ? (
        <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm space-y-5">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900">
                Administrator Passcode Security
              </h2>
              <p className="text-xs text-slate-500">
                Update your personal Administrator login passcode or manage user passcodes in Admin Console.
              </p>
            </div>
            <KeyRound className="h-5 w-5 text-blue-600 shrink-0" />
          </div>

          {passcodeErr && (
            <div className="flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800">
              <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{passcodeErr}</span>
            </div>
          )}

          {passcodeMsg && (
            <div className="flex items-start gap-2 rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800">
              <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{passcodeMsg}</span>
            </div>
          )}

          <form onSubmit={handleAdminPasscodeChange} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Current Passcode
              </label>
              <div className="relative">
                <input
                  type={showPasscodes ? 'text' : 'password'}
                  required
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 pr-9 text-sm text-slate-900 focus:border-blue-500 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowPasscodes((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600"
                >
                  {showPasscodes ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                New Passcode
              </label>
              <input
                type={showPasscodes ? 'text' : 'password'}
                required
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder="Minimum 8 chars (A-Z, a-z, 0-9)"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <button
                type="submit"
                disabled={savingPasscode}
                className="rounded-lg bg-[#2563EB] px-4 py-2 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-60"
              >
                {savingPasscode ? 'Updating...' : 'Update Admin Passcode'}
              </button>
              <button
                type="button"
                onClick={onNavigateAdmin}
                className="text-xs font-medium text-blue-600 hover:text-blue-700"
              >
                Manage All User Passcodes →
              </button>
            </div>
          </form>
        </div>
      ) : (
        <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm space-y-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-slate-100 text-slate-600">
              <Lock className="h-4 w-4" />
            </div>
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900">Passcode Policy</h2>
              <p className="text-xs text-slate-500">Administrator-governed credential rotation</p>
            </div>
          </div>
          <p className="text-xs leading-relaxed text-slate-600">
            Self-service passcode modifications are restricted for standard analyst accounts. Only an
            Administrator can update or reset account passcodes from the Admin Console.
          </p>
        </div>
      )}
    </div>
  );
}
