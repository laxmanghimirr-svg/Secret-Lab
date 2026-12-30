import React, { useState } from 'react';
import { Eye, EyeOff, KeyRound, Lock, ShieldCheck, X } from 'lucide-react';
import {
  changeAdminPassword,
  loginUser,
  setupAdminAccount,
} from '../services/apiClient';
import type { AuthSessionResponse } from '../types/promptlab';

interface AuthGateProps {
  apiBaseUrl: string;
  setupRequired: boolean;
  envPasswordActive?: boolean;
  suggestedUsername?: string | null;
  notice?: string | null;
  onAuthenticated: (session: AuthSessionResponse) => void;
}

function getPasswordChecks(value: string) {
  return {
    length: value.length >= 10 && value.length <= 128,
    upper: /[A-Z]/.test(value),
    lower: /[a-z]/.test(value),
    digit: /\d/.test(value),
  };
}

export function AuthGate({
  apiBaseUrl,
  setupRequired,
  envPasswordActive = false,
  suggestedUsername,
  notice,
  onAuthenticated,
}: AuthGateProps) {
  const [username, setUsername] = useState(suggestedUsername || 'admin');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const checks = getPasswordChecks(password);
  const passwordStrong = checks.length && checks.upper && checks.lower && checks.digit;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    const trimmedUser = username.trim();
    if (!trimmedUser) {
      setError('Enter an administrator username.');
      return;
    }

    if (setupRequired) {
      if (!passwordStrong) {
        setError(
          'Password must be 10–128 characters and include uppercase, lowercase, and a number.'
        );
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
    } else if (!password) {
      setError('Enter your password.');
      return;
    }

    setSubmitting(true);
    try {
      const session = setupRequired
        ? await setupAdminAccount(apiBaseUrl, trimmedUser, password)
        : await loginUser(apiBaseUrl, trimmedUser, password);
      setPassword('');
      setConfirmPassword('');
      onAuthenticated(session);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Unable to complete authentication.'
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen bg-[#0B0D10] text-[#E6EAEF] flex items-center justify-center p-4">
      <div className="w-full max-w-md bg-[#0F1216] border border-[#232931] rounded-md p-6 shadow-xl">
        <div className="flex items-center gap-3 mb-5">
          <div className="w-9 h-9 rounded bg-[#13171C] border border-[#232931] flex items-center justify-center shrink-0">
            {setupRequired ? (
              <ShieldCheck className="w-4.5 h-4.5 text-[#22A86E]" />
            ) : (
              <Lock className="w-4.5 h-4.5 text-[#22A86E]" />
            )}
          </div>
          <div>
            <h1 className="text-base font-semibold tracking-tight text-[#E6EAEF]">
              {setupRequired ? 'Create Local Admin Account' : 'Sign In to Secret Lab'}
            </h1>
            <p className="text-xs text-[#9AA4B2]">
              {setupRequired
                ? 'One-time setup to protect your local workspace.'
                : 'Local authentication protects scans, history, and settings.'}
            </p>
          </div>
        </div>

        {notice && !error && (
          <div
            role="status"
            className="mb-4 px-3 py-2 text-xs rounded border border-[#2D3540] bg-[#13171C] text-[#C8D0DA]"
          >
            {notice}
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="mb-4 px-3 py-2 text-xs rounded border border-[#6E2C30] bg-[#241315] text-[#F2A6A8]"
          >
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label
              htmlFor="auth-username"
              className="block text-xs font-medium text-[#C8D0DA] mb-1.5"
            >
              Username
            </label>
            <input
              id="auth-username"
              type="text"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              disabled={submitting}
              className="w-full px-3 py-2 text-sm bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E] placeholder:text-[#5C6673]"
              placeholder="admin"
              required
            />
          </div>

          <div>
            <label
              htmlFor="auth-password"
              className="block text-xs font-medium text-[#C8D0DA] mb-1.5"
            >
              Password
            </label>
            <div className="relative">
              <input
                id="auth-password"
                type={showPassword ? 'text' : 'password'}
                autoComplete={setupRequired ? 'new-password' : 'current-password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                disabled={submitting}
                className="w-full pl-3 pr-9 py-2 text-sm bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E] placeholder:text-[#5C6673]"
                placeholder={setupRequired ? 'Minimum 10 characters' : 'Enter password'}
                required
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                className="absolute inset-y-0 right-0 px-2.5 flex items-center text-[#6B7685] hover:text-[#C8D0DA]"
              >
                {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>

          {setupRequired && (
            <>
              <div>
                <label
                  htmlFor="auth-confirm-password"
                  className="block text-xs font-medium text-[#C8D0DA] mb-1.5"
                >
                  Confirm Password
                </label>
                <input
                  id="auth-confirm-password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  disabled={submitting}
                  className="w-full px-3 py-2 text-sm bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E] placeholder:text-[#5C6673]"
                  placeholder="Re-enter password"
                  required
                />
              </div>

              <div className="grid grid-cols-2 gap-1.5 text-[11px] text-[#6B7685]">
                <span className={checks.length ? 'text-[#22A86E]' : ''}>
                  {checks.length ? '✓' : '·'} 10+ characters
                </span>
                <span className={checks.upper ? 'text-[#22A86E]' : ''}>
                  {checks.upper ? '✓' : '·'} Uppercase letter
                </span>
                <span className={checks.lower ? 'text-[#22A86E]' : ''}>
                  {checks.lower ? '✓' : '·'} Lowercase letter
                </span>
                <span className={checks.digit ? 'text-[#22A86E]' : ''}>
                  {checks.digit ? '✓' : '·'} At least one number
                </span>
              </div>
            </>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full py-2 px-4 text-sm font-semibold rounded bg-[#22A86E] hover:bg-[#2ABD7E] disabled:opacity-60 text-[#07110C] transition-colors"
          >
            {submitting
              ? setupRequired
                ? 'Creating Account...'
                : 'Signing In...'
              : setupRequired
                ? 'Create Admin Account'
                : 'Sign In'}
          </button>
        </form>

        <div className="mt-5 pt-4 border-t border-[#232931] text-[11px] text-[#6B7685] space-y-1">
          <p>
            Passwords are hashed with scrypt and stored locally in SQLite. Session tokens remain in memory only for this browser tab.
          </p>
          {envPasswordActive && !setupRequired && (
            <p className="text-[#9AA4B2]">
              Environment override active: password is read from <span className="font-mono">SECRET_LAB_ADMIN_PASSWORD</span>.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}

interface ChangePasswordModalProps {
  apiBaseUrl: string;
  username: string;
  envPasswordActive?: boolean;
  onClose: () => void;
}

export function ChangePasswordModal({
  apiBaseUrl,
  username,
  envPasswordActive = false,
  onClose,
}: ChangePasswordModalProps) {
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const checks = getPasswordChecks(newPassword);
  const passwordStrong = checks.length && checks.upper && checks.lower && checks.digit;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSuccess(null);

    if (!passwordStrong) {
      setError('New password must be 10–128 characters with uppercase, lowercase, and a number.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('New passwords do not match.');
      return;
    }

    setSaving(true);
    try {
      const res = await changeAdminPassword(apiBaseUrl, currentPassword, newPassword);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setSuccess(res.message || 'Password updated.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update password.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="change-password-title"
    >
      <div className="w-full max-w-sm bg-[#0F1216] border border-[#232931] rounded-md p-5">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-[#22A86E]" />
            <h2 id="change-password-title" className="text-sm font-semibold text-[#E6EAEF]">
              Change Password
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close dialog"
            className="text-[#6B7685] hover:text-[#E6EAEF] p-1 rounded"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <p className="text-xs text-[#9AA4B2] mb-4">
          Signed in as <span className="font-mono text-[#E6EAEF]">{username}</span>.
        </p>

        {envPasswordActive ? (
          <div className="text-xs text-[#C8D0DA] bg-[#13171C] border border-[#232931] rounded p-3">
            Password is managed by <span className="font-mono">SECRET_LAB_ADMIN_PASSWORD</span> in your environment. Update it in <span className="font-mono">.env</span> and restart Secret Lab.
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-3">
            {error && (
              <div className="px-3 py-2 text-xs rounded border border-[#6E2C30] bg-[#241315] text-[#F2A6A8]">
                {error}
              </div>
            )}
            {success && (
              <div className="px-3 py-2 text-xs rounded border border-[#205A40] bg-[#10241A] text-[#7BE0AE]">
                {success}
              </div>
            )}
            <div>
              <label className="block text-xs text-[#C8D0DA] mb-1">Current Password</label>
              <input
                type="password"
                autoComplete="current-password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                className="w-full px-3 py-1.5 text-sm bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E]"
                required
              />
            </div>
            <div>
              <label className="block text-xs text-[#C8D0DA] mb-1">New Password</label>
              <input
                type="password"
                autoComplete="new-password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="w-full px-3 py-1.5 text-sm bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E]"
                required
              />
            </div>
            <div>
              <label className="block text-xs text-[#C8D0DA] mb-1">Confirm New Password</label>
              <input
                type="password"
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="w-full px-3 py-1.5 text-sm bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E]"
                required
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={onClose}
                className="px-3 py-1.5 text-xs rounded border border-[#232931] text-[#C8D0DA] hover:bg-[#191F26]"
              >
                Close
              </button>
              <button
                type="submit"
                disabled={saving}
                className="px-3 py-1.5 text-xs font-semibold rounded bg-[#22A86E] hover:bg-[#2ABD7E] text-[#07110C] disabled:opacity-60"
              >
                {saving ? 'Updating...' : 'Update Password'}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
