/**
 * Password reset request and confirmation (CP2).
 *
 * With `?token=` (or `#token=`) the page confirms a reset; without one it
 * requests a link. The response is always generic so the page never reveals
 * whether an account exists.
 */

import { useMemo, useState, type FormEvent, type ReactNode } from 'react';
import {
  AuthApiError,
  confirmPasswordReset,
  requestPasswordReset,
} from '../../api/auth.ts';
import { Link, navigate } from '../router.tsx';

function readResetToken(): string | null {
  const hash = new URLSearchParams(window.location.hash.replace(/^#/, ''));
  return hash.get('token') ?? new URLSearchParams(window.location.search).get('token');
}

export function ResetPasswordPage(): ReactNode {
  const token = useMemo(readResetToken, []);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmation, setConfirmation] = useState('');
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleRequest(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const result = await requestPasswordReset(email.trim());
      setMessage(result.message);
    } catch (caught) {
      setError(
        caught instanceof AuthApiError && caught.status === 429
          ? 'Too many attempts. Please wait and try again.'
          : 'Could not request a reset link. Please try again.'
      );
    } finally {
      setSubmitting(false);
    }
  }

  async function handleConfirm(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (!token) return;
    if (password.length < 12) {
      setError('Use at least 12 characters for your password.');
      return;
    }
    if (password !== confirmation) {
      setError('The passwords do not match.');
      return;
    }
    setError(null);
    setSubmitting(true);
    try {
      await confirmPasswordReset(token, password);
      navigate('/login', { replace: true });
    } catch (caught) {
      setError(
        caught instanceof AuthApiError && caught.status === 400
          ? 'This reset link is invalid or has expired.'
          : caught instanceof AuthApiError && caught.status === 429
            ? 'Too many attempts. Please wait and try again.'
            : 'Could not reset your password. Please try again.'
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="auth-page">
      <section className="auth-card" aria-labelledby="reset-title">
        <h1 id="reset-title" className="auth-title">
          {token ? 'Choose a new password' : 'Reset your password'}
        </h1>

        {token ? (
          <>
            <p className="auth-lede">
              Resetting your password signs you out everywhere.
            </p>
            <form className="auth-form" onSubmit={handleConfirm} noValidate>
              <label className="auth-field">
                <span>New password (12+ characters)</span>
                <input
                  type="password"
                  name="new_password"
                  autoComplete="new-password"
                  required
                  minLength={12}
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                />
              </label>
              <label className="auth-field">
                <span>Confirm new password</span>
                <input
                  type="password"
                  name="new_password_confirmation"
                  autoComplete="new-password"
                  required
                  value={confirmation}
                  onChange={(event) => setConfirmation(event.target.value)}
                />
              </label>

              {error && (
                <p className="auth-error" role="alert">
                  {error}
                </p>
              )}

              <button type="submit" className="auth-submit" disabled={submitting}>
                {submitting ? 'Updating…' : 'Update password'}
              </button>
            </form>
          </>
        ) : message ? (
          <p className="auth-message" role="status">
            {message}
          </p>
        ) : (
          <>
            <p className="auth-lede">
              Enter your email and we will send a reset link if an account exists.
            </p>
            <form className="auth-form" onSubmit={handleRequest} noValidate>
              <label className="auth-field">
                <span>Email</span>
                <input
                  type="email"
                  name="email"
                  autoComplete="username"
                  required
                  value={email}
                  onChange={(event) => setEmail(event.target.value)}
                />
              </label>

              {error && (
                <p className="auth-error" role="alert">
                  {error}
                </p>
              )}

              <button type="submit" className="auth-submit" disabled={submitting}>
                {submitting ? 'Sending…' : 'Send reset link'}
              </button>
            </form>
          </>
        )}

        <p className="auth-note">
          <Link to="/login">Back to sign in</Link>
        </p>
      </section>
    </div>
  );
}
