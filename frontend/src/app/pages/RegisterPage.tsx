/**
 * Invitation-only registration (CP2).
 *
 * The raw invitation token arrives in the URL fragment (`#invite=…`) so it is
 * never sent to the server in a request line or referrer, or in a query string.
 * It is also accepted from `?invite=` for links created by hand.
 */

import { useMemo, useState, type FormEvent, type ReactNode } from 'react';
import { AuthApiError } from '../../api/auth.ts';
import { Link, navigate } from '../router.tsx';
import { useAuth } from '../auth/AuthProvider.tsx';

export function readInvitationToken(): string | null {
  const hash = new URLSearchParams(window.location.hash.replace(/^#/, ''));
  return hash.get('invite') ?? new URLSearchParams(window.location.search).get('invite');
}

export function RegisterPage(): ReactNode {
  const { acceptInvite } = useAuth();
  const invitationToken = useMemo(readInvitationToken, []);
  const [email, setEmail] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [confirmation, setConfirmation] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (!invitationToken) return;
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
      await acceptInvite({
        token: invitationToken,
        email: email.trim(),
        password,
        display_name: displayName.trim() || undefined,
      });
      navigate('/dashboard', { replace: true });
    } catch (caught) {
      if (caught instanceof AuthApiError) {
        setError(
          caught.status === 400
            ? 'This invitation is invalid or has expired.'
            : caught.status === 409
              ? 'An account with this email already exists.'
              : caught.status === 429
                ? 'Too many attempts. Please wait and try again.'
                : caught.status === 503
                  ? 'Registration is temporarily unavailable.'
                  : caught.message
        );
      } else {
        setError('Registration failed. Please try again.');
      }
    } finally {
      setSubmitting(false);
    }
  }

  if (!invitationToken) {
    return (
      <div className="auth-page">
        <section className="auth-card" aria-labelledby="register-title">
          <h1 id="register-title" className="auth-title">
            Invitation required
          </h1>
          <p className="auth-lede">
            Registration is invite-only. Open the link from your PROTEUS invitation to
            create an account.
          </p>
          <p className="auth-note">
            Already have an account? <Link to="/login">Sign in</Link>.
          </p>
        </section>
      </div>
    );
  }

  return (
    <div className="auth-page">
      <section className="auth-card" aria-labelledby="register-title">
        <h1 id="register-title" className="auth-title">
          Create your account
        </h1>
        <p className="auth-lede">
          Use the email address your invitation was sent to.
        </p>

        <form className="auth-form" onSubmit={handleSubmit} noValidate>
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
          <label className="auth-field">
            <span>Display name (optional)</span>
            <input
              type="text"
              name="display_name"
              autoComplete="name"
              maxLength={120}
              value={displayName}
              onChange={(event) => setDisplayName(event.target.value)}
            />
          </label>
          <label className="auth-field">
            <span>Password (12+ characters)</span>
            <input
              type="password"
              name="password"
              autoComplete="new-password"
              required
              minLength={12}
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
          </label>
          <label className="auth-field">
            <span>Confirm password</span>
            <input
              type="password"
              name="password_confirmation"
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
            {submitting ? 'Creating account…' : 'Create account'}
          </button>
        </form>

        <p className="auth-note">
          Already have an account? <Link to="/login">Sign in</Link>.
        </p>
      </section>
    </div>
  );
}
