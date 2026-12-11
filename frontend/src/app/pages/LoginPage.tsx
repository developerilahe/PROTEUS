/** Sign-in page for existing accounts (CP2). */

import { useState, type FormEvent, type ReactNode } from 'react';
import { AuthApiError } from '../../api/auth.ts';
import { Link, navigate, useLocation } from '../router.tsx';
import { useAuth } from '../auth/AuthProvider.tsx';
import { safeReturnPath } from '../scanViewState.ts';

export function LoginPage(): ReactNode {
  const { signIn } = useAuth();
  const { search } = useLocation();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await signIn(email.trim(), password);
      const requested = safeReturnPath(new URLSearchParams(search).get('next'));
      navigate(requested && requested !== '/login' ? requested : '/dashboard', { replace: true });
    } catch (caught) {
      if (caught instanceof AuthApiError) {
        setError(
          caught.status === 429
            ? 'Too many attempts. Please wait and try again.'
            : caught.status === 503
              ? 'Sign-in is temporarily unavailable.'
              : 'Invalid email or password.'
        );
      } else {
        setError('Sign-in failed. Please try again.');
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="auth-page">
      <section className="auth-card" aria-labelledby="login-title">
        <h1 id="login-title" className="auth-title">
          Sign in
        </h1>
        <p className="auth-lede">Access your PROTEUS workspace.</p>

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
            <span>Password</span>
            <input
              type="password"
              name="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
          </label>

          {error && (
            <p className="auth-error" role="alert">
              {error}
            </p>
          )}

          <button type="submit" className="auth-submit" disabled={submitting}>
            {submitting ? 'Signing in…' : 'Sign in'}
          </button>
        </form>

        <p className="auth-note">
          <Link to="/reset-password">Forgot your password?</Link>
        </p>
        <p className="auth-note">
          Registration is invite-only. Use the link in your invitation.
        </p>
      </section>
    </div>
  );
}
