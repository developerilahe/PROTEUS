import { useState } from 'react';
import { ArrowLeft, LogIn } from 'lucide-react';
import { useAuth } from '../lib/auth-context.tsx';

interface SignInPageProps {
  pendingDomain?: string | null;
  onSuccess: () => void;
  onBackHome: () => void;
  showHeader?: boolean;
}

export function SignInPage({
  pendingDomain,
  onSuccess,
  onBackHome,
  showHeader = false,
}: SignInPageProps) {
  const { signInWithGoogle, authError, continueAsGuest } = useAuth();
  const [submitting, setSubmitting] = useState<boolean>(false);

  const handleGoogleSignIn = async () => {
    if (submitting) return;
    setSubmitting(true);
    try {
      const signedInUser = await signInWithGoogle();
      if (signedInUser) {
        onSuccess();
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleContinueAsGuest = () => {
    if (submitting) return;
    continueAsGuest();
    onSuccess();
  };

  return (
    <section className="signin-page" aria-label="Sign in to PROTEUS">
      {showHeader && (
        <header className="signin-page-header">
          <a
            href="/"
            className="voxel-wordmark"
            onClick={(e) => {
              e.preventDefault();
              onBackHome();
            }}
          >
            PROTEUS
          </a>
          <button
            type="button"
            className="signin-back-btn"
            onClick={onBackHome}
            disabled={submitting}
          >
            <ArrowLeft size={14} aria-hidden="true" />
            <span>Back to Home</span>
          </button>
        </header>
      )}

      <div className="signin-page-center">
        <div className="signin-card">
          <h1 className="signin-title">Sign in to continue</h1>
          <p className="signin-desc">
            {pendingDomain ? (
              <>
                Sign in with your Google account to launch the scan for{' '}
                <span className="signin-domain-mono">{pendingDomain}</span> and open your
                dashboard.
              </>
            ) : (
              'Sign in with your Google account to access your domain scanner dashboard, preferences, and saved scan history.'
            )}
          </p>

          {authError && <div className="signin-error">{authError}</div>}

          <button
            type="button"
            className="signin-google-btn"
            disabled={submitting}
            onClick={() => void handleGoogleSignIn()}
          >
            <LogIn size={16} aria-hidden="true" />
            <span>{submitting ? 'Connecting Google account…' : 'Sign in with Google'}</span>
          </button>

          <button
            type="button"
            className="signin-guest-btn"
            disabled={submitting}
            onClick={handleContinueAsGuest}
          >
            {pendingDomain
              ? `Continue without signing in & scan ${pendingDomain}`
              : 'Continue without signing in'}
          </button>
        </div>
      </div>
    </section>
  );
}
