/**
 * Global React error boundary.
 *
 * Requirements it satisfies:
 *   - a meaningful fallback instead of a blank page
 *   - a way out: retry, or return to a known-good route
 *   - no stack traces or internal messages shown to end users in production
 *   - developer diagnostics are preserved (console in every build, full
 *     detail on screen in development only)
 *   - the failure is never hidden: the UI states plainly that something broke
 *
 * The boundary carries the current pathname as `resetKey`. Navigating to a
 * different route therefore clears a captured failure — one bad page must not
 * permanently brick the application.
 */

import { Component, type ErrorInfo, type ReactNode } from 'react';
import { Link, SAFE_ROUTE } from './router.tsx';

interface ErrorBoundaryProps {
  children: ReactNode;
  /** Changing this value clears a captured failure. */
  resetKey: string;
}

interface ErrorBoundaryState {
  error: Error | null;
  componentStack: string | null;
  reference: string | null;
  resetKey: string;
}

function createReference(): string {
  const stamp = new Date().toISOString().replace(/[-:.TZ]/g, '').slice(0, 14);
  const entropy = Math.random().toString(36).slice(2, 6).toUpperCase();
  return `${stamp}-${entropy}`;
}

export class ErrorBoundary extends Component<
  ErrorBoundaryProps,
  ErrorBoundaryState
> {
  state: ErrorBoundaryState = {
    error: null,
    componentStack: null,
    reference: null,
    resetKey: this.props.resetKey,
  };

  static getDerivedStateFromError(error: Error): Partial<ErrorBoundaryState> {
    return { error };
  }

  static getDerivedStateFromProps(
    props: ErrorBoundaryProps,
    state: ErrorBoundaryState
  ): Partial<ErrorBoundaryState> | null {
    if (props.resetKey === state.resetKey) return null;
    return {
      resetKey: props.resetKey,
      error: null,
      componentStack: null,
      reference: null,
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    // Diagnostics are always retained — this is what a developer needs, and
    // what support quotes back using the on-screen reference.
    const reference = createReference();
    this.setState({ componentStack: info.componentStack ?? null, reference });
    console.error(`[PROTEUS] render failure (${reference})`, error, info);
  }

  private readonly handleRetry = (): void => {
    this.setState({ error: null, componentStack: null, reference: null });
  };

  render(): ReactNode {
    const { error, componentStack, reference } = this.state;
    const { children } = this.props;

    if (!error) return children;

    const isDev = Boolean(import.meta.env.DEV);

    return (
      <div className="error-boundary" role="alert">
        <div className="error-panel">
          <p className="error-eyebrow">Application error</p>
          <h1 className="error-title">This page could not be displayed</h1>
          <p className="error-body">
            PROTEUS hit an unexpected problem while rendering. Your scan data
            has not been altered. Try again, or return to the homepage.
          </p>

          <div className="error-actions">
            <button
              type="button"
              className="shell-btn is-primary"
              onClick={this.handleRetry}
            >
              Try again
            </button>
            <Link to={SAFE_ROUTE} className="shell-btn">
              Go to homepage
            </Link>
          </div>

          {reference && (
            <p className="state-body" data-testid="error-reference">
              Reference: <code>{reference}</code>
            </p>
          )}

          {isDev && (
            <details className="error-details">
              <summary>Developer details (development build only)</summary>
              <pre className="error-stack">
                {`${error.name}: ${error.message}${
                  componentStack ? `\n${componentStack}` : ''
                }`}
              </pre>
            </details>
          )}
        </div>
      </div>
    );
  }
}
