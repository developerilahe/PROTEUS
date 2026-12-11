/**
 * Shared page-level state primitives: loading skeletons, empty states and
 * API error states.
 *
 * These exist so every surface answers the same four questions the same way —
 * loading, nothing here, something failed, here is what to do next. Domain
 * intelligence rendering stays in the workbench; these are layout chrome.
 *
 * `ErrorState` never swallows a failure: it always names the operation that
 * failed and keeps the underlying message available to developers.
 */

import type { ReactNode } from 'react';

interface SkeletonProps {
  /** Number of placeholder lines. */
  lines?: number;
  className?: string;
  label?: string;
}

export function Skeleton({ lines = 3, className, label }: SkeletonProps): ReactNode {
  return (
    <div
      className={className}
      role="status"
      aria-live="polite"
      aria-busy="true"
      aria-label={label ?? 'Loading'}
    >
      <span className="sr-only">{label ?? 'Loading'}</span>
      {Array.from({ length: lines }, (_, index) => (
        <span
          key={index}
          className={`skeleton skeleton-line${index === 0 ? ' is-lg' : ''}`}
          aria-hidden="true"
        />
      ))}
    </div>
  );
}

export type EmptyStateKind =
  | 'no-records'
  | 'not-configured'
  | 'disabled'
  | 'not-collected'
  | 'unavailable'
  | 'error'
  | 'forbidden';

/**
 * Canonical captions per kind. Missing evidence is described, never upgraded
 * to a clean result: "not collected" and "unavailable" stay distinct from
 * "no records" (a completed query that returned nothing).
 */
export const EMPTY_STATE_KIND_LABELS: Record<EmptyStateKind, string> = {
  'no-records': 'No records',
  'not-configured': 'Not configured',
  disabled: 'Disabled',
  'not-collected': 'Not collected',
  unavailable: 'Unavailable',
  error: 'Request failed',
  forbidden: 'Insufficient permissions',
};

interface EmptyStateProps {
  title: string;
  description?: ReactNode;
  icon?: ReactNode;
  action?: ReactNode;
  compact?: boolean;
  /** Why this state occurred, semantically. Defaults to a plain block. */
  kind?: EmptyStateKind;
  /**
   * Technical explanation kept available but out of the primary reading flow
   * (rendered in a collapsed "Details" disclosure). Meaning is preserved.
   */
  detail?: ReactNode;
}

export function EmptyState({
  title,
  description,
  icon,
  action,
  compact,
  kind,
  detail,
}: EmptyStateProps): ReactNode {
  return (
    <div className={`state-block${compact ? ' is-compact' : ''}`} data-kind={kind}>
      {icon && <span className="state-icon">{icon}</span>}
      {kind && <p className="state-kind">{EMPTY_STATE_KIND_LABELS[kind]}</p>}
      <p className="state-title">{title}</p>
      {description && <p className="state-body">{description}</p>}
      {action && <div className="state-actions">{action}</div>}
      {detail && (
        <details className="state-detail">
          <summary>Details</summary>
          <div className="state-detail-body">{detail}</div>
        </details>
      )}
    </div>
  );
}

/** Labelled loading region: the shell's standard in-page loading state. */
export function LoadingSkeleton(props: SkeletonProps): ReactNode {
  return <Skeleton label={props.label ?? 'Loading'} {...props} />;
}

interface ErrorStateProps {
  /** What failed, phrased for a person: "Could not load scan results". */
  title: string;
  description?: ReactNode;
  /** Raw message. Rendered only in development so prod users never see it. */
  detail?: string;
  onRetry?: () => void;
  retryLabel?: string;
  action?: ReactNode;
  compact?: boolean;
}

export function ErrorState({
  title,
  description,
  detail,
  onRetry,
  retryLabel = 'Try again',
  action,
  compact,
}: ErrorStateProps): ReactNode {
  const isDev = Boolean(import.meta.env.DEV);

  return (
    <div
      className={`state-block state-error${compact ? ' is-compact' : ''}`}
      role="alert"
    >
      <span className="state-icon" aria-hidden="true">
        !
      </span>
      <p className="state-title">{title}</p>
      {description && <p className="state-body">{description}</p>}
      <div className="state-actions">
        {onRetry && (
          <button type="button" className="shell-btn is-primary" onClick={onRetry}>
            {retryLabel}
          </button>
        )}
        {action}
      </div>
      {isDev && detail && (
        <details className="error-details">
          <summary>Developer detail (development build only)</summary>
          <pre className="error-stack">{detail}</pre>
        </details>
      )}
    </div>
  );
}
