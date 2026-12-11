/**
 * Shared authenticated UI primitives (UIX-02).
 *
 * One implementation each for page headers, sections, buttons, tables,
 * status chips/banners, link tabs and drawers, so authenticated pages stop
 * re-implementing the same chrome per page. Empty/loading/error states live
 * in `./states.tsx`.
 *
 * Styling is scoped under `.app-shell` in `styles/app-shell.css`; public
 * pages never mount these components.
 */

import { useEffect, type ButtonHTMLAttributes, type ReactNode } from 'react';
import { Link } from '../router.tsx';

/* PageHeader ----------------------------------------------------------- */

interface PageHeaderProps {
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
  /**
   * Lengthy scope/explanation text. Rendered in a collapsed disclosure so
   * the honest wording stays available without dominating the page.
   */
  note?: ReactNode;
}

export function PageHeader({ title, description, actions, note }: PageHeaderProps): ReactNode {
  return (
    <header className="ui-page-header">
      <div className="ui-page-header-text">
        <h1 className="auth-title">{title}</h1>
        {description && <p className="auth-lede">{description}</p>}
        {note && (
          <details className="ui-page-note">
            <summary>About this workspace</summary>
            <p className="quiet-note">{note}</p>
          </details>
        )}
      </div>
      {actions && <div className="ui-page-header-actions">{actions}</div>}
    </header>
  );
}

/* Section -------------------------------------------------------------- */

interface SectionProps {
  title?: string;
  description?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  labelledBy?: string;
}

export function Section({ title, description, actions, children, labelledBy }: SectionProps): ReactNode {
  const headingId = labelledBy ?? (title ? `section-${title.toLowerCase().replace(/[^a-z0-9]+/g, '-')}` : undefined);
  return (
    <section className="ui-section" aria-labelledby={headingId}>
      {(title || actions) && (
        <div className="ui-section-head">
          {title && (
            <h2 id={headingId} className="auth-title ui-section-title">
              {title}
            </h2>
          )}
          {actions && <div className="ui-section-actions">{actions}</div>}
        </div>
      )}
      {description && <p className="quiet-note">{description}</p>}
      {children}
    </section>
  );
}

/* Button --------------------------------------------------------------- */

type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger';

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
}

export function Button({ variant = 'secondary', className, type = 'button', ...rest }: ButtonProps): ReactNode {
  return <button type={type} className={`ui-btn is-${variant}${className ? ` ${className}` : ''}`} {...rest} />;
}

/* Table ---------------------------------------------------------------- */

/** Scroll-contained data table using the shared `.app-table` styles. */
export function DataTable({ caption, children }: { caption?: ReactNode; children: ReactNode }): ReactNode {
  return (
    <div className="table-scroll">
      <table className="app-table">
        {caption && <caption className="quiet-note ui-table-caption">{caption}</caption>}
        {children}
      </table>
    </div>
  );
}

/* StatusChip / StatusBanner -------------------------------------------- */

export type StatusTone = 'neutral' | 'accent' | 'success' | 'warning' | 'danger' | 'muted';

/** Colour is never the only signal: callers pass a text label. */
export function StatusChip({ tone = 'neutral', children }: { tone?: StatusTone; children: ReactNode }): ReactNode {
  return (
    <span className="ui-chip" data-tone={tone}>
      {children}
    </span>
  );
}

interface StatusBannerProps {
  tone?: Exclude<StatusTone, 'muted'>;
  title?: string;
  children?: ReactNode;
}

export function StatusBanner({ tone = 'neutral', title, children }: StatusBannerProps): ReactNode {
  return (
    <div className="ui-banner" data-tone={tone} role={tone === 'danger' ? 'alert' : 'status'}>
      {title && <p className="ui-banner-title">{title}</p>}
      {children && <div className="ui-banner-body">{children}</div>}
    </div>
  );
}

/* Tabs (link-based, URL state — the existing scan-view pattern) -------- */

export interface TabItem {
  to: string;
  label: string;
  active?: boolean;
}

export function Tabs({ items, ariaLabel = 'Section views' }: { items: TabItem[]; ariaLabel?: string }): ReactNode {
  return (
    <nav className="ui-tabs" aria-label={ariaLabel}>
      {items.map((item) => (
        <Link
          key={item.to}
          to={item.to}
          className={`ui-tab${item.active ? ' is-active' : ''}`}
          ariaCurrent={item.active ? 'page' : undefined}
        >
          {item.label}
        </Link>
      ))}
    </nav>
  );
}

/* Drawer --------------------------------------------------------------- */

interface DrawerProps {
  open: boolean;
  onClose: () => void;
  label: string;
  children: ReactNode;
}

/**
 * Mobile navigation drawer. Closes on Escape and on route change (the
 * parent re-renders with a new key per route or listens itself); the
 * overlay is a real button so keyboard users can dismiss it.
 */
export function Drawer({ open, onClose, label, children }: DrawerProps): ReactNode {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div className="ui-drawer-root">
      <button type="button" className="ui-drawer-overlay" aria-label={`Close ${label}`} onClick={onClose} />
      <div className="ui-drawer" role="dialog" aria-modal="true" aria-label={label}>
        {children}
      </div>
    </div>
  );
}
