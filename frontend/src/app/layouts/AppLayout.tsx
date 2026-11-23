/**
 * Main application layout: the shell that workspace routes render inside.
 *
 * It is intentionally separate from `PublicLayout` so Stage 2 can add the
 * authenticated surface (user menu, organisation switcher, invitations)
 * without touching any public page or the scanner itself. No account controls
 * are implemented yet — the slot exists in `SiteHeader`'s `app` variant and
 * nothing more.
 */

import type { ReactNode } from 'react';
import { SiteHeader } from './SiteHeader.tsx';

interface AppLayoutProps {
  children: ReactNode;
  /** Short label naming the current workspace context, e.g. a scan brand. */
  context?: string;
}

export function AppLayout({ children, context }: AppLayoutProps): ReactNode {
  return (
    <>
      <a className="skip-link" href="#main">
        Skip to main content
      </a>
      <SiteHeader variant="app" context={context} />
      <main id="main" className="layout-main" tabIndex={-1}>
        {children}
      </main>
    </>
  );
}
