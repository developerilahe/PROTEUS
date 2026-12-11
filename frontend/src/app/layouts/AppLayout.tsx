/**
 * Authenticated application layout (UIX-02): persistent sidebar + compact
 * contextual top bar + main content.
 *
 * Desktop (>=1025px): expanded/collapsed sidebar is part of the grid.
 * Tablet/mobile: sidebar becomes an overlay drawer from the top-bar menu.
 *
 * Public pages keep `PublicLayout`/`SiteStickyHeader`; nothing here renders
 * for them, and authenticated styles are scoped under `.app-shell`.
 */

import { useEffect, useState, type ReactNode } from 'react';
import { Menu, Sparkles } from 'lucide-react';
import { AppSidebar, ROUTE_SECTION_LABELS } from './AppSidebar.tsx';
import { Drawer } from '../ui/primitives.tsx';
import { Link, useRoute } from '../router.tsx';
import { requestAssistantOpen } from '../assistant/assistantBus.ts';
import { ProteusBottomRightChat } from '../../ProteusBottomRightChat.tsx';
import type { ScanView } from '../scanViewState.ts';

const WORKSPACE_VIEWS: ReadonlyArray<readonly [ScanView, string]> = [
  ['view-triage', 'Domains'],
  ['view-constellation', 'Threat Map'],
  ['view-osint', 'OSINT'],
  ['view-history', 'Changes'],
  ['view-url-risk', 'URL Check'],
  ['view-report', 'Report'],
];

const COLLAPSED_STORAGE_KEY = 'proteus-sidebar-collapsed';

function readCollapsedPreference(): boolean {
  try {
    return window.localStorage.getItem(COLLAPSED_STORAGE_KEY) === '1';
  } catch {
    return false;
  }
}

interface AppLayoutProps {
  children: ReactNode;
  /** Short label naming the current workspace context, e.g. a scan brand. */
  context?: string;
  scanView?: ScanView;
}

export function AppLayout({ children, context, scanView }: AppLayoutProps): ReactNode {
  const route = useRoute();
  const [collapsed, setCollapsed] = useState<boolean>(readCollapsedPreference);
  const [drawerOpen, setDrawerOpen] = useState(false);

  // Mobile drawer closes on navigation (same pattern the old app bar used).
  useEffect(() => {
    setDrawerOpen(false);
  }, [route.name, route.name === 'scan' ? route.scanId : '']);

  const toggleCollapsed = () => {
    setCollapsed((previous) => {
      const next = !previous;
      try {
        window.localStorage.setItem(COLLAPSED_STORAGE_KEY, next ? '1' : '0');
      } catch {
        // Storage unavailable: collapse still applies for this session.
      }
      return next;
    });
  };

  const sectionLabel =
    context ?? ROUTE_SECTION_LABELS[route.name] ?? 'Workspace';

  const scanId = route.name === 'scan' && scanView ? route.scanId : null;

  const openAssistant = () => {
    // Single visible AI entry point in the shell (UIX-02R): asks the existing
    // investigation-scoped panel to toggle via the shared bus. The panel
    // hides its own floating trigger while mounted inside .app-shell.
    requestAssistantOpen();
  };

  return (
    <div className={`app-shell${collapsed ? ' is-sidebar-collapsed' : ''}`}>
      <a className="skip-link" href="#main">
        Skip to main content
      </a>

      <aside className="app-sidebar" aria-label="Application">
        <AppSidebar collapsed={collapsed} onToggleCollapsed={toggleCollapsed} />
      </aside>

      <Drawer open={drawerOpen} onClose={() => setDrawerOpen(false)} label="Navigation">
        <div className="app-sidebar app-sidebar--drawer">
          <AppSidebar
            collapsed={false}
            onToggleCollapsed={() => undefined}
            drawerVariant
            onCloseDrawer={() => setDrawerOpen(false)}
            onNavigate={() => setDrawerOpen(false)}
          />
        </div>
      </Drawer>

      <div className="app-main-column">
        <header className="app-topbar">
          <button
            type="button"
            className="app-topbar-menu"
            aria-label="Open navigation menu"
            aria-expanded={drawerOpen}
            aria-haspopup="dialog"
            onClick={() => setDrawerOpen(true)}
          >
            <Menu size={20} aria-hidden="true" />
          </button>
          <nav className="app-breadcrumb" aria-label="Breadcrumb">
            <span className="app-breadcrumb-root">PROTEUS</span>
            <span className="app-breadcrumb-sep" aria-hidden="true">
              /
            </span>
            <span className="app-breadcrumb-current" aria-current="page">
              {sectionLabel}
            </span>
          </nav>
          <div className="app-topbar-spacer" />
          <button
            type="button"
            className="app-topbar-ai"
            onClick={openAssistant}
            title="Open the PROTEUS AI assistant for this workspace"
          >
            <Sparkles size={16} aria-hidden="true" />
            <span className="app-topbar-ai-label">AI assistant</span>
          </button>
        </header>

        {scanId && (
          <nav className="app-topbar-views" aria-label="Workspace views">
            {WORKSPACE_VIEWS.map(([view, label]) => {
              const query = new URLSearchParams(window.location.search);
              query.set('view', view);
              return (
                <Link
                  key={view}
                  to={`/scan/${encodeURIComponent(scanId)}?${query}`}
                  className={`app-topbar-view${scanView === view ? ' is-active' : ''}`}
                  ariaCurrent={scanView === view ? 'page' : undefined}
                >
                  {label}
                </Link>
              );
            })}
          </nav>
        )}

        <main id="main" className="layout-main" tabIndex={-1}>
          {children}
        </main>
      </div>

      {/* UIX-05: the shell owns the assistant mount. inShell suppresses the
          floating square; the top-bar button is the single entry point. */}
      <ProteusBottomRightChat inShell />
    </div>
  );
}
