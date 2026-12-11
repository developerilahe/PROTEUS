/**
 * Authenticated application sidebar (UIX-02): the single navigation model
 * for every workspace route.
 *
 * One item list, three presentations:
 *   - expanded desktop sidebar (240px),
 *   - collapsed icon-only sidebar (68px, desktop),
 *   - mobile drawer content (always expanded).
 *
 * Every destination is an existing route or an existing section of one
 * (Alerts → the monitoring alert inbox). There are no placeholder items:
 * "Assets" is deferred until its aggregating page exists (UIX-03/04).
 */

import type { ReactNode } from 'react';
import {
  Activity,
  Bell,
  Briefcase,
  Building2,
  FileText,
  FlaskConical,
  History,
  LayoutDashboard,
  Link2,
  LogOut,
  PanelLeftClose,
  PanelLeftOpen,
  Settings,
  ShieldCheck,
  type LucideIcon,
} from 'lucide-react';
import { useAuth } from '../auth/AuthProvider.tsx';
import { OrganizationSwitcher } from '../organizations/OrganizationSwitcher.tsx';
import { Link, useLocation, useRoute, type RouteMatch } from '../router.tsx';

export interface AppNavItem {
  to: string;
  label: string;
  route: RouteMatch['name'];
  icon: LucideIcon;
  badge?: string;
  /** Section anchor within the route, when the item targets a section. */
  hash?: string;
}

export interface AppNavGroup {
  heading: string;
  items: AppNavItem[];
}

export const APP_NAV_GROUPS: AppNavGroup[] = [
  {
    heading: 'Workspace',
    items: [
      { to: '/dashboard', label: 'Overview', route: 'dashboard', icon: LayoutDashboard },
      { to: '/assets', label: 'Assets', route: 'assets', icon: ShieldCheck },
      { to: '/history', label: 'Investigations', route: 'history', icon: History },
      { to: '/cases', label: 'Cases', route: 'cases', icon: Briefcase },
      { to: '/monitoring', label: 'Monitoring', route: 'monitoring', icon: Activity },
      {
        to: '/monitoring#alert-inbox',
        label: 'Alerts',
        route: 'monitoring',
        icon: Bell,
        hash: '#alert-inbox',
      },
    ],
  },
  {
    heading: 'Intelligence',
    items: [
      { to: '/reports', label: 'Reports', route: 'reports', icon: FileText },
      {
        to: '/experimental-discovery',
        label: 'Research',
        route: 'experimental-discovery',
        icon: FlaskConical,
        badge: 'Experimental',
      },
    ],
  },
  {
    heading: 'Tools',
    items: [
      { to: '/tools/url-check', label: 'URL Check', route: 'url-check', icon: Link2 },
      { to: '/mail-shield', label: 'Mail Shield', route: 'mail-shield', icon: ShieldCheck },
    ],
  },
  {
    heading: 'Management',
    items: [
      { to: '/organizations', label: 'Organization', route: 'organizations', icon: Building2 },
      { to: '/settings', label: 'Settings', route: 'settings', icon: Settings },
    ],
  },
];

/** Human label per route, used for the top-bar breadcrumb. */
export const ROUTE_SECTION_LABELS: Partial<Record<RouteMatch['name'], string>> = {
  dashboard: 'Overview',
  assets: 'Assets',
  history: 'Investigations',
  cases: 'Cases',
  monitoring: 'Monitoring',
  reports: 'Reports',
  'experimental-discovery': 'Research',
  'url-check': 'URL Check',
  'mail-shield': 'Mail Shield',
  organizations: 'Organization',
  settings: 'Settings',
  scan: 'Investigation',
};

function isItemActive(item: AppNavItem, routeName: RouteMatch['name'], hash: string): boolean {
  if (item.route !== routeName) return false;
  if (item.hash) return hash === item.hash;
  // The plain Monitoring item yields to Alerts when the inbox anchor is set.
  if (item.route === 'monitoring') return hash !== '#alert-inbox';
  return true;
}

interface SidebarNavProps {
  collapsed?: boolean;
  onNavigate?: () => void;
}

export function SidebarNav({ collapsed = false, onNavigate }: SidebarNavProps): ReactNode {
  const route = useRoute();
  const { pathname } = useLocation();
  void pathname;
  const hash = typeof window !== 'undefined' ? window.location.hash : '';

  return (
    <nav className="app-sidebar-nav" aria-label="Workspace">
      {APP_NAV_GROUPS.map((group) => (
        <div className="app-sidebar-group" key={group.heading}>
          {!collapsed && (
            <p className="app-sidebar-group-title" aria-hidden="true">
              {group.heading}
            </p>
          )}
          <ul className="app-sidebar-list">
            {group.items.map((item) => {
              const Icon = item.icon;
              const active = isItemActive(item, route.name, hash);
              return (
                <li key={item.to}>
                  <Link
                    to={item.to}
                    className={`app-sidebar-link${active ? ' is-active' : ''}`}
                    ariaCurrent={active ? 'page' : undefined}
                    onNavigate={onNavigate}
                    title={collapsed ? item.label : undefined}
                  >
                    <Icon size={18} aria-hidden="true" className="app-sidebar-icon" />
                    {!collapsed && <span className="app-sidebar-label">{item.label}</span>}
                    {!collapsed && item.badge && (
                      <span className="app-sidebar-badge">{item.badge}</span>
                    )}
                  </Link>
                </li>
              );
            })}
          </ul>
        </div>
      ))}
    </nav>
  );
}

interface AppSidebarProps {
  collapsed: boolean;
  onToggleCollapsed: () => void;
  onNavigate?: () => void;
  /** Mobile drawer variant: shows a close affordance instead of collapse. */
  drawerVariant?: boolean;
  onCloseDrawer?: () => void;
}

export function AppSidebar({
  collapsed,
  onToggleCollapsed,
  onNavigate,
  drawerVariant = false,
  onCloseDrawer,
}: AppSidebarProps): ReactNode {
  const { user, signOut } = useAuth();
  const effectiveCollapsed = drawerVariant ? false : collapsed;

  return (
    <div className="app-sidebar-inner">
      <div className="app-sidebar-brandrow">
        <span className={`brand${effectiveCollapsed ? ' is-collapsed' : ''}`}>
          <span className="brand-mark" aria-hidden="true" />
          {!effectiveCollapsed && <span>PROTEUS</span>}
        </span>
        {drawerVariant ? (
          <button
            type="button"
            className="app-sidebar-iconbtn"
            aria-label="Close navigation"
            onClick={onCloseDrawer}
          >
            <PanelLeftClose size={18} aria-hidden="true" />
          </button>
        ) : (
          <button
            type="button"
            className="app-sidebar-iconbtn"
            aria-label={collapsed ? 'Expand navigation sidebar' : 'Collapse navigation sidebar'}
            aria-expanded={!collapsed}
            onClick={onToggleCollapsed}
          >
            {collapsed ? (
              <PanelLeftOpen size={18} aria-hidden="true" />
            ) : (
              <PanelLeftClose size={18} aria-hidden="true" />
            )}
          </button>
        )}
      </div>

      {!effectiveCollapsed && (
        <div className="app-sidebar-org">
          <OrganizationSwitcher />
        </div>
      )}

      <SidebarNav collapsed={effectiveCollapsed} onNavigate={onNavigate} />

      <div className="app-sidebar-footer">
        {user && !effectiveCollapsed && (
          <div className="app-sidebar-account">
            <p className="app-sidebar-account-name">{user.display_name ?? user.email}</p>
            <p className="app-sidebar-account-email">{user.email}</p>
          </div>
        )}
        {user && (
          <button
            type="button"
            className="app-sidebar-link app-sidebar-signout"
            title={effectiveCollapsed ? `Sign out (${user.email})` : undefined}
            aria-label={effectiveCollapsed ? `Sign out (${user.email})` : undefined}
            onClick={() => {
              void signOut().catch(() => undefined);
            }}
          >
            <LogOut size={18} aria-hidden="true" className="app-sidebar-icon" />
            {!effectiveCollapsed && <span className="app-sidebar-label">Sign out</span>}
          </button>
        )}
      </div>
    </div>
  );
}
