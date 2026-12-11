// UIX-02: authenticated application shell — sidebar navigation, collapse,
// mobile drawer, org switching, route preservation, public/auth separation.
// Source assertions follow the existing node:test style.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

function source(path) {
  return readFileSync(new URL(path, import.meta.url), 'utf8');
}

const sidebar = () => source('../src/app/layouts/AppSidebar.tsx');
const layout = () => source('../src/app/layouts/AppLayout.tsx');
const router = () => source('../src/app/router.tsx');
const app = () => source('../src/App.tsx');
const shellCss = () => source('../src/styles/app-shell.css');
const tokens = () => source('../src/styles/tokens.css');
const indexCss = () => source('../src/index.css');

test('sidebar navigation model: approved hierarchy, real destinations only', () => {
  const src = sidebar();
  for (const heading of ['Workspace', 'Intelligence', 'Tools', 'Management']) {
    assert.match(src, new RegExp(`heading: '${heading}'`), `missing nav group ${heading}`);
  }
  for (const to of [
    '/dashboard', '/history', '/cases', '/monitoring', '/monitoring#alert-inbox',
    '/reports', '/experimental-discovery', '/tools/url-check', '/mail-shield',
    '/organizations', '/settings',
  ]) {
    assert.ok(src.includes(`to: '${to}'`), `missing nav destination ${to}`);
  }
  // Assets was deferred in UIX-02 (no page); UIX-04 adds the real workspace.
  assert.match(src, /badge: 'Experimental'/);
  assert.match(src, /label: 'Overview'/);
  assert.match(src, /label: 'Investigations'/);
});

test('active route indicators follow the hand-rolled router', () => {
  const src = sidebar();
  assert.match(src, /ariaCurrent=\{active \? 'page' : undefined\}/);
  assert.match(src, /isItemActive\(item, route\.name, hash\)/);
  assert.match(src, /className=\{`app-sidebar-link\$\{active \? ' is-active' : ''\}`\}/);
  // Hash-aware: plain Monitoring yields to Alerts on #alert-inbox.
  assert.match(src, /hash !== '#alert-inbox'/);
});

test('sidebar collapse and expansion persist per browser', () => {
  const lay = layout();
  const side = sidebar();
  assert.match(lay, /proteus-sidebar-collapsed/);
  assert.match(lay, /window\.localStorage\.setItem\(COLLAPSED_STORAGE_KEY/);
  assert.match(lay, /is-sidebar-collapsed/);
  assert.match(side, /aria-expanded=\{!collapsed\}/);
  assert.match(side, /Expand navigation sidebar/);
  assert.match(side, /Collapse navigation sidebar/);
});

test('mobile drawer: dialog semantics, Escape closes, navigation closes', () => {
  const prim = source('../src/app/ui/primitives.tsx');
  assert.match(prim, /role="dialog" aria-modal="true"/);
  assert.match(prim, /event\.key === 'Escape'/);
  assert.match(prim, /Close \$\{label\}/);
  const lay = layout();
  assert.match(lay, /aria-haspopup="dialog"/);
  assert.match(lay, /aria-expanded=\{drawerOpen\}/);
  assert.match(lay, /setDrawerOpen\(false\)/);
  assert.match(lay, /\[route\.name/);
});

test('organization switching lives in the shell; account + sign-out are auth-gated', () => {
  const side = sidebar();
  assert.match(side, /<OrganizationSwitcher \/>/);
  assert.match(layout(), /<AppSidebar/);
  // Account block + sign-out render only for a signed-in user.
  assert.match(side, /\{user && !effectiveCollapsed && \(/);
  assert.match(side, /\{user && \(/);
  assert.match(side, /user\.email/);
  assert.match(side, /void signOut\(\)/);
});

test('existing routes preserved; Overview rename keeps /dashboard', () => {
  const r = router();
  for (const path of [
    '/', '/how-it-works', '/demo', '/dashboard', '/login', '/register',
    '/reset-password', '/organizations', '/mail-shield', '/history',
    '/monitoring', '/cases', '/settings', '/experimental-discovery',
  ]) {
    assert.ok(r.includes(`'${path}'`), `route ${path} missing`);
  }
  assert.ok(r.includes('([^/]+)'), 'dynamic /scan/:id segment missing');
  assert.match(r, /dashboard: 'Overview - PROTEUS'/);
  // Additive routes only.
  assert.match(r, /path === '\/reports'/);
  assert.match(r, /path === '\/tools\/url-check'/);
});

test('public versus authenticated layout separation is intact', () => {
  const pub = source('../src/app/layouts/PublicLayout.tsx');
  assert.match(pub, /SiteStickyHeader/);
  assert.doesNotMatch(layout(), /from '[^']*SiteStickyHeader/);
  assert.doesNotMatch(layout(), /from '\.\/SiteHeader/);
  assert.doesNotMatch(layout(), /SiteHeader/);
  // Public header content untouched.
  const header = source('../src/app/layouts/SiteHeader.tsx');
  assert.match(header, /How It Works/);
  assert.match(header, /Open scanner/);
  // Authenticated CSS is scoped to .app-shell.
  assert.match(shellCss(), /^\.app-shell \{/m);
  assert.doesNotMatch(shellCss(), /^body \{/m);
});

test('no legacy top-bar More menu in the new shell', () => {
  assert.doesNotMatch(layout(), /app-bar-more/);
  assert.doesNotMatch(sidebar(), /app-bar-more/);
  assert.doesNotMatch(layout(), /<SiteHeader/);
});

test('scan workspace views row preserved in the top bar', () => {
  const lay = layout();
  for (const label of ['Domains', 'Threat Map', 'OSINT', 'Changes', 'URL Check', 'Report']) {
    assert.ok(lay.includes(`'${label}'`), `missing workspace view ${label}`);
  }
  assert.match(lay, /route\.name === 'scan' && scanView/);
});

test('D7: top-bar AI entry point reserves the existing assistant (no parallel chat)', () => {
  assert.match(layout(), /app-topbar-ai/);
  assert.match(layout(), /requestAssistantOpen/);
  // UIX-05: the shell owns the chat mount.
  assert.match(layout(), /<ProteusBottomRightChat inShell \/>/);
  assert.match(app(), /'reports'/);
  assert.match(app(), /'url-check'/);
});

test('design tokens: UIX-02 palette added without altering public tokens', () => {
  const t = tokens();
  for (const [name, value] of [
    ['--app-bg', '#0b0e12'], ['--app-sidebar', '#101419'], ['--app-surface', '#141a21'],
    ['--app-elevated', '#1b222c'], ['--app-border', '#27313b'], ['--app-text', '#e2e8f0'],
    ['--app-text-dim', '#94a3b8'], ['--app-accent', '#38bdf8'],
  ]) {
    assert.ok(t.includes(`${name}: ${value}`), `missing token ${name}`);
  }
  // Public palette untouched.
  assert.match(t, /--bg: #07080a;/);
  assert.match(t, /--font-display:/);
  const idx = indexCss();
  const shellAt = idx.indexOf("styles/app-shell.css");
  const d3At = idx.indexOf("styles/d3-threat-map.css");
  assert.ok(shellAt > d3At, 'app-shell.css must load last');
});

test('authenticated typography: Plus Jakarta Sans in shell, mono preserved', () => {
  const css = shellCss();
  assert.match(css, /--font-display: var\(--app-font\)/);
  assert.match(css, /font-family: var\(--app-font\)/);
  assert.doesNotMatch(css, /--font-data:/);
  assert.match(tokens(), /--app-font: 'Plus Jakarta Sans'/);
});

test('shared components applied to Dashboard and Cases examples', () => {
  const dash = source('../src/app/pages/DashboardPage.tsx');
  assert.match(dash, /<PageHeader/);
  assert.match(dash, /<Section title="New scan"/);
  assert.match(dash, /<Section[\s\S]*?title="Recent investigations"/);
  assert.match(dash, /<EmptyState/);
  assert.match(dash, /kind="no-records"/);
  assert.match(dash, /<LoadingSkeleton/);
  assert.match(dash, /title="Overview"/);

  const cases = source('../src/app/pages/CasesPage.tsx');
  assert.match(cases, /<PageHeader/);
  assert.match(cases, /<Section title="Case queue"/);
  assert.match(cases, /<DataTable/);
  assert.match(cases, /<StatusChip/);
  assert.match(cases, /<StatusBanner/);
  assert.match(cases, /kind="no-records"/);
  // Preservation strings from the DIE-14 contract remain.
  assert.match(cases, /CASE_NONE_RECORDED/);
  assert.match(cases, /CASE_SCOPE_NOTE/);
  assert.match(cases, /Stable order/);
  assert.match(cases, /CASE_ENDPOINTS\.list/);
});

test('empty-state kinds cover the required semantic distinctions', () => {
  const states = source('../src/app/ui/states.tsx');
  for (const kind of ['no-records', 'not-configured', 'disabled', 'not-collected', 'unavailable', 'error', 'forbidden']) {
    assert.ok(states.includes(`'${kind}'`), `missing empty kind ${kind}`);
  }
  assert.match(states, /<details className="state-detail">/);
  assert.match(states, /LoadingSkeleton/);
});

test('new pages reuse existing endpoints/components, protected routes', () => {
  const reports = source('../src/app/pages/ReportsPage.tsx');
  assert.match(reports, /apiFetch\('\/api\/reports'/);
  assert.match(reports, /\/api\/reports\/\$\{encodeURIComponent\(report\.report_id\)\}\/pdf/);
  assert.match(reports, /kind="no-records"/);
  const urlCheck = source('../src/app/pages/UrlCheckPage.tsx');
  assert.match(urlCheck, /<UrlRiskEvaluator \/>/);
  const a = app();
  assert.match(a, /<ReportsPage \/>/);
  assert.match(a, /<UrlCheckPage \/>/);
  // Monitoring alerts anchor for the Alerts nav item.
  const mon = source('../src/app/pages/MonitoringPage.tsx');
  assert.match(mon, /id="alert-inbox"/);
  assert.match(mon, /#alert-inbox/);
});

test('keyboard and focus: skip link, focus-visible, Escape handling present', () => {
  assert.match(layout(), /Skip to main content/);
  assert.match(shellCss(), /:focus-visible/);
  assert.match(shellCss(), /prefers-reduced-motion/);
});
