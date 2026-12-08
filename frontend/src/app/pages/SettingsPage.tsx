/** Authenticated settings: account information and typed preferences (CP6.2). */
import { useEffect, useState, type FormEvent, type ReactNode } from 'react';

import {
  fetchPreferences,
  savePreferences,
  type UserPreferences,
} from '../../api/preferences.ts';
import { FINDING_FILTERS } from '../../lib/filter.ts';
import { useAuth } from '../auth/AuthProvider.tsx';
import { AppLayout } from '../layouts/AppLayout.tsx';
import { SCAN_VIEWS } from '../scanViewState.ts';

const DEFAULT_FORM: UserPreferences = {
  preferred_view: 'view-triage',
  preferred_filter: 'ALL',
  launch_brand: '',
  launch_pass: 1,
  launch_online: false,
  launch_inspect: false,
};

function validate(form: UserPreferences): string | null {
  if (!(SCAN_VIEWS as readonly string[]).includes(form.preferred_view)) {
    return 'Choose a supported scan view.';
  }
  if (!FINDING_FILTERS.some((item) => item.id === form.preferred_filter)) {
    return 'Choose a supported risk filter.';
  }
  if (form.launch_brand.length > 120) return 'Brand is too long.';
  return null;
}

export function SettingsPage(): ReactNode {
  const { user } = useAuth();
  const [form, setForm] = useState<UserPreferences>(DEFAULT_FORM);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [storageAvailable, setStorageAvailable] = useState(true);

  useEffect(() => {
    let active = true;
    fetchPreferences()
      .then((response) => {
        if (!active) return;
        setForm(response.preferences);
        setStorageAvailable(response.storage_available);
        if (!response.storage_available) {
          setNotice('Preference storage is not deployed here; defaults are shown.');
        }
      })
      .catch((caught: unknown) => {
        if (active) setError(caught instanceof Error ? caught.message : 'Could not load preferences.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  async function handleSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setError(null);
    setNotice(null);
    const invalid = validate(form);
    if (invalid) {
      setError(invalid);
      return;
    }
    setSaving(true);
    try {
      const saved = await savePreferences(form);
      setForm(saved.preferences);
      setNotice('Preferences saved.');
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Could not save preferences.');
    } finally {
      setSaving(false);
    }
  }

  const update = <K extends keyof UserPreferences>(key: K, value: UserPreferences[K]) =>
    setForm((previous) => ({ ...previous, [key]: value }));

  return (
    <AppLayout context="Settings">
      <div className="app-page app-page--narrow">
      <section className="auth-card settings-card" aria-labelledby="settings-title">
        <h1 id="settings-title" className="auth-title">Settings</h1>
        <p className="auth-lede">Account information and personal scan preferences.</p>

        <div className="settings-account">
          <span className="settings-label">Signed in as</span>
          <span className="settings-value">{user?.display_name || user?.email || 'Account'}</span>
          {user?.display_name && <span className="settings-meta">{user.email}</span>}
        </div>

        {loading && <p className="auth-note" role="status">Loading preferences…</p>}

        {!loading && (
          <form className="auth-form" onSubmit={(event) => void handleSubmit(event)} noValidate>
            <label className="auth-field">
              <span>Default scan view</span>
              <select
                value={form.preferred_view}
                onChange={(event) => update('preferred_view', event.target.value)}
              >
                {SCAN_VIEWS.filter((view) => view !== 'view-report').map((view) => (
                  <option key={view} value={view}>{view.replace('view-', '')}</option>
                ))}
              </select>
            </label>
            <label className="auth-field">
              <span>Default risk filter</span>
              <select
                value={form.preferred_filter}
                onChange={(event) => update('preferred_filter', event.target.value)}
              >
                {FINDING_FILTERS.map((item) => (
                  <option key={item.id} value={item.id}>{item.label}</option>
                ))}
              </select>
            </label>
            <label className="auth-field">
              <span>Preferred launch domain</span>
              <input
                type="text"
                maxLength={120}
                value={form.launch_brand}
                onChange={(event) => update('launch_brand', event.target.value)}
              />
            </label>
            <label className="auth-field">
              <span>Scan pass</span>
              <select
                value={form.launch_pass}
                onChange={(event) =>
                  update('launch_pass', Number(event.target.value) === 2 ? 2 : 1)
                }
              >
                <option value={1}>Single pass</option>
                <option value={2}>Two passes</option>
              </select>
            </label>
            <label className="auth-check">
              <input
                type="checkbox"
                checked={form.launch_online}
                onChange={(event) => update('launch_online', event.target.checked)}
              />
              <span>Enable live lookups by default</span>
            </label>
            <label className="auth-check">
              <input
                type="checkbox"
                checked={form.launch_inspect}
                onChange={(event) => update('launch_inspect', event.target.checked)}
              />
              <span>Enable website inspection by default</span>
            </label>

            {error && <p className="auth-error" role="alert">{error}</p>}
            {notice && <p className="auth-note" role="status">{notice}</p>}
            {!storageAvailable && (
              <p className="auth-note">Server-side storage requires migration 0010 on this environment.</p>
            )}

            <button type="submit" className="auth-submit" disabled={saving || !storageAvailable}>
              {saving ? 'Saving…' : 'Save preferences'}
            </button>
          </form>
        )}
      </section>
      </div>
    </AppLayout>
  );
}
