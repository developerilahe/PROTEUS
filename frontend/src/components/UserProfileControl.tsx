import { useEffect, useState } from 'react';
import { LogOut, Trash2, User, X } from 'lucide-react';
import { useAccount } from '../lib/account-context.tsx';
import { useAuth } from '../lib/auth-context.tsx';

function getInitials(name: string | null | undefined, email: string | null | undefined): string {
  const source = (name || email || '').trim();
  if (!source) return 'U';
  const parts = source.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return source.slice(0, 2).toUpperCase();
}

function safeAvatarUrl(url: string | null | undefined): string | null {
  if (!url) return null;
  try {
    const parsed = new URL(url);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.href;
    }
  } catch {
    return null;
  }
  return null;
}

export function UserProfileButton({ compact = false }: { compact?: boolean }) {
  const { user } = useAuth();
  const { openProfileModal } = useAccount();
  const [imgFailed, setImgFailed] = useState(false);

  useEffect(() => {
    setImgFailed(false);
  }, [user?.photoURL]);

  if (!user) return null;

  const avatar = !imgFailed ? safeAvatarUrl(user.photoURL) : null;
  const initials = getInitials(user.displayName, user.email);
  const label = user.displayName || user.email || 'Account profile';

  return (
    <button
      type="button"
      className={`proteus-user-btn ${compact ? 'is-compact' : ''}`}
      onClick={() => openProfileModal('preferences')}
      aria-label={`Open account profile for ${label}`}
      title={label}
    >
      {avatar ? (
        <img
          src={avatar}
          alt=""
          className="proteus-user-avatar"
          referrerPolicy="no-referrer"
          onError={() => setImgFailed(true)}
        />
      ) : (
        <span className="proteus-user-initials" aria-hidden="true">
          {initials || <User size={14} />}
        </span>
      )}
    </button>
  );
}

export function UserProfileModal() {
  const { user, signOutUser } = useAuth();
  const {
    preferences,
    savingPrefs,
    savePreferences,
    savedScans,
    deleteSavedScan,
    profileOpen,
    setProfileOpen,
    profileTab,
    setProfileTab,
    triggerLoadSavedScan,
  } = useAccount();

  const [imgFailed, setImgFailed] = useState(false);
  const [liveLookup, setLiveLookup] = useState(preferences.live_lookup_enabled);
  const [inspectWebsites, setInspectWebsites] = useState(preferences.inspect_websites_enabled);
  const [autoDrift, setAutoDrift] = useState(preferences.auto_drift_check);
  const [takedownChannel, setTakedownChannel] = useState(preferences.default_takedown_channel);
  const [allowlistCsv, setAllowlistCsv] = useState(preferences.allowlist_csv);
  const [saveNotice, setSaveNotice] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);

  useEffect(() => {
    setImgFailed(false);
  }, [user?.photoURL]);

  useEffect(() => {
    if (!profileOpen) return;
    setLiveLookup(preferences.live_lookup_enabled);
    setInspectWebsites(preferences.inspect_websites_enabled);
    setAutoDrift(preferences.auto_drift_check);
    setTakedownChannel(preferences.default_takedown_channel);
    setAllowlistCsv(preferences.allowlist_csv);
    setSaveNotice(null);
    setSaveError(null);
  }, [profileOpen, preferences]);

  useEffect(() => {
    if (!profileOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setProfileOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [profileOpen, setProfileOpen]);

  if (!user || !profileOpen) return null;

  const avatar = !imgFailed ? safeAvatarUrl(user.photoURL) : null;
  const initials = getInitials(user.displayName, user.email);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaveNotice(null);
    setSaveError(null);
    const res = await savePreferences({
      live_lookup_enabled: liveLookup,
      inspect_websites_enabled: inspectWebsites,
      auto_drift_check: autoDrift,
      default_takedown_channel: takedownChannel,
      allowlist_csv: allowlistCsv,
    });
    if (res.ok) {
      setSaveNotice('Preferences saved.');
    } else {
      setSaveError(res.error ?? 'Could not save preferences.');
    }
  };

  return (
    <div
      className="proteus-profile-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="proteus-profile-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) setProfileOpen(false);
      }}
    >
      <div className="proteus-profile-modal">
        <div className="proteus-profile-head">
          <div className="proteus-profile-identity">
            {avatar ? (
              <img
                src={avatar}
                alt=""
                className="proteus-profile-photo"
                referrerPolicy="no-referrer"
                onError={() => setImgFailed(true)}
              />
            ) : (
              <span className="proteus-profile-initials" aria-hidden="true">
                {initials}
              </span>
            )}
            <div className="proteus-profile-meta">
              <h2 id="proteus-profile-title" className="proteus-profile-name">
                {user.displayName || 'Account Profile'}
              </h2>
              <p className="proteus-profile-email">{user.email || 'Authenticated user'}</p>
            </div>
          </div>

          <div className="proteus-profile-head-actions">
            <button
              type="button"
              className="proteus-profile-signout"
              onClick={() => {
                setProfileOpen(false);
                void signOutUser();
              }}
            >
              <LogOut size={13} aria-hidden="true" />
              <span>Sign out</span>
            </button>
            <button
              type="button"
              className="proteus-profile-close"
              aria-label="Close profile dialog"
              onClick={() => setProfileOpen(false)}
            >
              <X size={16} aria-hidden="true" />
            </button>
          </div>
        </div>

        <div className="proteus-profile-tabs" role="tablist" aria-label="Account sections">
          <button
            type="button"
            role="tab"
            aria-selected={profileTab === 'preferences'}
            className={`proteus-profile-tab ${profileTab === 'preferences' ? 'is-active' : ''}`}
            onClick={() => setProfileTab('preferences')}
          >
            Preferences
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={profileTab === 'scans'}
            className={`proteus-profile-tab ${profileTab === 'scans' ? 'is-active' : ''}`}
            onClick={() => setProfileTab('scans')}
          >
            Saved Scans ({savedScans.length})
          </button>
        </div>

        {profileTab === 'preferences' ? (
          <form className="proteus-profile-body" onSubmit={(e) => void handleSave(e)}>
            <div className="proteus-pref-list">
              <label className="proteus-pref-row">
                <div className="proteus-pref-copy">
                  <span className="proteus-pref-label">Live DNS &amp; Registration Lookup</span>
                  <span className="proteus-pref-hint">
                    Query public DNS records, RDAP ownership, ASN/GeoIP, and TLS certificates on scan.
                  </span>
                </div>
                <input
                  type="checkbox"
                  className="proteus-pref-switch"
                  checked={liveLookup}
                  onChange={(e) => setLiveLookup(e.target.checked)}
                />
              </label>

              <label className="proteus-pref-row">
                <div className="proteus-pref-copy">
                  <span className="proteus-pref-label">Website HTML &amp; Form Inspection</span>
                  <span className="proteus-pref-hint">
                    Fetch active web pages to inspect login forms, payment fields, and redirect chains.
                  </span>
                </div>
                <input
                  type="checkbox"
                  className="proteus-pref-switch"
                  checked={inspectWebsites}
                  onChange={(e) => setInspectWebsites(e.target.checked)}
                />
              </label>

              <label className="proteus-pref-row">
                <div className="proteus-pref-copy">
                  <span className="proteus-pref-label">Automatic Drift Comparison</span>
                  <span className="proteus-pref-hint">
                    Compare newly resolved lookalike infrastructure against prior baseline records.
                  </span>
                </div>
                <input
                  type="checkbox"
                  className="proteus-pref-switch"
                  checked={autoDrift}
                  onChange={(e) => setAutoDrift(e.target.checked)}
                />
              </label>

              <div className="proteus-pref-field">
                <label htmlFor="pref-takedown-channel" className="proteus-pref-label">
                  Default Takedown Notice Channel
                </label>
                <select
                  id="pref-takedown-channel"
                  className="proteus-pref-select"
                  value={takedownChannel}
                  onChange={(e) => setTakedownChannel(e.target.value)}
                >
                  <option value="Domain Registrar">Domain Registrar</option>
                  <option value="Hosting Provider">Hosting Provider</option>
                  <option value="CERT / National CSIRT">CERT / National CSIRT</option>
                </select>
              </div>

              <div className="proteus-pref-field">
                <label htmlFor="pref-allowlist" className="proteus-pref-label">
                  Trusted Allowlist Domains
                </label>
                <span className="proteus-pref-hint">
                  Comma-separated authorized domains ignored during impersonation scoring.
                </span>
                <input
                  id="pref-allowlist"
                  type="text"
                  className="proteus-pref-input"
                  placeholder="partner-domain.com, subsidiary.org"
                  value={allowlistCsv}
                  onChange={(e) => setAllowlistCsv(e.target.value)}
                />
              </div>
            </div>

            {saveError && <div className="proteus-pref-msg is-error">{saveError}</div>}
            {saveNotice && <div className="proteus-pref-msg is-ok">{saveNotice}</div>}

            <div className="proteus-profile-footer">
              <button
                type="submit"
                className="proteus-pref-save"
                disabled={savingPrefs}
              >
                {savingPrefs ? 'Saving…' : 'Save Preferences'}
              </button>
            </div>
          </form>
        ) : (
          <div className="proteus-profile-body">
            {savedScans.length === 0 ? (
              <div className="proteus-scans-empty">
                No saved scans recorded for this account yet.
              </div>
            ) : (
              <div className="proteus-scans-list">
                {savedScans.map((scan) => (
                  <div key={scan.scan_id} className="proteus-scan-row">
                    <button
                      type="button"
                      className="proteus-scan-open"
                      onClick={() => triggerLoadSavedScan(scan.scan_id)}
                    >
                      <span className="proteus-scan-brand">{scan.brand}</span>
                      <span className="proteus-scan-meta">
                        {scan.findings_count} findings ·{' '}
                        {new Date(scan.completed_at).toLocaleDateString()}
                      </span>
                    </button>
                    <button
                      type="button"
                      className="proteus-scan-del"
                      aria-label={`Delete saved scan for ${scan.brand}`}
                      onClick={() => void deleteSavedScan(scan.scan_id)}
                    >
                      <Trash2 size={14} aria-hidden="true" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
