/**
 * DIE-14B: organization AI settings (additive panel).
 *
 * Mode, provider, model and credential administration for the active
 * organization. Credentials are write-only: the draft lives in React memory
 * for one submit, is cleared before any await, and is never written to
 * browser storage, the URL, analytics or logs. Provider/model ids come only
 * from the server-supplied allowlists.
 */
import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';

import { AuthApiError, readCsrfToken } from '../../api/auth.ts';
import { apiFetch } from '../../api/client.ts';
import {
  ORG_AI_CREDENTIAL_NOTE,
  ORG_AI_ENDPOINTS,
  ORG_AI_MODE_NOTICE,
  ORG_AI_MODES,
  ORG_AI_STORED_STATUS_NOTE,
  ORG_AI_USAGE_NOTE,
  isAiRequestAllowed,
  modelOptions,
  normalizeOrgAiSettings,
  orgAiStateSummary,
  orgAiStatusNotice,
  providerOptions,
  usageRows,
  type NormalizedOrgAiSettings,
  type OrgAiStateSummary,
} from '../../lib/orgAi.ts';
import type { OrgAiMode } from '../../types/proteus-api.ts';

interface OrganizationAiSettingsProps {
  organizationId: string;
  canManage: boolean;
  canAuthorize: boolean;
}

async function orgAiRequest<T>(
  organizationId: string,
  path: string,
  options: { method?: string; body?: unknown } = {}
): Promise<T> {
  const method = options.method ?? 'GET';
  const headers = new Headers({ Accept: 'application/json', 'X-Organization-Id': organizationId });
  if (options.body !== undefined) headers.set('Content-Type', 'application/json');
  if (method !== 'GET') {
    const csrf = readCsrfToken();
    if (csrf) headers.set('X-CSRF-Token', csrf);
  }
  const response = await apiFetch(path, {
    method,
    headers,
    credentials: 'include',
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });
  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const payload = (await response.json()) as { detail?: unknown };
      if (typeof payload.detail === 'string') detail = payload.detail.slice(0, 240);
    } catch {
      // Non-JSON error body; only the status is reported.
    }
    throw new AuthApiError(response.status, detail);
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

function errorMessage(caught: unknown): string {
  if (caught instanceof AuthApiError) {
    if (caught.status === 401) return 'Your session has expired. Sign in again.';
    if (caught.status === 403) return 'You do not have permission to change organization AI settings.';
    if (caught.status === 404) return 'Organization AI settings are UNAVAILABLE for this workspace.';
    if (caught.status === 429) return 'Too many attempts. Please wait and try again.';
    return caught.message;
  }
  return 'The organization AI request failed. Please try again.';
}

export function OrganizationAiSettings({
  organizationId,
  canManage,
  canAuthorize,
}: OrganizationAiSettingsProps): ReactNode {
  const [settings, setSettings] = useState<NormalizedOrgAiSettings | null>(null);
  const [stateSummary, setStateSummary] = useState<OrgAiStateSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [modeDraft, setModeDraft] = useState<OrgAiMode>('DISABLED');
  const [providerDraft, setProviderDraft] = useState('');
  const [modelDraft, setModelDraft] = useState('');
  const [authorizedDraft, setAuthorizedDraft] = useState(false);
  const activeOrganizationRef = useRef(organizationId);
  activeOrganizationRef.current = organizationId;
  const [credentialDraft, setCredentialDraft] = useState('');
  const [credentialOpen, setCredentialOpen] = useState(false);

  const load = useCallback(
    async (isActive: () => boolean) => {
      try {
        const payload = await orgAiRequest<unknown>(
          organizationId,
          ORG_AI_ENDPOINTS.settings(organizationId)
        );
        if (!isActive() || activeOrganizationRef.current !== organizationId) return;
        const normalized = normalizeOrgAiSettings(payload);
        setSettings(normalized);
        setStateSummary(orgAiStateSummary(normalized));
        if (normalized) {
          const firstProvider = providerOptions(normalized)[0]?.id ?? '';
          setModeDraft(normalized.mode);
          setProviderDraft(normalized.provider ?? firstProvider);
          setModelDraft(normalized.model ?? modelOptions(normalized, normalized.provider ?? firstProvider)[0]?.id ?? '');
          setAuthorizedDraft(normalized.external_ai_authorized === true);
          setCredentialDraft('');
        }
      } catch (caught) {
        if (!isActive() || activeOrganizationRef.current !== organizationId) return;
        setSettings(null);
        setStateSummary(orgAiStateSummary(null));
        setError(errorMessage(caught));
      }
    },
    [organizationId]
  );

  useEffect(() => {
    let active = true;
    setSettings(null);
    setStateSummary(null);
    setModeDraft('DISABLED');
    setProviderDraft('');
    setModelDraft('');
    setAuthorizedDraft(false);
    setCredentialDraft('');
    setCredentialOpen(false);
    setError(null);
    setNotice(null);
    setLoading(true);
    void load(() => active).finally(() => {
      if (active) setLoading(false);
    });
    return () => {
      active = false;
    };
  }, [load]);

  const providers = providerOptions(settings);
  const models = modelOptions(settings, providerDraft);
  const credentialConfigured = settings?.credential_configured === true;
  const modeValid =
    modeDraft === 'DISABLED' ||
    (providers.some((provider) => provider.id === providerDraft) &&
      models.some((model) => model.id === modelDraft));
  const statusNotice = stateSummary ? orgAiStatusNotice(stateSummary.status) : null;
  const aiBlocked = stateSummary !== null && !isAiRequestAllowed(stateSummary.status);

  async function handleModeSave(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (!settings || settings.configurationInvalid || !modeValid) return;
    setError(null);
    setNotice(null);
    setSaving(true);
    try {
      const body =
        modeDraft === 'DISABLED'
          ? { mode: 'DISABLED', external_ai_authorized: authorizedDraft, version: settings.version }
          : {
              mode: modeDraft,
              provider: providerDraft,
              model: modelDraft,
              external_ai_authorized: authorizedDraft,
              version: settings.version,
            };
      await orgAiRequest(organizationId, ORG_AI_ENDPOINTS.settings(organizationId), { method: 'PATCH', body });
      setNotice('Organization AI mode saved. No provider test was run.');
      await load(() => true);
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setSaving(false);
    }
  }

  async function handleCredentialSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (!settings || settings.configurationInvalid) return;
    if (!providers.some((provider) => provider.id === providerDraft)) {
      setError('Choose a provider from the server-supplied allowlist.');
      return;
    }
    if (!credentialDraft) {
      setError('Enter a credential. The value is write-only and will be cleared immediately.');
      return;
    }
    const submittedKey = credentialDraft;
    // Clear before any await: the secret never survives the submit event.
    setCredentialDraft('');
    setError(null);
    setNotice(null);
    setSaving(true);
    try {
      await orgAiRequest(organizationId, ORG_AI_ENDPOINTS.credential(organizationId), {
        method: 'POST',
        body: { provider: providerDraft, api_key: submittedKey, version: settings.version },
      });
      setNotice(
        'Credential stored server-side. Only format and storage were checked; no live provider verification was performed.'
      );
      setCredentialOpen(false);
      await load(() => true);
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setSaving(false);
    }
  }

  async function handleRevoke(): Promise<void> {
    if (
      !window.confirm(
        'Revoke the stored organization AI credential? AI requests stop until a new credential is saved.'
      )
    ) {
      return;
    }
    setError(null);
    setNotice(null);
    setSaving(true);
    try {
      if (!settings) return;
      await orgAiRequest(
        organizationId,
        `${ORG_AI_ENDPOINTS.credential(organizationId)}?version=${settings.version}`,
        { method: 'DELETE' }
      );
      setNotice('Credential revoked. No key value was displayed or stored by the browser.');
      setCredentialDraft('');
      setCredentialOpen(false);
      await load(() => true);
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="org-panel" aria-labelledby="org-ai-settings-title">
      <div className="org-panel-head">
        <div>
          <h2 id="org-ai-settings-title" className="org-subtitle">Organization AI settings</h2>
          <p className="org-muted">
            Choose how AI is authorized for this workspace. Credentials are write-only and provider
            choices are limited to the server allowlist.
          </p>
        </div>
        <span className="org-badge">
          {stateSummary?.mode ? ORG_AI_MODE_NOTICE[stateSummary.mode].label : 'UNKNOWN'}
        </span>
      </div>

      {loading && <p className="org-muted" role="status">Loading organization AI settings…</p>}
      {error && <p className="org-error" role="alert">{error}</p>}
      {notice && <p className="org-notice" role="status">{notice}</p>}

      {settings && stateSummary && statusNotice && (
        <>
          <p className="org-note" data-testid="org-ai-status" role="status">
            <strong>{statusNotice.label}</strong> — {statusNotice.message}
          </p>
          {stateSummary.status !== 'AVAILABLE' && (
            <p className="org-note" data-testid="org-ai-mode-explanation">
              {ORG_AI_MODE_NOTICE[settings.mode].explanation}
            </p>
          )}
          {stateSummary.status === 'AVAILABLE' && settings.mode === 'DISABLED' && (
            <p className="org-note" data-testid="org-ai-mode-explanation">
              Stored mode is Disabled; the server currently reports AI as available for this
              organization (for example platform-managed demo authorization). The availability
              above is authoritative for requests.
            </p>
          )}
          <p className="org-note">{ORG_AI_STORED_STATUS_NOTE}</p>
          {aiBlocked && (
            <p className="org-note" data-testid="org-ai-blocked">
              AI requests are stopped for this organization until the state above changes.
            </p>
          )}

          {canManage ? (
            <form className="org-inline-form" onSubmit={(event) => void handleModeSave(event)} noValidate>
              <label className="org-field org-field-inline">
                <span>Mode</span>
                <select
                  className="org-select"
                  value={modeDraft}
                  onChange={(event) => setModeDraft(event.target.value as OrgAiMode)}
                  aria-label="Organization AI mode"
                >
                  {ORG_AI_MODES.map((mode) => (
                    <option key={mode} value={mode}>
                      {ORG_AI_MODE_NOTICE[mode].label} ({mode})
                    </option>
                  ))}
                </select>
              </label>
              {modeDraft !== 'DISABLED' && (
                <>
                  <label className="org-field org-field-inline">
                    <span>Provider (server allowlist)</span>
                    <select
                      className="org-select"
                      value={providerDraft}
                      onChange={(event) => {
                        setProviderDraft(event.target.value);
                        setModelDraft('');
                      }}
                      aria-label="Approved AI provider"
                    >
                      <option value="">Select an approved provider…</option>
                      {providers.map((provider) => (
                        <option key={provider.id} value={provider.id}>
                          {provider.label ?? provider.id}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="org-field org-field-inline">
                    <span>Approved model</span>
                    <select
                      className="org-select"
                      value={modelDraft}
                      onChange={(event) => setModelDraft(event.target.value)}
                      aria-label="Approved AI model"
                    >
                      <option value="">Select an approved model…</option>
                      {models.map((model) => (
                        <option key={model.id} value={model.id}>
                          {model.label ?? model.id}
                        </option>
                      ))}
                    </select>
                  </label>
                </>
              )}
              <div className="org-field" style={{ flexBasis: '100%' }}>
                <label className="org-muted">
                  <input
                    type="checkbox"
                     checked={authorizedDraft}
                     disabled={!canAuthorize}
                     onChange={(event) => setAuthorizedDraft(event.target.checked)}
                    aria-label="Authorize external AI processing"
                  />{' '}
                  External AI processing authorization
                </label>
                <span className="org-note">
                  When authorized, PROTEUS may send permitted evidence and your question to the
                  selected provider for AI analysis. Turning this off stops those requests; it does
                  not delete collected evidence.
                </span>
              </div>
              {modeDraft !== 'DISABLED' && providers.length === 0 && (
                <p className="org-note">
                  No approved provider was supplied by the server. Enablement requires a server
                  allowlist; no URL can be entered here.
                </p>
              )}
              <button type="submit" className="org-submit" disabled={saving || !modeValid || settings.configurationInvalid}>
                {saving ? 'Saving…' : 'Save AI settings'}
              </button>
            </form>
          ) : (
            <p className="org-note">Read only: only owners and admins can change organization AI settings.</p>
          )}

          <div style={{ marginTop: 16 }}>
            <div className="section-title">Organization AI credential</div>
            <p className="org-muted">
              Status:{' '}
              <strong data-testid="org-ai-credential-status">
                {credentialConfigured ? 'CONFIGURED — value hidden' : 'NOT CONFIGURED'}
              </strong>
            </p>
            <p className="org-note">{ORG_AI_STORED_STATUS_NOTE}</p>
            <p className="org-note">{ORG_AI_CREDENTIAL_NOTE}</p>
            {canManage && (
              <div className="org-inline-form">
                {credentialConfigured ? (
                  <>
                    <button
                      type="button"
                      className="org-secondary"
                      onClick={() => setCredentialOpen(true)}
                    >
                      Replace credential
                    </button>
                    <button type="button" className="org-danger" disabled={saving} onClick={() => void handleRevoke()}>
                      Revoke credential
                    </button>
                  </>
                ) : (
                  <button type="button" className="org-secondary" onClick={() => setCredentialOpen(true)}>
                    Add credential
                  </button>
                )}
              </div>
            )}
            {canManage && credentialOpen && (
              <form className="org-form" onSubmit={(event) => void handleCredentialSubmit(event)} noValidate>
                <label className="org-field org-field-inline">
                  <span>Provider (server allowlist)</span>
                  <select
                    className="org-select"
                    value={providerDraft}
                    onChange={(event) => setProviderDraft(event.target.value)}
                    aria-label="Credential provider"
                  >
                    <option value="">Select an approved provider…</option>
                    {providers.map((provider) => (
                      <option key={provider.id} value={provider.id}>
                        {provider.label ?? provider.id}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="org-field org-field-inline">
                  <span>{credentialConfigured ? 'New credential (write only)' : 'Credential (write only)'}</span>
                  <input
                    type="password"
                    autoComplete="off"
                    value={credentialDraft}
                    maxLength={4096}
                    onChange={(event) => setCredentialDraft(event.target.value)}
                    aria-label="Write-only organization AI credential"
                  />
                </label>
                <div className="org-inline-form">
                  <button type="submit" className="org-submit" disabled={saving}>
                    {credentialConfigured ? 'Replace credential' : 'Save credential'}
                  </button>
                  <button type="button" className="org-secondary" onClick={() => setCredentialDraft('')}>
                    Clear input
                  </button>
                </div>
              </form>
            )}
          </div>

          <div style={{ marginTop: 16 }}>
            <div className="section-title">Organization AI usage summary</div>
            <p className="org-note">{ORG_AI_USAGE_NOTE}</p>
            <table className="org-table">
              <caption className="org-muted" style={{ textAlign: 'left', paddingBottom: 6 }}>
                Safe metadata only — no keys, ciphertext, prompts or evidence
              </caption>
              <tbody>
                {usageRows(settings.usage ?? null).map((row) => (
                  <tr key={row.label}>
                    <th scope="row" style={{ textAlign: 'left' }}>{row.label}</th>
                    <td>{row.value}</td>
                  </tr>
                ))}
                {usageRows(settings.usage ?? null).length === 0 && (
                  <tr><td colSpan={2}>NOT REPORTED — the server supplied no usage metadata.</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}
