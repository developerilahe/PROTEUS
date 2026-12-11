import { useEffect, useState } from 'react';
import { Globe, Link2, ShieldAlert } from 'lucide-react';
import type { UrlRiskEvaluationDto } from '../types/proteus-api.ts';
import { readCsrfToken } from '../api/auth.ts';
import { apiFetch } from '../api/client.ts';
import { useAuth } from '../app/auth/AuthProvider.tsx';
import { useOrganizations } from '../app/organizations/OrganizationProvider.tsx';

interface UrlRiskEvaluatorProps {
  defaultBrand?: string;
  onRunBrandScan?: (domain: string) => void;
}

export function UrlRiskEvaluator({
  defaultBrand = '',
  onRunBrandScan,
}: UrlRiskEvaluatorProps) {
  const { user } = useAuth();
  const { activeOrganization } = useOrganizations();
  const organizationId = activeOrganization?.id ?? null;
  const [urlInput, setUrlInput] = useState<string>('');
  const [brandInput, setBrandInput] = useState<string>(defaultBrand);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<UrlRiskEvaluationDto | null>(null);
  const [history, setHistory] = useState<
    Array<{ inspection_id: string; submitted_url: string; status: string; risk_score: number | null }>
  >([]);

  useEffect(() => {
    if (!user || !organizationId) {
      setHistory([]);
      return;
    }
    let active = true;
    apiFetch('/api/url-inspections?limit=5', {
      headers: { 'X-Organization-Id': organizationId },
      credentials: 'include',
    })
      .then((response) => (response.ok ? response.json() : null))
      .then((data: { items?: typeof history } | null) => {
        if (active) setHistory(data?.items ?? []);
      })
      .catch(() => {
        if (active) setHistory([]);
      });
    return () => {
      active = false;
    };
  }, [user, organizationId, result]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const targetUrl = urlInput.trim();
    if (!targetUrl || loading) return;
    if (!user || !organizationId) {
      setError('Sign in and select an organization to evaluate URLs.');
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        'X-Organization-Id': organizationId,
      };
      const csrf = readCsrfToken();
      if (csrf) headers['X-CSRF-Token'] = csrf;
      const res = await apiFetch('/api/inspect-url', {
        method: 'POST',
        headers,
        credentials: 'include',
        body: JSON.stringify({
          url: targetUrl,
          brand: brandInput.trim() || undefined,
        }),
      });

      if (!res.ok) {
        const text = await res.text();
        throw new Error(`HTTP ${res.status} — ${text.slice(0, 200)}`);
      }
      const data = (await res.json()) as UrlRiskEvaluationDto;
      setResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to evaluate URL.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div id="view-url-risk" className="view active url-risk-evaluator">
      <div className="view-scroll-pad">
        <div className="url-risk-header">
          <div>
            <h2 className="view-heading">URL Risk &amp; Severity Calculator</h2>
            <p className="view-subhead">
              Inspect any URL against DNS, RDAP registration, TLS, redirect, and form signals.
            </p>
          </div>
        </div>

        <form className="url-risk-form" onSubmit={(e) => void handleSubmit(e)}>
          <div className="url-risk-input-group is-url">
            <label htmlFor="url-risk-target" className="url-risk-label">
              Website URL
            </label>
            <div className="url-risk-field">
              <Link2 size={14} className="url-risk-icon" aria-hidden="true" />
              <input
                id="url-risk-target"
                type="text"
                placeholder="https://suspicious-portal.example/login"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                autoComplete="off"
                spellCheck={false}
                aria-invalid={Boolean(error)}
                aria-describedby={error ? 'url-risk-error' : undefined}
              />
            </div>
          </div>

          <div className="url-risk-input-group">
            <label htmlFor="url-risk-brand" className="url-risk-label">
              Reference Brand Domain (optional)
            </label>
            <div className="url-risk-field">
              <Globe size={14} className="url-risk-icon" aria-hidden="true" />
              <input
                id="url-risk-brand"
                type="text"
                placeholder="example.com"
                value={brandInput}
                onChange={(e) => setBrandInput(e.target.value)}
                autoComplete="off"
                spellCheck={false}
              />
            </div>
          </div>

          <button
            type="submit"
            className="wb-btn url-risk-submit"
            disabled={!urlInput.trim() || loading || !user || !organizationId}
          >
            {loading ? 'Analyzing URL…' : 'Calculate Risk'}
          </button>
        </form>

        {(!user || !organizationId) && (
          <div className="data-block url-risk-error">
            Sign in and select an organization to evaluate and save URL inspections.
          </div>
        )}

        {user && organizationId && history.length > 0 && (
          <div className="data-block">
            <div className="section-title">Recent URL checks</div>
            <ul className="wb-scan-history-list">
              {history.map((item) => (
                <li key={item.inspection_id}>
                  <span className="wb-scan-history-brand">{item.submitted_url}</span>
                  <span className="wb-scan-history-meta">
                    {item.status}
                    {item.risk_score != null ? ` · risk ${item.risk_score}/100` : ''}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}

        {error && (
          <div id="url-risk-error" className="data-block url-risk-error" role="alert">
            <strong>Evaluation error:</strong> {error}
          </div>
        )}

        {result && (
          <div className="url-risk-results">
            {/* Summary Card */}
            <div className="url-risk-summary-card">
              <div className="url-risk-summary-main">
                <div className="url-risk-eyebrow">Evaluated Target</div>
                <div className="url-risk-target-url">{result.final_url || result.url}</div>
                <div className="url-risk-submeta">
                  <span>Host: {result.hostname}</span>
                  <span>·</span>
                  <span>Registrable: {result.registrable}</span>
                  {result.similarity_pct != null && (
                    <>
                      <span>·</span>
                      <span>Brand similarity: {result.similarity_pct}%</span>
                    </>
                  )}
                  <span>·</span>
                  <span>
                    Confidence: {result.confidence_score}/100 ({result.confidence_level})
                  </span>
                </div>
              </div>

              <div className="url-risk-score-box">
                <div className="url-risk-score-val" data-tone={result.severity}>
                  {result.risk_score}
                  <span className="dossier-score-denom">/100</span>
                </div>
                <div className="url-risk-tier" data-tone={result.severity}>
                  {result.severity}
                </div>
                {onRunBrandScan && (
                  <button
                    type="button"
                    className="btn-inline-action url-risk-scan-btn"
                    onClick={() => onRunBrandScan(result.registrable || result.hostname)}
                  >
                    Scan Lookalikes for {result.registrable}
                  </button>
                )}
              </div>
            </div>

            {/* Triggered Risk Signals */}
            <section className="url-risk-section">
              <div className="section-title">
                Severity Signal Breakdown ({result.signals.length})
              </div>
              {result.signals.length === 0 ? (
                <div className="data-block">
                  <p className="quiet-note">
                    No high-risk lexical, registration, or HTML harvesting signals detected.
                  </p>
                </div>
              ) : (
                <div className="data-block">
                  {result.signals.map((sig, idx) => (
                    <div key={`${sig.key}-${idx}`} className="url-signal-row">
                      <div className="url-signal-left">
                        <ShieldAlert
                          size={14}
                          className={`url-signal-icon ${sig.points >= 18 ? 'is-crit' : 'is-watch'}`}
                          aria-hidden="true"
                        />
                        <div>
                          <div className="url-signal-title">{sig.label}</div>
                          <div className="url-signal-evidence">{sig.evidence}</div>
                        </div>
                      </div>
                      <div className="url-signal-right">
                        <span className="url-signal-pts">+{sig.points}</span>
                        <span className="url-signal-src">{sig.provenance || 'observed'}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* Registration & Hosting Grid */}
            <div className="data-grid">
              <section>
                <div className="section-title">Domain Registration (RDAP)</div>
                <div className="data-block">
                  <div className="data-row">
                    <span className="data-label">Registrar</span>
                    <span>{result.registration.registrar || 'Unknown'}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Registration Date</span>
                    <span>
                      {result.registration.registration_date
                        ? result.registration.registration_date.slice(0, 10)
                        : 'Unavailable'}
                    </span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Expiration Date</span>
                    <span>
                      {result.registration.expiration_date
                        ? result.registration.expiration_date.slice(0, 10)
                        : 'Unavailable'}
                    </span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Domain Age</span>
                    <span>
                      {result.registration.created_days_ago != null
                        ? `${result.registration.created_days_ago} days`
                        : 'Unknown'}
                    </span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Abuse Contact</span>
                    <span>{result.registration.abuse_contact || 'Unavailable'}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Name Servers</span>
                    <span>{result.registration.nameservers.join(', ') || 'None'}</span>
                  </div>
                </div>
              </section>

              <section>
                <div className="section-title">Infrastructure, Registration &amp; Certificate Transparency</div>
                <div className="data-block">
                  <div className="data-row">
                    <span className="data-label">IP Address</span>
                    <span>{result.infrastructure.ips.join(', ') || 'Unresolved'}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Location</span>
                    <span>
                      {result.infrastructure.country_name
                        ? `${result.infrastructure.country_name} (${result.infrastructure.country_code})`
                        : result.infrastructure.country_code || 'Unknown'}
                      {result.infrastructure.region ? ` · ${result.infrastructure.region}` : ''}
                    </span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Hosting Provider</span>
                    <span>
                      {result.infrastructure.asn_org || 'Unknown'}
                      {result.infrastructure.asn ? ` (${result.infrastructure.asn})` : ''}
                    </span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Netblock / Role</span>
                    <span>
                      {result.infrastructure.netblock || 'Unknown'}
                      {result.infrastructure.infra_role ? ` · ${result.infrastructure.infra_role}` : ''}
                    </span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">TLS Certificate</span>
                    <span>{result.infrastructure.tls_issuer || 'None'}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">SPF / DMARC</span>
                    <span>
                      {result.infrastructure.spf ? 'SPF OK' : 'No SPF'} ·{' '}
                      {result.infrastructure.dmarc ? 'DMARC OK' : 'No DMARC'}
                    </span>
                  </div>
                </div>
              </section>
            </div>

            {/* Live Page Inspection & Modeled Impact */}
            <div className="data-grid url-risk-grid-gap">
              <section>
                <div className="section-title">Live Page &amp; Form Inspection</div>
                <div className="data-block">
                  <div className="data-row">
                    <span className="data-label">Page Title</span>
                    <span>{result.inspection.title || 'Not available'}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Redirects</span>
                    <span>{result.inspection.redirects.length} hop(s)</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">HTML Forms</span>
                    <span>
                      {result.inspection.forms.length === 0
                        ? 'None observed'
                        : result.inspection.forms
                            .map((f) => `${f.form_type || 'generic'}${f.external_destination ? ' (external submit)' : ''}`)
                            .join(', ')}
                    </span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Inspect Duration</span>
                    <span>{result.inspection.inspection_duration_ms} ms</span>
                  </div>
                </div>
              </section>

              <section>
                <div className="section-title">Potential Impact Assessment</div>
                <div className="data-block">
                  <div className="data-row">
                    <span className="data-label">Impact Level</span>
                    <span>{result.business_impact.impact_level}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Financial Exposure</span>
                    <span>{result.business_impact.financial_exposure_level}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Summary</span>
                    <span>{result.business_impact.summary}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Recommended</span>
                    <span>{result.business_impact.recommended_remediation.join('; ')}</span>
                  </div>
                </div>
              </section>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
