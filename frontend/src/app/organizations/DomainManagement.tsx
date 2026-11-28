import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from 'react';
import { AuthApiError } from '../../api/auth.ts';
import {
  createDomain,
  createVerificationChallenge,
  fetchDomains,
  fetchVerificationHistory,
  revokeDomain,
  rotateVerificationChallenge,
  verifyDomain,
  type ProtectedDomain,
  type VerificationAudit,
  type VerificationChallenge,
} from '../../api/organizations.ts';

interface DomainManagementProps {
  organizationId: string;
  canManage: boolean;
}

function formatError(caught: unknown): string {
  if (caught instanceof AuthApiError) {
    if (caught.status === 401) return 'Your session has expired. Sign in again.';
    if (caught.status === 403) return 'You do not have permission to manage domains.';
    if (caught.status === 404) return 'That domain or verification challenge was not found.';
    if (caught.status === 409) return caught.message;
    if (caught.status === 429) return 'Too many requests. Please wait and try again.';
    return caught.message;
  }
  return 'The domain request failed. Please try again.';
}

function formatStatusLabel(status: ProtectedDomain['verification_status']): string {
  switch (status) {
    case 'VERIFIED_OWNED':
      return 'Verified Owned';
    case 'VERIFIED_AUTHORIZED':
      return 'Verified Authorized';
    case 'VERIFIED_NOT_OWNED':
      return 'Not Owned';
    case 'CONFLICTED':
      return 'Conflicted';
    default:
      return 'Unverified';
  }
}

export function DomainManagement({
  organizationId,
  canManage,
}: DomainManagementProps): ReactNode {
  const [domains, setDomains] = useState<ProtectedDomain[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [newDomain, setNewDomain] = useState('');
  const [adding, setAdding] = useState(false);
  const [busyDomainId, setBusyDomainId] = useState<string | null>(null);

  const [challenges, setChallenges] = useState<Record<string, VerificationChallenge>>({});
  const [historyByDomain, setHistoryByDomain] = useState<Record<string, VerificationAudit[]>>({});
  const [expandedHistoryId, setExpandedHistoryId] = useState<string | null>(null);

  const loadDomains = useCallback(async (orgId: string) => {
    setLoading(true);
    setError(null);
    try {
      const list = await fetchDomains(orgId);
      setDomains(list);
    } catch (caught) {
      setDomains([]);
      setError(formatError(caught));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    setDomains([]);
    setError(null);
    setNotice(null);
    setChallenges({});
    setHistoryByDomain({});
    setExpandedHistoryId(null);
    setNewDomain('');
    if (!organizationId) return;
    void loadDomains(organizationId);
  }, [organizationId, loadDomains]);

  async function handleAddDomain(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const trimmed = newDomain.trim();
    if (!trimmed) return;
    setError(null);
    setNotice(null);
    setAdding(true);
    try {
      const created = await createDomain(organizationId, trimmed);
      setNewDomain('');
      setNotice(`Added ${created.normalized_domain} to protected domains.`);
      await loadDomains(organizationId);
    } catch (caught) {
      setError(formatError(caught));
    } finally {
      setAdding(false);
    }
  }

  async function handleChallenge(domain: ProtectedDomain, rotate: boolean): Promise<void> {
    setError(null);
    setNotice(null);
    setBusyDomainId(domain.id);
    try {
      const challenge = rotate
        ? await rotateVerificationChallenge(organizationId, domain.id)
        : await createVerificationChallenge(organizationId, domain.id);
      setChallenges((prev) => ({ ...prev, [domain.id]: challenge }));
      setNotice(
        `TXT record ready for ${domain.normalized_domain}: ${challenge.dns_record_name} = ${challenge.dns_record_value}`
      );
    } catch (caught) {
      setError(formatError(caught));
    } finally {
      setBusyDomainId(null);
    }
  }

  async function handleVerify(domain: ProtectedDomain): Promise<void> {
    const challenge = challenges[domain.id];
    if (!challenge) return;
    setError(null);
    setNotice(null);
    setBusyDomainId(domain.id);
    try {
      const result = await verifyDomain(organizationId, domain.id, challenge.challenge_id);
      setNotice(
        result.verified
          ? `${domain.normalized_domain} verified (${result.status ?? 'VERIFIED'}).`
          : `Verification check for ${domain.normalized_domain}: ${result.reason}`
      );
      await loadDomains(organizationId);
    } catch (caught) {
      setError(formatError(caught));
    } finally {
      setBusyDomainId(null);
    }
  }

  async function handleRevoke(domain: ProtectedDomain): Promise<void> {
    setError(null);
    setNotice(null);
    setBusyDomainId(domain.id);
    try {
      await revokeDomain(organizationId, domain.id);
      setChallenges((prev) => {
        const next = { ...prev };
        delete next[domain.id];
        return next;
      });
      setNotice(`Revoked ${domain.normalized_domain}.`);
      await loadDomains(organizationId);
    } catch (caught) {
      setError(formatError(caught));
    } finally {
      setBusyDomainId(null);
    }
  }

  async function handleToggleHistory(domain: ProtectedDomain): Promise<void> {
    if (expandedHistoryId === domain.id) {
      setExpandedHistoryId(null);
      return;
    }
    setError(null);
    setBusyDomainId(domain.id);
    try {
      const audit = await fetchVerificationHistory(organizationId, domain.id);
      setHistoryByDomain((prev) => ({ ...prev, [domain.id]: audit }));
      setExpandedHistoryId(domain.id);
    } catch (caught) {
      setError(formatError(caught));
    } finally {
      setBusyDomainId(null);
    }
  }

  return (
    <section className="org-panel" aria-label="Protected Domains">
      <div className="org-panel-head">
        <div>
          <h3 className="org-subtitle">Protected domains</h3>
          <p className="org-muted">
            Register official domains and verify DNS ownership before launching automated scans.
          </p>
        </div>
        <span className={`org-badge${canManage ? '' : ' org-badge-muted'}`}>
          {canManage ? 'Manage' : 'Read only'}
        </span>
      </div>

      {canManage && (
        <form className="org-inline-form" onSubmit={handleAddDomain}>
          <label className="org-field org-field-inline">
            <span>Domain</span>
            <input
              type="text"
              placeholder="example.com"
              value={newDomain}
              onChange={(e) => setNewDomain(e.target.value)}
              disabled={adding}
            />
          </label>
          <button type="submit" className="org-submit" disabled={adding || !newDomain.trim()}>
            {adding ? 'Adding…' : 'Add domain'}
          </button>
        </form>
      )}

      {error && <p className="org-error">{error}</p>}
      {notice && <p className="org-notice">{notice}</p>}

      {loading ? (
        <p className="org-muted">Loading protected domains…</p>
      ) : domains.length === 0 ? (
        <p className="org-muted">No protected domains registered for this workspace yet.</p>
      ) : (
        <table className="org-table">
          <thead>
            <tr>
              <th>Domain</th>
              <th>Scope</th>
              <th>Status</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {domains.map((domain) => {
              const challenge = challenges[domain.id];
              const isBusy = busyDomainId === domain.id;
              const isRevoked = Boolean(domain.revoked_at);
              const history = historyByDomain[domain.id];
              const showHistory = expandedHistoryId === domain.id;

              return (
                <tr key={domain.id}>
                  <td>
                    <span className="org-member-email">{domain.normalized_domain}</span>
                    {challenge && (
                      <span className="org-member-name">
                        TXT {challenge.dns_record_name} → {challenge.dns_record_value}
                      </span>
                    )}
                    {showHistory && history && (
                      <span className="org-member-name">
                        {history.length === 0
                          ? 'No verification events recorded.'
                          : `${history.length} audit event${history.length === 1 ? '' : 's'} · latest: ${history[0].action} (${history[0].outcome})`}
                      </span>
                    )}
                  </td>
                  <td>{domain.scope}</td>
                  <td>
                    <span className="org-badge org-badge-muted">
                      {isRevoked ? 'Revoked' : formatStatusLabel(domain.verification_status)}
                    </span>
                  </td>
                  <td>
                    <div className="org-inline-form">
                      {canManage && !isRevoked && (
                        <>
                          <button
                            type="button"
                            className="org-secondary"
                            disabled={isBusy}
                            onClick={() => void handleChallenge(domain, Boolean(challenge))}
                          >
                            {challenge ? 'Rotate TXT' : 'Get TXT challenge'}
                          </button>
                          {challenge && (
                            <button
                              type="button"
                              className="org-submit"
                              disabled={isBusy}
                              onClick={() => void handleVerify(domain)}
                            >
                              Verify DNS
                            </button>
                          )}
                          <button
                            type="button"
                            className="org-danger"
                            disabled={isBusy}
                            onClick={() => void handleRevoke(domain)}
                          >
                            Revoke
                          </button>
                        </>
                      )}
                      <button
                        type="button"
                        className="org-secondary"
                        disabled={isBusy}
                        onClick={() => void handleToggleHistory(domain)}
                      >
                        {showHistory ? 'Hide history' : 'History'}
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </section>
  );
}
