/**
 * CP9.2G: customer-facing protected-domain management.
 *
 * Verification tokens are held only in component memory for the lifetime of a
 * challenge response. They are never written to localStorage/sessionStorage.
 */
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
  type VerificationResult,
} from '../../api/organizations.ts';

interface Props {
  organizationId: string;
  canManage: boolean;
}

type StatusMessage = { kind: 'notice' | 'error'; text: string } | null;

const STATUS_LABEL: Record<ProtectedDomain['verification_status'], string> = {
  VERIFIED_OWNED: 'Verified',
  VERIFIED_AUTHORIZED: 'Authorized',
  VERIFIED_NOT_OWNED: 'Verified not owned',
  UNKNOWN: 'Not verified',
  CONFLICTED: 'Ownership conflict',
};

const REASON_LABEL: Record<string, string> = {
  VERIFIED: 'Ownership verified.',
  RECORD_NOT_FOUND: 'The TXT record was not found yet. DNS changes can take time to propagate.',
  TOKEN_MISMATCH: 'The TXT value does not match the current challenge.',
  DNS_PROPAGATION_PENDING: 'DNS changes are still propagating. Try again shortly.',
  DNS_TIMEOUT: 'DNS lookup timed out. No ownership conclusion was made.',
  DNS_TEMPORARY_FAILURE: 'DNS lookup was temporarily unavailable. No ownership conclusion was made.',
  CHALLENGE_EXPIRED: 'This challenge expired. Generate a new one.',
  CHALLENGE_CANCELLED: 'This challenge was cancelled.',
  CHALLENGE_INVALIDATED: 'The challenge changed while verifying. Try again with the current challenge.',
  ALREADY_VERIFIED: 'This domain is already verified.',
  ATTEMPT_LIMIT: 'Too many verification attempts. Generate a new challenge.',
};

function message(caught: unknown): string {
  if (caught instanceof AuthApiError) {
    if (caught.status === 401) return 'Your session expired. Sign in again.';
    if (caught.status === 403) return 'You do not have permission for that action.';
    if (caught.status === 429) return 'Too many requests. Please wait and try again.';
    return caught.message;
  }
  return 'The request failed. Please try again.';
}

function statusText(result: VerificationResult): string {
  return REASON_LABEL[result.reason] ?? `Verification result: ${result.reason}.`;
}

export function DomainManagement({ organizationId, canManage }: Props): ReactNode {
  const [domains, setDomains] = useState<ProtectedDomain[]>([]);
  const [newDomain, setNewDomain] = useState('');
  const [challenges, setChallenges] = useState<Record<string, VerificationChallenge>>({});
  const [history, setHistory] = useState<Record<string, VerificationAudit[]>>({});
  const [status, setStatus] = useState<StatusMessage>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const rows = await fetchDomains(organizationId);
      setDomains(rows);
      setStatus(null);
    } catch (caught) {
      setStatus({ kind: 'error', text: message(caught) });
    }
  }, [organizationId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function run(action: string, task: () => Promise<void>): Promise<void> {
    setBusy(action);
    setStatus(null);
    try {
      await task();
    } catch (caught) {
      setStatus({ kind: 'error', text: message(caught) });
    } finally {
      setBusy(null);
    }
  }

  function handleAdd(event: FormEvent): void {
    event.preventDefault();
    const domain = newDomain.trim();
    if (!domain) return;
    void run('add', async () => {
      await createDomain(organizationId, domain);
      setNewDomain('');
      setStatus({ kind: 'notice', text: 'Domain added. Create a verification challenge next.' });
      await load();
    });
  }

  function handleChallenge(domainId: string, rotate: boolean): void {
    void run(rotate ? `rotate-${domainId}` : `challenge-${domainId}`, async () => {
      const challenge = rotate
        ? await rotateVerificationChallenge(organizationId, domainId)
        : await createVerificationChallenge(organizationId, domainId);
      setChallenges((current) => ({ ...current, [domainId]: challenge }));
      setStatus({
        kind: 'notice',
        text: rotate
          ? 'A new challenge was issued. The previous challenge is cancelled.'
          : 'Add the TXT record below, then click Verify domain.',
      });
    });
  }

  function handleVerify(domainId: string, challenge: VerificationChallenge): void {
    void run(`verify-${domainId}`, async () => {
      const result = await verifyDomain(organizationId, domainId, challenge.challenge_id);
      setStatus({ kind: result.verified ? 'notice' : 'error', text: statusText(result) });
      if (result.verified) {
        setChallenges((current) => {
          const next = { ...current };
          delete next[domainId];
          return next;
        });
      }
      await load();
    });
  }

  function handleRevoke(domainId: string): void {
    void run(`revoke-${domainId}`, async () => {
      await revokeDomain(organizationId, domainId);
      setStatus({ kind: 'notice', text: 'Verification revoked.' });
      await load();
    });
  }

  async function handleHistory(domainId: string): Promise<void> {
    await run(`history-${domainId}`, async () => {
      const rows = await fetchVerificationHistory(organizationId, domainId);
      setHistory((current) => ({ ...current, [domainId]: rows }));
    });
  }

  async function copy(value: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(value);
      setStatus({ kind: 'notice', text: 'Copied to clipboard.' });
    } catch {
      setStatus({ kind: 'error', text: 'Clipboard unavailable. Select and copy manually.' });
    }
  }

  return (
    <section className="org-panel" aria-labelledby="domains-heading">
      <h2 id="domains-heading" className="org-subtitle">Protected domains</h2>
      <p className="org-muted" id="domains-help">
        Prove control of a domain with a DNS TXT record. Verification gives the
        organization ownership evidence; it does not label the domain malicious.
      </p>

      {canManage && (
        <form className="org-inline-form" onSubmit={handleAdd}>
          <label className="org-field org-field-inline">
            <span>Domain to protect</span>
            <input
              value={newDomain}
              onChange={(event) => setNewDomain(event.target.value)}
              aria-describedby="domains-help"
              placeholder="acmecorp.com"
              required
            />
          </label>
          <button type="submit" className="org-submit" disabled={busy === 'add'}>
            {busy === 'add' ? 'Adding…' : 'Add domain'}
          </button>
        </form>
      )}

      <div aria-live="polite" role="status">
        {status && (
          <p className={status.kind === 'error' ? 'org-error' : 'org-notice'}>
            {status.text}
          </p>
        )}
      </div>

      {domains.length === 0 ? (
        <p className="org-muted">No protected domains yet.</p>
      ) : (
        <table className="org-table">
          <thead>
            <tr>
              <th scope="col">Domain</th>
              <th scope="col">Status</th>
              <th scope="col">Last verified</th>
              <th scope="col">Expires</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            {domains.map((domain) => {
              const challenge = challenges[domain.id];
              const rows = history[domain.id] ?? [];
              const verified = domain.verification_status === 'VERIFIED_OWNED';
              return (
                <tr key={domain.id}>
                  <td>{domain.domain}</td>
                  <td>
                    <span className="org-status" data-status={domain.verification_status}>
                      {STATUS_LABEL[domain.verification_status]}
                    </span>
                  </td>
                  <td>{domain.verified_at ? new Date(domain.verified_at).toLocaleString() : '—'}</td>
                  <td>
                    {domain.verification_expires_at
                      ? new Date(domain.verification_expires_at).toLocaleDateString()
                      : '—'}
                  </td>
                  <td>
                    {canManage && !verified && (
                      <button
                        type="button"
                        onClick={() => handleChallenge(domain.id, Boolean(challenge))}
                        disabled={busy === `challenge-${domain.id}`}
                      >
                        {challenge ? 'Regenerate challenge' : 'Start verification'}
                      </button>
                    )}
                    {canManage && verified && (
                      <button
                        type="button"
                        onClick={() => handleRevoke(domain.id)}
                        disabled={busy === `revoke-${domain.id}`}
                      >
                        Revoke
                      </button>
                    )}
                    <button type="button" onClick={() => void handleHistory(domain.id)}>
                      History
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}

      {Object.entries(challenges).map(([domainId, challenge]) => (
        <div key={domainId} className="org-panel org-verification-instructions">
          <h3 className="org-subtitle">DNS TXT verification</h3>
          <p className="org-muted">
            Add this exact TXT record at your DNS provider. Some providers append
            the zone name automatically; in that case enter only{' '}
            <code>_proteus-verify</code> as the host.
          </p>
          <dl>
            <dt>Type</dt><dd>{challenge.dns_record_type}</dd>
            <dt>Host</dt>
            <dd>
              <code>{challenge.dns_record_name}</code>
              <button type="button" onClick={() => void copy(challenge.dns_record_name)}>
                Copy host
              </button>
            </dd>
            <dt>Value</dt>
            <dd>
              <code>{challenge.dns_record_value}</code>
              <button type="button" onClick={() => void copy(challenge.dns_record_value)}>
                Copy value
              </button>
            </dd>
            <dt>Expires</dt><dd>{new Date(challenge.expires_at).toLocaleString()}</dd>
          </dl>
          {canManage && (
            <button
              type="button"
              className="org-submit"
              onClick={() => handleVerify(domainId, challenge)}
              disabled={busy === `verify-${domainId}`}
            >
              {busy === `verify-${domainId}` ? 'Verifying…' : 'Verify domain'}
            </button>
          )}
        </div>
      ))}

      {Object.entries(history).map(([domainId, rows]) => (
        <div key={domainId} className="org-panel">
          <h3 className="org-subtitle">Verification history</h3>
          {rows.length === 0 ? (
            <p className="org-muted">No events recorded.</p>
          ) : (
            <ul>
              {rows.map((row) => (
                <li key={row.id}>
                  {new Date(row.created_at).toLocaleString()} · {row.action} ·{' '}
                  {row.outcome}
                  {row.reason_code ? ` · ${row.reason_code}` : ''}
                </li>
              ))}
            </ul>
          )}
        </div>
      ))}
    </section>
  );
}
