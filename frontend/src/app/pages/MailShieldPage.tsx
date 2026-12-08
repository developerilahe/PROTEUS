import { useEffect, useRef, useState, type FormEvent } from 'react';
import { auditMailDomain, type MailAudit, type MailFinding } from '../../api/mailShield.ts';
import { AppLayout } from '../layouts/AppLayout.tsx';
import '../../styles/mail-shield.css';

const checkNames: Record<MailFinding['check_type'], string> = {
  spf: 'SPF', dkim: 'DKIM', dmarc: 'DMARC', mta_sts: 'MTA-STS', tls_rpt: 'TLS-RPT', mx: 'MX',
};

const statusNames: Record<MailFinding['status'], string> = {
  pass: 'Pass', warning: 'Warning', fail: 'Fail', unknown: 'Unknown', not_checked: 'Not checked',
};

function Finding({ finding }: { finding: MailFinding }) {
  return (
    <article className="mail-shield__finding">
      <h3>{checkNames[finding.check_type]}{finding.selector && <> · {finding.selector}</>}</h3>
      <p><strong>{statusNames[finding.status]}</strong> · {finding.severity} severity</p>
      <p>{finding.explanation}</p>
      <p>{finding.recommendation}</p>
      {finding.evidence.length > 0 && (
        <details>
          <summary>Evidence</summary>
          <ul>
            {finding.evidence.map((item, index) => (
              <li key={index}>
                <code>{item.query_name}</code> · {item.record_type} · {item.lookup_status.replaceAll('_', ' ')}
                {item.detail && <p>{item.detail}</p>}
                {item.records.map((record, recordIndex) => <pre key={recordIndex}>{record}</pre>)}
              </li>
            ))}
          </ul>
        </details>
      )}
    </article>
  );
}

export function MailShieldPage() {
  const [domain, setDomain] = useState('');
  const [selectors, setSelectors] = useState('');
  const [audit, setAudit] = useState<MailAudit | null>(null);
  const [error, setError] = useState('');
  const [pending, setPending] = useState(false);
  const active = useRef<AbortController | null>(null);

  useEffect(() => () => active.current?.abort(), []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (active.current) return;

    const controller = new AbortController();
    active.current = controller;
    setError('');
    setAudit(null);
    setPending(true);
    try {
      const result = await auditMailDomain(
        domain.trim(), selectors.split(/[\s,]+/).filter(Boolean), controller.signal,
      );
      if (!controller.signal.aborted) setAudit(result);
    } catch (failure) {
      if (!controller.signal.aborted) {
        setError(failure instanceof Error ? failure.message : 'The audit failed.');
      }
    } finally {
      if (!controller.signal.aborted) {
        active.current = null;
        setPending(false);
      }
    }
  }

  return (
    <AppLayout context="Mail Shield">
      <div className="app-page app-page--narrow">
      <section className="auth-card mail-shield" aria-labelledby="mail-shield-title">
        <h1 id="mail-shield-title" className="auth-title">Mail Shield</h1>
        <p className="auth-lede">
          Check the SPF, DKIM, DMARC, MTA-STS and TLS-RPT records published for a domain.
        </p>
        <form onSubmit={submit} className="mail-shield__form">
          <label htmlFor="mail-shield-domain">Domain</label>
          <input id="mail-shield-domain" value={domain} onChange={(event) => setDomain(event.target.value)}
            placeholder="example.com" required maxLength={253} spellCheck={false} autoCapitalize="none" />
          <label htmlFor="mail-shield-selectors">DKIM selectors (optional)</label>
          <input id="mail-shield-selectors" value={selectors} onChange={(event) => setSelectors(event.target.value)}
            aria-describedby="mail-shield-selector-help" spellCheck={false} autoCapitalize="none" maxLength={2031} />
          <small id="mail-shield-selector-help">Separate up to eight selectors with commas or spaces.</small>
          <button type="submit" className="btn-inline-action" disabled={pending || !domain.trim()}>Run audit</button>
        </form>
        {pending && <p role="status">Checking email security configuration…</p>}
        {error && <p role="alert">{error}</p>}
        {audit && (
          <section aria-label="Audit results">
            <h2>{audit.domain}</h2>
            <p role="status">{audit.findings.length} findings · {audit.dns_queries_used} DNS queries · {audit.runtime_seconds}s</p>
            <div className="mail-shield__results">
              {audit.findings.map((finding, index) => (
                <Finding key={index} finding={finding} />
              ))}
            </div>
            <h3>Audit limitations</h3>
            <ul>{audit.limitations.map((item) => <li key={item}>{item}</li>)}</ul>
          </section>
        )}
      </section>
      </div>
    </AppLayout>
  );
}
