import { readCsrfToken } from './auth.ts';
import { apiFetch, isCrossOriginApi } from './client.ts';

export interface MailEvidence {
  query_name: string;
  record_type: string;
  lookup_status: string;
  records: string[];
  source: string | null;
  checked_at: string | null;
  detail: string | null;
}

export interface MailFinding {
  check_type: 'spf' | 'dkim' | 'dmarc' | 'mta_sts' | 'tls_rpt' | 'mx';
  selector: string | null;
  status: 'pass' | 'warning' | 'fail' | 'unknown' | 'not_checked';
  configuration_status: string;
  code: string;
  severity: string;
  confidence: string;
  explanation: string;
  recommendation: string;
  evidence: MailEvidence[];
}

export interface MailAudit {
  domain: string;
  findings: MailFinding[];
  limitations: string[];
  dns_queries_used: number;
  runtime_seconds: number;
}

export async function auditMailDomain(
  domain: string, selectors: string[], signal: AbortSignal,
): Promise<MailAudit> {
  const headers = new Headers({ 'Content-Type': 'application/json' });
  const token = readCsrfToken();
  if (token && !isCrossOriginApi()) headers.set('X-CSRF-Token', token);
  const response = await apiFetch('/api/mail-shield/audit', {
    method: 'POST', headers, signal, body: JSON.stringify({ domain, selectors }),
  });
  if (!response.ok) {
    let detail = '';
    try {
      const payload = (await response.json()) as { detail?: unknown; error?: unknown };
      if (typeof payload.detail === 'string') detail = payload.detail;
      else if (typeof payload.error === 'string') detail = payload.error;
    } catch {
      // Keep status fallback when response is not JSON.
    }
    if (response.status === 422) {
      throw new Error(detail ? `HTTP 422 — ${detail}` : 'HTTP 422 — Enter a valid domain and up to eight valid DKIM selectors.');
    }
    if (response.status === 429) {
      throw new Error(detail ? `HTTP 429 — ${detail}` : 'HTTP 429 — Mail Shield is busy. Try again shortly.');
    }
    if (response.status === 401 || response.status === 403) {
      throw new Error(
        detail
          ? `HTTP ${response.status} — ${detail}`
          : `HTTP ${response.status} — Refresh the page or sign in to continue.`
      );
    }
    throw new Error(
      detail
        ? `HTTP ${response.status} — ${detail}`
        : `HTTP ${response.status} — The audit could not be completed. Try again shortly.`
    );
  }
  return response.json() as Promise<MailAudit>;
}
