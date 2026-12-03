/** Experimental local research, using real tenant-authenticated APIs. */
import { useEffect, useRef, useState } from 'react';
import { apiFetch } from '../../api/client.ts';
import { readCsrfToken } from '../../api/auth.ts';
import { AppLayout } from '../layouts/AppLayout.tsx';
import { useOrganizations } from '../organizations/OrganizationProvider.tsx';
import { Link } from '../router.tsx';
import './ExperimentalDiscoveryPage.css';

type Candidate = {
  canonical_hostname: string; observed: boolean; new_vs_baseline: boolean; score: number;
  source_ids: string[]; threat_verdict: string;
  evidence_summary?: {
    states: Record<string, boolean | string>; priority: number; priority_reasons: string[];
    evidence_gaps: string[]; policy: string;
    mail: { provider: string; mx_state: string; spf_state: string; dmarc_state: string;
      dmarc_policy: string | null; observed_at: string | null; note: string }[];
  };
  attributions: { source_id: string; observed_at: string | null; acquired_at: string;
    match_explanation: string; threat_category: string }[];
};
type Run = {
  run_id: string; mode: string; brand: string;
  checkpoint?: string; source_contributions?: Record<string, number>;
  sources: { source: string; state: string; mode: string; records: number }[];
  candidates: Candidate[];
  quota: { attempted: number; bytes: number; documented_credit_units: number; cache_hits: number };
};

export function ExperimentalDiscoveryPage() {
  const { activeOrganization } = useOrganizations();
  const organizationId = activeOrganization?.id;
  const [brands, setBrands] = useState<{ id: string; name: string }[]>([]);
  const [available, setAvailable] = useState<string[]>([]);
  const [brand, setBrand] = useState('paypal');
  const [sources, setSources] = useState(['DNSniffer', 'Predictive']);
  const [mode, setMode] = useState('REPLAY');
  const [result, setResult] = useState<Run | null>(null);
  const [evidence, setEvidence] = useState<unknown>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const generation = useRef(0);

  useEffect(() => {
    const controller = new AbortController();
    generation.current += 1;
    setResult(null); setEvidence(null); setBrands([]); setError(''); setLoading(false);
    if (organizationId) {
      void apiFetch('/api/experimental/discovery/brands', {
        headers: { 'X-Organization-Id': organizationId }, signal: controller.signal,
      }).then(async response => {
        if (!response.ok) throw new Error('Experimental discovery is unavailable.');
        const data = await response.json();
        if (!controller.signal.aborted) { setBrands(data.brands); setAvailable(data.sources); }
      }).catch(error => {
        if (!controller.signal.aborted) setError(String(error.message));
      });
    }
    return () => controller.abort();
  }, [organizationId]);

  async function post(path: string, body: unknown) {
    const response = await apiFetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Organization-Id': organizationId ?? '',
        'X-CSRF-Token': readCsrfToken() ?? '' },
      body: JSON.stringify(body),
    });
    if (!response.ok) throw new Error(response.status === 429
      ? 'Discovery rate limit reached.' : `Request failed (${response.status}).`);
    return response.json();
  }

  async function run() {
    const id = ++generation.current;
    setLoading(true); setError(''); setEvidence(null);
    try {
      const data = await post('/api/experimental/discovery/run', { brand, sources, mode, limit: 25 });
      if (id === generation.current) setResult(data);
    } catch (error) {
      if (id === generation.current) setError(String(error));
    } finally {
      if (id === generation.current) setLoading(false);
    }
  }

  async function inspect(candidate: Candidate, mode = 'REPLAY') {
    if (!result) return;
    const id = generation.current;
    try {
      const data = await post(`/api/experimental/discovery/runs/${result.run_id}/evidence`,
        { identity: candidate.canonical_hostname, mode });
      if (id === generation.current) setEvidence(data);
    } catch (error) {
      if (id === generation.current) setError(String(error));
    }
  }

  return <AppLayout context="Experimental discovery">
    <section className="proteus-panel hcd-discovery">
      <h1>Experimental hybrid discovery</h1>
      <p>Research only. Lexical resemblance is not confirmed targeting, authorization or maliciousness.</p>
      <label>Protected brand <select aria-label="Protected brand" value={brand}
        onChange={e => setBrand(e.target.value)}>
        {brands.map(b => <option key={b.id} value={b.id}>{b.name}</option>)}
      </select></label>
      <fieldset><legend>Qualified sources</legend>
        {available.map(source => <label key={source} style={{ marginRight: '1rem' }}>
          <input type="checkbox" checked={sources.includes(source)}
            onChange={() => setSources(current => current.includes(source)
              ? current.filter(s => s !== source) : [...current, source])} />{source}
        </label>)}
      </fieldset>
      <label>Mode <select aria-label="Discovery mode" value={mode} onChange={e => setMode(e.target.value)}>
        <option value="REPLAY">REPLAY — retained observations</option>
        <option value="LIVE">LIVE — bounded requests; cache hits labelled</option>
      </select></label>
      <button onClick={() => void run()} disabled={loading || !brands.length || !sources.length}>
        {loading ? 'Discovering…' : 'Start bounded discovery'}
      </button>
      {error && <p role="alert">{error}</p>}
      {result && <>
        <h2>{result.mode} results — {result.brand}</h2>
        <p>{result.checkpoint} · Source contributions among selected candidates:
          {' '}{Object.entries(result.source_contributions ?? {}).map(([source, count]) => `${source}: ${count}`).join('; ')}</p>
        <p>Request/credit consumption: {result.quota.attempted} attempts;
          {' '}{result.quota.documented_credit_units} documented credit units;
          {' '}{result.quota.bytes} bytes; {result.quota.cache_hits} cache hits.</p>
        <h3>Provider execution states</h3>
        <ul>{result.sources.map(s => <li key={s.source}>
          {s.source}: {s.state} · {s.mode} · {s.records} parsed records
        </li>)}</ul>
        {[true, false].map(observed => <section key={String(observed)}>
          <h3>{observed ? 'Observed candidates' : 'Predictive hypotheses — existence UNKNOWN'}</h3>
          <ul>{result.candidates.filter(c => c.observed === observed).map(candidate => <li key={candidate.canonical_hostname}>
            <code>{candidate.canonical_hostname}</code>
            {candidate.new_vs_baseline && <strong> · New versus baseline</strong>}
            {' '}· relevance {candidate.score} · {candidate.source_ids.join(', ')}
            {candidate.evidence_summary && <details>
              <summary>Investigation priority and evidence gaps</summary>
              <p>Experimental investigation priority: {candidate.evidence_summary.priority}.
                {' '}Reasons: {candidate.evidence_summary.priority_reasons.join(', ')}</p>
              <p>Independent evidence states:
                {' '}{Object.entries(candidate.evidence_summary.states).map(([key, value]) => `${key}: ${String(value)}`).join('; ')}</p>
              <p>Evidence gaps: {candidate.evidence_summary.evidence_gaps.join(', ')}</p>
              <h4>Passive mail infrastructure</h4>
              {candidate.evidence_summary.mail.length === 0 && <p>EVIDENCE_UNAVAILABLE</p>}
              {candidate.evidence_summary.mail.map((mail, i) => <p key={i}>
                {mail.provider}: MX {mail.mx_state}; SPF {mail.spf_state};
                DMARC {mail.dmarc_state} ({mail.dmarc_policy ?? 'UNKNOWN'});
                observed {mail.observed_at ?? 'UNKNOWN'}. {mail.note}
              </p>)}
              <p>{candidate.evidence_summary.policy}</p>
            </details>}
            <details><summary>Relevance and provenance</summary>
              {candidate.attributions.map((a, i) => <p key={i}>{a.source_id}: {a.match_explanation};
                observed {a.observed_at ?? 'UNKNOWN'}; acquired {a.acquired_at};
                provider category {a.threat_category}</p>)}
              <p>{candidate.threat_verdict}. Multiple sources do not establish independent corroboration.</p>
            </details>
            <button onClick={() => void inspect(candidate)}>Inspect selective evidence</button>
            {candidate.observed && <button onClick={() => void inspect(candidate, 'LIVE')}>
              Run bounded existing-data lookups
            </button>}
            {' '}<Link to="/cases">Continue in authorized case workspace</Link>
          </li>)}</ul>
        </section>)}
        {evidence !== null && <section><h3>Selective evidence</h3>
          <pre style={{ whiteSpace: 'pre-wrap' }}>{JSON.stringify(evidence, null, 2)}</pre></section>}
      </>}
    </section>
  </AppLayout>;
}
