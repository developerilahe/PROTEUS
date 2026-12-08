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
  verification?: {
    dns_evaluated: boolean; fresh_dns: boolean; dns_existence: boolean;
    address_resolution: boolean; public_addresses: string[];
    registration_evidence: boolean; investigation_ready: boolean;
    evidence_conflict: boolean; evidence_confidence: string;
    brand_relevance: number; legitimate_association: string;
    priority: number; priority_reasons: string[]; maliciousness: string;
    mail: { mx_state: string; spf_state: string; dmarc_state: string;
      dmarc_policy: string | null; dmarc_scope: string | null; complete: boolean };
    correlation: { provider_count: number; independent_corroboration: boolean };
    threat_associations: unknown[]; policy: string; limitations: string[];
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
type Detection = {
  detector_version: string; classification: string; model_score: number | null;
  model_score_semantics: string; available_modalities: Record<string, boolean>;
  brand_identification: string; authorization: string; evidence_confidence: string;
  investigation_priority: string; priority_explanation: string;
  missing_evidence_warnings: string[]; evidence_reference: string; retention: string;
};
type Capture = {
  id: string; organization_id: string; requested_url: string; final_url: string | null;
  status: string; population: string; capture_timestamp: number | null; expires_at: number;
  artifacts: Record<string, {sha256: string; bytes: number}>;
  detection: Detection & {refined_classification?: string};
  visual: Record<string, unknown>; forms: unknown; redirects: unknown; limitations: string[];
};

function CaptureEvidence({capture, organizationId}: {capture: Capture; organizationId: string}) {
  const [image, setImage] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    let objectUrl = '';
    setImage('');
    if (capture.artifacts['screenshot.png']) {
      void apiFetch(`/api/experimental/discovery/inspections/${capture.id}/screenshot`, {
        headers: {'X-Organization-Id': organizationId}, signal: controller.signal,
      }).then(async response => {
        if (!response.ok || response.headers.get('content-type') !== 'image/png') return;
        const blob = await response.blob();
        if (controller.signal.aborted) return;
        objectUrl = URL.createObjectURL(blob);
        setImage(objectUrl);
      }).catch(() => { /* Unavailable evidence remains unavailable. */ });
    }
    return () => { controller.abort(); if (objectUrl) URL.revokeObjectURL(objectUrl); };
  }, [capture.id, organizationId]);
  return <article aria-label="Captured website evidence">
    <h3>{capture.status} — {capture.population}</h3>
    <p>Requested: {capture.requested_url}; final: {capture.final_url ?? 'UNAVAILABLE'}</p>
    <p>Captured: {capture.capture_timestamp ? new Date(capture.capture_timestamp * 1000).toISOString() : 'UNAVAILABLE'}.
      {' '}Expires: {new Date(capture.expires_at * 1000).toISOString()}</p>
    {image ? <img src={image} alt={`Actual captured website: ${capture.requested_url}`}
      style={{maxWidth: '100%', maxHeight: 600, objectFit: 'contain'}} /> : <p>Screenshot unavailable</p>}
    <p>Screenshot SHA-256: {capture.artifacts['screenshot.png']?.sha256 ?? 'UNAVAILABLE'}</p>
    <p>HTML SHA-256: {capture.artifacts['snapshot.html']?.sha256 ?? 'UNAVAILABLE'}</p>
    <p>Experimental classification: {capture.detection.refined_classification ?? capture.detection.classification}.
      {' '}Model: {capture.detection.detector_version}; authorization: {capture.detection.authorization}.</p>
    <p>{capture.detection.model_score_semantics}</p>
    <details><summary>Captured form and redirect evidence</summary>
      <pre>{JSON.stringify({forms: capture.forms, redirects: capture.redirects}, null, 2)}</pre></details>
    <details><summary>OCR and visual evidence</summary><pre>{JSON.stringify(capture.visual, null, 2)}</pre></details>
    <ul>{capture.limitations.map(item => <li key={item}>{item}</li>)}</ul>
  </article>;
}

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
  const [archiveUrl, setArchiveUrl] = useState('');
  const [archiveHtml, setArchiveHtml] = useState('');
  const [detection, setDetection] = useState<Detection | null>(null);
  const [captures, setCaptures] = useState<Capture[]>([]);
  const generation = useRef(0);

  useEffect(() => {
    const controller = new AbortController();
    generation.current += 1;
    setResult(null); setEvidence(null); setBrands([]); setError(''); setLoading(false);
    setDetection(null); setArchiveUrl(''); setArchiveHtml('');
    setCaptures([]);
    if (organizationId) {
      void apiFetch('/api/experimental/discovery/inspections', {
        headers: {'X-Organization-Id': organizationId}, signal: controller.signal,
      }).then(async response => {
        if (response.ok) {
          const data = await response.json();
          if (!controller.signal.aborted) setCaptures(data.records);
        }
      }).catch(() => {});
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

  async function detectArchive() {
    const id = ++generation.current;
    setLoading(true); setError(''); setDetection(null);
    try {
      const data = await post('/api/experimental/discovery/detect',
        { url: archiveUrl, html: archiveHtml || null });
      if (id === generation.current) setDetection(data);
    } catch (error) {
      if (id === generation.current) setError(String(error));
    } finally {
      if (id === generation.current) setLoading(false);
    }
  }

  async function captureFixture() {
    const id = ++generation.current;
    setLoading(true); setError('');
    try {
      const data = await post('/api/experimental/discovery/inspections/controlled-fixture', {});
      if (id === generation.current) setCaptures(current => [...data.records, ...current]);
    } catch (error) {
      if (id === generation.current) setError(String(error));
    } finally {
      if (id === generation.current) setLoading(false);
    }
  }

  async function inspectEligible() {
    if (!result) return;
    const id = ++generation.current;
    setLoading(true); setError('');
    try {
      const data = await post(`/api/experimental/discovery/runs/${result.run_id}/inspect`, {});
      if (id === generation.current) {
        setCaptures(current => [...data.records, ...current]);
        setEvidence(data);
      }
    } catch (error) {
      if (id === generation.current) setError(String(error));
    } finally {
      if (id === generation.current) setLoading(false);
    }
  }

  return <AppLayout context="Experimental discovery">
    <section className="proteus-panel hcd-discovery">
      <h1>Experimental hybrid discovery</h1>
      <p>Research only. Lexical resemblance is not confirmed targeting, authorization or maliciousness.</p>
      <details>
        <summary>Captured website investigations</summary>
        <p>Controlled fixture capture requires verified disposable infrastructure.
          Live automatic collection is disabled by default. Archived HTML is never rendered.</p>
        <button onClick={() => void captureFixture()} disabled={loading || !organizationId}>
          Capture controlled website fixture
        </button>
        <button onClick={() => void inspectEligible()} disabled={loading || !result || !organizationId}>
          Inspect eligible verified websites
        </button>
        <p>Batch selection additionally requires administrator enablement for this organization
          and an operator-approved HCD5 scope. Missing permission evidence causes a skip.</p>
        {organizationId && captures.filter(c => c.organization_id === organizationId).map(c =>
          <CaptureEvidence key={c.id} capture={c} organizationId={organizationId} />)}
      </details>
      <details>
        <summary>Experimental archived-evidence detection</summary>
        <p>Local URL and static HTML analysis. The URL is not visited and page scripts are not executed.</p>
        <label>Archived page URL <input aria-label="Archived page URL" value={archiveUrl}
          maxLength={8192} onChange={e => setArchiveUrl(e.target.value)} /></label>
        <label>Archived HTML <textarea aria-label="Archived HTML" value={archiveHtml}
          maxLength={2_000_000} onChange={e => setArchiveHtml(e.target.value)} /></label>
        <button aria-label="Analyze archived evidence" onClick={() => void detectArchive()} disabled={loading || !organizationId || !archiveUrl}>
          Analyze archived evidence
        </button>
        {detection && <section aria-label="Experimental detection result">
          <h3>Experimental classification: {detection.classification}</h3>
          <p>Detector {detection.detector_version}</p>
          <p>Available modalities: {Object.entries(detection.available_modalities)
            .map(([name, available]) => `${name}: ${available ? 'available' : 'missing'}`).join('; ')}</p>
          <p>Model estimate: {detection.model_score?.toFixed(3) ?? 'UNAVAILABLE'}.
            {' '}{detection.model_score_semantics}</p>
          <p>Brand {detection.brand_identification}; authorization {detection.authorization};
            {' '}evidence confidence {detection.evidence_confidence}.</p>
          <p>Investigation priority: {detection.investigation_priority}.
            {' '}{detection.priority_explanation}</p>
          <ul>{detection.missing_evidence_warnings.map(warning => <li key={warning}>{warning}</li>)}</ul>
          <p>Evidence SHA-256: <code>{detection.evidence_reference}</code></p>
          <p>{detection.retention}</p>
        </section>}
      </details>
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
              {candidate.verification && <div>
                <h4>Verification evidence (HCD5)</h4>
                <p>DNS evaluated {String(candidate.verification.dns_evaluated)} ·
                  fresh {String(candidate.verification.fresh_dns)} ·
                  address resolution {String(candidate.verification.address_resolution)} ·
                  conflict {String(candidate.verification.evidence_conflict)} ·
                  confidence {candidate.verification.evidence_confidence}</p>
                <p>Registration evidence {String(candidate.verification.registration_evidence)}
                  {' '}· investigation-ready {String(candidate.verification.investigation_ready)}
                  {' '}· priority {candidate.verification.priority}
                  {' '}({candidate.verification.priority_reasons.join(', ')})</p>
                <p>MX {candidate.verification.mail.mx_state} ·
                  SPF {candidate.verification.mail.spf_state} ·
                  DMARC {candidate.verification.mail.dmarc_state}
                  ({candidate.verification.mail.dmarc_policy ?? 'UNKNOWN'},
                  scope {candidate.verification.mail.dmarc_scope ?? 'UNKNOWN'})</p>
                <p>Threat associations {candidate.verification.threat_associations.length} ·
                  independent corroboration {String(candidate.verification.correlation.independent_corroboration)}
                  {' '}· maliciousness {candidate.verification.maliciousness}</p>
                <p>Legitimate association {candidate.verification.legitimate_association}.
                  {' '}{candidate.verification.policy}</p>
              </div>}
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
