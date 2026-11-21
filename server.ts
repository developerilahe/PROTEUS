import dotenv from 'dotenv';
dotenv.config({ override: true });
import dns from 'node:dns';
dns.setDefaultResultOrder('ipv4first');
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import express, { type Request, type Response } from 'express';
import { exportCsv, exportJson, generateMispEvent, generateTakedownReport } from './server/exporters.ts';
import { inspectFindings } from './server/inspection.ts';
import {
  buildCampaignClusters,
  buildGeoData,
  buildOsintMatrix,
  calculateAggregateImpact,
  getBrandDna,
  getDriftStatus,
  getHistoricalTimeline,
  getOsintIntel,
} from './server/intel.ts';
import { normalizeDomainInput, toAscii } from './server/normalize.ts';
import { generate } from './server/permutations.ts';
import { DynamicResolver, EnrichmentCache, getFixturePath } from './server/resolver.ts';
import {
  analyzeCandidate,
  assessBusinessImpact,
  assessDomain,
  calculateConfidence,
  sortFindings,
  tierCounts,
} from './server/scoring.ts';
import {
  TIER_ORDER,
  type DomainEnrichment,
  type Finding,
  type FindingSchema,
  type FindingStatus,
  type InspectionResultSchema,
  type ScanJob,
  type ScanRequest,
  type ScanResults,
  type Signal,
  type Tier,
} from './server/types.ts';
import { evaluateUrlRisk } from './server/url-risk.ts';
import {
  AiConfigurationError,
  AiRateLimitError,
  askProteusAssistant,
  assertWithinAiRateLimit,
  explainDomainTelemetry,
  formatGeminiUpstreamError,
} from './server/ai-analyst.ts';
import { optionalAuth, requireAuth, type AuthRequest } from './src/middleware/auth.ts';
import { getOrCreateUser } from './src/db/users.ts';
import { getUserPreferences, upsertUserPreferences } from './src/db/preferences.ts';
import {
  deleteUserScan,
  getUserScanById,
  listUserScans,
  saveUserScan,
} from './src/db/scans.ts';

const ROOT_DIR = process.cwd();
const PORT = Number(process.env.PORT) || 3000;
const FIXTURE_PATH = getFixturePath();
const ENRICHMENT_CACHE = new EnrichmentCache();
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const scanJobs = new Map<string, ScanJob>();

function hydrateJobFromResults(scanId: string, results: ScanResults): ScanJob {
  const job: ScanJob = {
    scan_id: scanId,
    request: {
      brand: results.brand,
      scan_pass: results.scan_pass === 2 ? 2 : 1,
      online_enrich: Boolean(results.online_enrich),
      inspect_websites: Boolean(results.inspect_websites),
      allowlist: [],
    },
    state: 'complete',
    progress_pct: 100,
    current_step: 'complete',
    domains_total: results.generated,
    domains_processed: results.generated,
    findings_so_far: results.findings.length,
    results,
    error: null,
    started_at: results.completed_at,
    updated_at: results.completed_at,
    completed_at: results.completed_at,
  };
  scanJobs.set(scanId, job);
  return job;
}

function threatIntelFromEnrichment(
  enrichment: DomainEnrichment
): Record<string, unknown> | null {
  const rep = enrichment.reputation;
  if (rep.status === 'found' && rep.data) {
    const intel: Record<string, unknown> = {
      malicious_votes: rep.data.malicious ?? 0,
      suspicious: rep.data.suspicious ?? 0,
      source: rep.source || 'reputation provider',
      checked_at: rep.checked_at,
      status: 'found',
    };
    if (rep.checked_at) {
      const ms = Date.parse(rep.checked_at);
      if (Number.isNaN(ms) || Date.now() - ms > 7 * 86_400_000) {
        intel.stale = true;
      }
    }
    return intel;
  }
  if (rep.status === 'no_records') {
    return {
      source: rep.source || 'reputation provider',
      checked_at: rep.checked_at,
      status: 'no_records',
    };
  }
  return null;
}

function toFindingSchema(params: {
  finding: Finding;
  brand: string;
  scanPass: number;
  onlineEnrich: boolean;
  inspectionResult: InspectionResultSchema | null;
  initialScore: number;
  initialTier: Tier;
  initialSignals: Signal[];
  finalScore?: number | null;
  finalTier?: Tier | null;
  finalSignals?: Signal[] | null;
  confidenceScore?: number | null;
  confidenceLevel?: string | null;
  confidenceFactors?: string[];
  confidenceMissing?: string[];
  businessImpact?: FindingSchema['business_impact'];
}): FindingSchema {
  const { finding, brand, scanPass, onlineEnrich } = params;
  const dna = getBrandDna(brand, finding, scanPass);
  const [drift, driftData] = getDriftStatus(finding);
  const osint = getOsintIntel(brand, finding, onlineEnrich);
  const timeline = getHistoricalTimeline(finding);
  const osintMatrix = buildOsintMatrix(brand, finding);

  const isLive = Boolean(finding.facts && finding.facts.is_live);
  let status: FindingStatus;
  if (drift) {
    status = 'DRIFT DETECTED';
  } else if (finding.facts && finding.facts.source !== 'LIVE PUBLIC') {
    status = 'FIXTURE';
  } else if (isLive) {
    status = 'LIVE INFRA';
  } else {
    status = 'UNRESOLVED';
  }

  const finalScoreVal =
    params.finalScore !== undefined && params.finalScore !== null
      ? params.finalScore
      : finding.score;
  const finalTierVal =
    params.finalTier !== undefined && params.finalTier !== null
      ? params.finalTier
      : finding.tier;
  const finalSignalsVal =
    params.finalSignals !== undefined && params.finalSignals !== null
      ? params.finalSignals
      : finding.signals;

  const signalTotal = finalSignalsVal.reduce((acc, s) => acc + s.points, 0);

  return {
    brand,
    candidate: finding.candidate,
    facts: finding.facts,
    signals: finalSignalsVal,
    tier: finalTierVal,
    score: finalScoreVal,
    similarity_pct: finding.similarity_pct,
    mutation_type: finding.mutation_type,
    status,
    osint,
    osint_matrix: osintMatrix,
    timeline,
    dna,
    drift,
    drift_data: driftData,
    inspection: params.inspectionResult,
    confidence_score: params.confidenceScore ?? null,
    confidence_level: params.confidenceLevel ?? null,
    confidence_factors: params.confidenceFactors ?? [],
    confidence_missing: params.confidenceMissing ?? [],
    business_impact: params.businessImpact ?? null,
    signal_total: signalTotal,
    score_capped: signalTotal > finalScoreVal,
    initial_score: params.initialScore,
    initial_tier: params.initialTier,
    initial_signals: params.initialSignals,
  };
}

interface ScanOwner {
  uid: string;
  email: string;
  displayName?: string | null;
}

async function runScanJob(scanId: string, owner?: ScanOwner): Promise<void> {
  const job = scanJobs.get(scanId);
  if (!job) return;

  try {
    const req = job.request;
    job.state = 'running';
    job.started_at = new Date().toISOString();
    job.updated_at = job.started_at;
    job.current_step = 'generating candidates';

    const normalizedBrand = normalizeDomainInput(req.brand) || req.brand.trim();
    job.request.brand = normalizedBrand;

    const resolver = new DynamicResolver(FIXTURE_PATH, req.online_enrich, ENRICHMENT_CACHE);
    const candidates = generate(normalizedBrand, 2000);
    const allowlist = new Set(req.allowlist.map((n) => toAscii(n).toLowerCase()));
    allowlist.add(toAscii(normalizedBrand).toLowerCase());

    job.domains_total = candidates.length;
    job.updated_at = new Date().toISOString();

    if (req.online_enrich) {
      job.current_step = 'discovering live domains';
      job.updated_at = new Date().toISOString();
      const nonAllowed = candidates.filter((c) => !allowlist.has(c.registrable.toLowerCase()));
      const tldSwaps = nonAllowed.filter((c) => c.technique === 'tld_swap').slice(0, 24);
      const combos = nonAllowed
        .filter((c) => c.technique === 'combosquatting' || c.technique === 'brand_service')
        .slice(0, 24);
      const others = nonAllowed
        .filter((c) => c.technique !== 'tld_swap' && c.technique !== 'combosquatting')
        .slice(0, 24);
      const precheckPool = [...tldSwaps, ...combos, ...others].map((c) => c.registrable);
      const discoveredLive = await resolver.precheckLiveDomains(precheckPool);

      // Reorder candidates so discovered live domains receive full RDAP/TLS/GeoIP budget first
      if (discoveredLive.size > 0) {
        candidates.sort((a, b) => {
          const aLive = discoveredLive.has(toAscii(a.registrable).toLowerCase()) ? 0 : 1;
          const bLive = discoveredLive.has(toAscii(b.registrable).toLowerCase()) ? 0 : 1;
          if (aLive !== bLive) return aLive - bLive;
          return 0;
        });
      }
    }

    const findings: Finding[] = [];
    const threatIntelByDomain = new Map<string, Record<string, unknown> | null>();

    for (let i = 0; i < candidates.length; i += 1) {
      const c = candidates[i];
      if (allowlist.has(c.registrable.toLowerCase())) continue;

      job.current_step = `analyzing ${c.registrable}`;
      job.domains_processed = i + 1;
      job.progress_pct = Math.floor(((i + 1) / candidates.length) * 100);
      job.updated_at = new Date().toISOString();

      const [facts, enrichment] = await resolver.resolve(c.registrable, c.registrable);
      const threatIntel = threatIntelFromEnrichment(enrichment);
      threatIntelByDomain.set(c.domain, threatIntel);
      if (!threatIntelByDomain.has(c.registrable)) {
        threatIntelByDomain.set(c.registrable, threatIntel);
      }

      const finding = analyzeCandidate(normalizedBrand, c, facts, allowlist, threatIntel);
      if (finding) {
        findings.push(finding);
        job.findings_so_far = findings.length;
      }

      if (i % 100 === 99) {
        await new Promise((resolve) => setImmediate(resolve));
      }
    }

    job.current_step = 'enriching findings';
    job.updated_at = new Date().toISOString();

    const ordered = sortFindings(findings);
    const geo = buildGeoData(ordered);
    const initialClusters = buildCampaignClusters(ordered);

    const domainClusterCount = new Map<string, number>();
    for (const cluster of initialClusters) {
      const count = cluster.members.length;
      for (const m of cluster.members) {
        const d = typeof m.domain === 'string' ? m.domain : '';
        if (d) domainClusterCount.set(d, count);
      }
    }

    let inspectionResults = new Map<string, InspectionResultSchema>();
    if (req.inspect_websites && ordered.length > 0) {
      job.current_step = 'inspecting websites';
      job.updated_at = new Date().toISOString();
      try {
        inspectionResults = await inspectFindings(ordered, req.brand);
      } catch (err) {
        job.error = `Inspection orchestration failed: ${err instanceof Error ? err.message : String(err)}`;
        job.current_step = 'inspection failed';
        job.updated_at = new Date().toISOString();
      }
    }

    const finalAssessments = new Map<string, ReturnType<typeof assessDomain>>();
    if (req.inspect_websites && inspectionResults.size > 0) {
      for (const f of ordered) {
        const insp = inspectionResults.get(f.candidate.domain);
        if (!insp) continue;
        const assessment = assessDomain({
          brand: req.brand,
          candidate: f.candidate,
          facts: f.facts,
          inspection: insp,
          threatIntel: threatIntelByDomain.get(f.candidate.domain) ?? null,
          relatedDomainsCount: domainClusterCount.get(f.candidate.domain) ?? 0,
        });
        finalAssessments.set(f.candidate.domain, assessment);
      }
    }

    const orderedFinal = [...ordered].sort((a, b) => {
      const aAss = finalAssessments.get(a.candidate.domain);
      const bAss = finalAssessments.get(b.candidate.domain);
      const aTier = aAss?.severity ?? a.tier;
      const bTier = bAss?.severity ?? b.tier;
      const tierDiff = (TIER_ORDER[aTier] ?? 3) - (TIER_ORDER[bTier] ?? 3);
      if (tierDiff !== 0) return tierDiff;
      const aScore = aAss?.risk_score ?? a.score;
      const bScore = bAss?.risk_score ?? b.score;
      if (bScore !== aScore) return bScore - aScore;
      return a.candidate.registrable.localeCompare(b.candidate.registrable);
    });

    const finalFindingsForImpact = orderedFinal.map((f) => {
      const ass = finalAssessments.get(f.candidate.domain);
      return ass ? { ...f, tier: ass.severity, score: ass.risk_score } : f;
    });
    const impact = calculateAggregateImpact(finalFindingsForImpact);

    const findingSchemas: FindingSchema[] = orderedFinal.map((f) => {
      const domain = f.candidate.domain;
      const ass = finalAssessments.get(domain);
      const insp = inspectionResults.get(domain) ?? null;

      let confScore: number;
      let confLevel: string;
      let confFactors: string[];
      let confMissing: string[];
      let businessImpact: FindingSchema['business_impact'];

      if (ass) {
        confScore = ass.confidence_score;
        confLevel = ass.confidence.level;
        confFactors = ass.confidence.factors;
        confMissing = ass.confidence.missing;
        businessImpact = ass.business_impact;
      } else {
        const conf = calculateConfidence(
          f.candidate,
          f.facts,
          null,
          threatIntelByDomain.get(domain) ?? null
        );
        confScore = conf.score;
        confLevel = conf.level;
        confFactors = conf.factors;
        confMissing = conf.missing;
        businessImpact = assessBusinessImpact(
          req.brand,
          f.score,
          f.signals,
          f.similarity_pct,
          domainClusterCount.get(domain) ?? 0
        );
      }

      return toFindingSchema({
        finding: f,
        brand: req.brand,
        scanPass: req.scan_pass,
        onlineEnrich: req.online_enrich,
        inspectionResult: insp,
        initialScore: f.score,
        initialTier: f.tier,
        initialSignals: f.signals,
        finalScore: ass?.risk_score ?? null,
        finalTier: ass?.severity ?? null,
        finalSignals: ass?.signals ?? null,
        confidenceScore: confScore,
        confidenceLevel: confLevel,
        confidenceFactors: confFactors,
        confidenceMissing: confMissing,
        businessImpact,
      });
    });

    const finalClusters = buildCampaignClusters(findingSchemas);
    const completedAt = new Date().toISOString();

    job.results = {
      scan_id: scanId,
      brand: req.brand,
      scan_pass: req.scan_pass,
      online_enrich: req.online_enrich,
      inspect_websites: req.inspect_websites,
      generated: candidates.length,
      tiers: tierCounts(findingSchemas),
      impact,
      findings: findingSchemas,
      geo,
      clusters: finalClusters,
      completed_at: completedAt,
    };

    job.state = 'complete';
    job.progress_pct = 100;
    job.current_step = 'complete';
    job.completed_at = completedAt;
    job.updated_at = completedAt;

    if (owner && job.results) {
      try {
        await saveUserScan({
          uid: owner.uid,
          email: owner.email,
          displayName: owner.displayName,
          results: job.results,
        });
      } catch (persistErr) {
        console.error('Failed to persist completed scan:', persistErr);
      }
    }
  } catch (err) {
    const failedAt = new Date().toISOString();
    job.state = 'failed';
    job.error = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    job.current_step = 'failed';
    job.updated_at = failedAt;
    job.completed_at = failedAt;
  }
}

function validateScanRequest(body: unknown): { ok: true; data: ScanRequest } | { ok: false; detail: string } {
  if (!body || typeof body !== 'object') {
    return { ok: false, detail: 'Request body must be a JSON object' };
  }
  const raw = body as Record<string, unknown>;
  if (typeof raw.brand !== 'string' || raw.brand.trim().length === 0) {
    return { ok: false, detail: 'brand must be a non-empty string' };
  }
  const scanPass = raw.scan_pass === undefined ? 1 : raw.scan_pass;
  if (scanPass !== 1 && scanPass !== 2) {
    return { ok: false, detail: 'scan_pass must be 1 or 2' };
  }
  const allowlist = Array.isArray(raw.allowlist)
    ? raw.allowlist.filter((item): item is string => typeof item === 'string')
    : [];
  return {
    ok: true,
    data: {
      brand: raw.brand,
      scan_pass: scanPass,
      online_enrich: Boolean(raw.online_enrich),
      inspect_websites: Boolean(raw.inspect_websites),
      allowlist,
    },
  };
}

async function startServer() {
  const app = express();
  app.use(express.json());

  app.post('/api/auth/sync', requireAuth, async (req: AuthRequest, res: Response) => {
    try {
      const uid = req.user!.uid;
      const email = req.user!.email ?? '';
      const displayName = typeof req.user!.name === 'string' ? req.user!.name : null;
      const user = await getOrCreateUser(uid, email, displayName);
      res.json({
        uid: user.uid,
        email: user.email,
        displayName: user.displayName,
      });
    } catch (error) {
      console.error('Failed to sync user:', error);
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to sync user' });
    }
  });

  app.get('/api/preferences', requireAuth, async (req: AuthRequest, res: Response) => {
    try {
      const uid = req.user!.uid;
      const email = req.user!.email ?? '';
      const displayName = typeof req.user!.name === 'string' ? req.user!.name : null;
      const prefs = await getUserPreferences(uid, email, displayName);
      res.json(prefs);
    } catch (error) {
      console.error('Failed to get user preferences:', error);
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to get preferences' });
    }
  });

  app.put('/api/preferences', requireAuth, async (req: AuthRequest, res: Response) => {
    try {
      const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
      const uid = req.user!.uid;
      const email = req.user!.email ?? '';
      const displayName = typeof req.user!.name === 'string' ? req.user!.name : null;
      const prefs = await upsertUserPreferences({
        uid,
        email,
        displayName,
        patch: {
          live_lookup_enabled:
            typeof body.live_lookup_enabled === 'boolean' ? body.live_lookup_enabled : undefined,
          inspect_websites_enabled:
            typeof body.inspect_websites_enabled === 'boolean' ? body.inspect_websites_enabled : undefined,
          auto_drift_check:
            typeof body.auto_drift_check === 'boolean' ? body.auto_drift_check : undefined,
          default_takedown_channel:
            typeof body.default_takedown_channel === 'string'
              ? body.default_takedown_channel
              : undefined,
          allowlist_csv:
            typeof body.allowlist_csv === 'string' ? body.allowlist_csv : undefined,
        },
      });
      res.json(prefs);
    } catch (error) {
      console.error('Failed to save user preferences:', error);
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to save preferences' });
    }
  });

  app.post('/api/inspect-url', optionalAuth, async (req: AuthRequest, res: Response) => {
    const raw = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const rawUrl = typeof raw.url === 'string' ? raw.url.trim() : '';
    const referenceBrand = typeof raw.brand === 'string' ? raw.brand.trim() : null;
    if (!rawUrl) {
      res.status(422).json({ detail: 'url must be a non-empty string' });
      return;
    }
    try {
      const evaluation = await evaluateUrlRisk({
        rawUrl,
        referenceBrand,
        cache: ENRICHMENT_CACHE,
      });
      res.json(evaluation);
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Failed to evaluate URL risk';
      res.status(422).json({ detail: message });
    }
  });

  app.post('/api/ai/explain-domain', optionalAuth, async (req: AuthRequest, res: Response) => {
    const clientIp =
      (typeof req.headers['x-forwarded-for'] === 'string'
        ? req.headers['x-forwarded-for'].split(',')[0]?.trim()
        : '') ||
      req.ip ||
      'unknown';

    const raw = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const domain = typeof raw.domain === 'string' ? raw.domain.trim() : '';
    const question = typeof raw.question === 'string' ? raw.question.trim() : undefined;
    const finding =
      raw.finding && typeof raw.finding === 'object'
        ? (raw.finding as Record<string, unknown>)
        : null;
    const history = Array.isArray(raw.history)
      ? raw.history
          .filter(
            (item): item is { role: 'user' | 'assistant'; text: string } =>
              Boolean(item) &&
              typeof item === 'object' &&
              ((item as { role?: unknown }).role === 'user' ||
                (item as { role?: unknown }).role === 'assistant') &&
              typeof (item as { text?: unknown }).text === 'string'
          )
          .slice(-4)
      : [];

    if (!domain || !finding) {
      res.status(422).json({ detail: 'domain and finding telemetry object are required' });
      return;
    }

    try {
      assertWithinAiRateLimit(clientIp);
      const explanation = await explainDomainTelemetry({
        domain,
        question,
        finding,
        history,
      });
      res.json(explanation);
    } catch (error) {
      if (error instanceof AiRateLimitError) {
        res.status(429).json({ detail: error.message });
        return;
      }
      if (error instanceof AiConfigurationError) {
        res.status(503).json({ detail: error.message });
        return;
      }
      const formatted = formatGeminiUpstreamError(error);
      res.status(formatted.status).json({ detail: formatted.detail });
    }
  });

  app.post('/api/ai/assistant', optionalAuth, async (req: AuthRequest, res: Response) => {
    const clientIp =
      (typeof req.headers['x-forwarded-for'] === 'string'
        ? req.headers['x-forwarded-for'].split(',')[0]?.trim()
        : '') ||
      req.ip ||
      'unknown';

    const raw = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const message = typeof raw.message === 'string' ? raw.message.trim() : '';
    const history = Array.isArray(raw.history)
      ? raw.history
          .filter(
            (item): item is { role: 'user' | 'assistant'; text: string } =>
              Boolean(item) &&
              typeof item === 'object' &&
              ((item as { role?: unknown }).role === 'user' ||
                (item as { role?: unknown }).role === 'assistant') &&
              typeof (item as { text?: unknown }).text === 'string'
          )
          .slice(-8)
      : [];
    const contextObj =
      raw.context && typeof raw.context === 'object'
        ? (raw.context as Record<string, unknown>)
        : {};
    const route = typeof contextObj.route === 'string' ? contextObj.route.trim() : undefined;

    if (!message) {
      res.status(422).json({ detail: 'message must be a non-empty string' });
      return;
    }

    try {
      assertWithinAiRateLimit(clientIp);
      const result = await askProteusAssistant({
        message,
        history,
        context: { route },
      });
      res.json(result);
    } catch (error) {
      if (error instanceof AiRateLimitError) {
        res.status(429).json({ detail: error.message });
        return;
      }
      if (error instanceof AiConfigurationError) {
        res.status(503).json({ detail: error.message });
        return;
      }
      const formatted = formatGeminiUpstreamError(error);
      res.status(formatted.status).json({ detail: formatted.detail });
    }
  });

  app.get('/api/history/scans', requireAuth, async (req: AuthRequest, res: Response) => {
    try {
      const scans = await listUserScans(req.user!.uid);
      res.json({ scans });
    } catch (error) {
      console.error('Failed to list saved scans:', error);
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to list saved scans' });
    }
  });

  app.get('/api/history/scans/:scan_id', requireAuth, async (req: AuthRequest, res: Response) => {
    const scanId = String(req.params.scan_id || '');
    if (!UUID_RE.test(scanId)) {
      res.status(422).json({ detail: 'Invalid scan_id UUID' });
      return;
    }
    try {
      const saved = await getUserScanById(req.user!.uid, scanId);
      if (!saved) {
        res.status(404).json({ detail: 'Saved scan not found' });
        return;
      }
      if (!scanJobs.has(scanId)) {
        hydrateJobFromResults(scanId, saved);
      }
      res.json(saved);
    } catch (error) {
      console.error('Failed to load saved scan:', error);
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load saved scan' });
    }
  });

  app.delete('/api/history/scans/:scan_id', requireAuth, async (req: AuthRequest, res: Response) => {
    const scanId = String(req.params.scan_id || '');
    if (!UUID_RE.test(scanId)) {
      res.status(422).json({ detail: 'Invalid scan_id UUID' });
      return;
    }
    try {
      const deleted = await deleteUserScan(req.user!.uid, scanId);
      if (!deleted) {
        res.status(404).json({ detail: 'Saved scan not found' });
        return;
      }
      res.json({ deleted: true, scan_id: scanId });
    } catch (error) {
      console.error('Failed to delete saved scan:', error);
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to delete saved scan' });
    }
  });

  app.post('/api/scan', optionalAuth, (req: AuthRequest, res: Response) => {
    const parsed = validateScanRequest(req.body);
    if (!parsed.ok) {
      res.status(422).json({ detail: parsed.detail });
      return;
    }

    const scanId = randomUUID();
    const job: ScanJob = {
      scan_id: scanId,
      request: parsed.data,
      state: 'pending',
      progress_pct: 0,
      current_step: 'initializing',
      domains_total: 0,
      domains_processed: 0,
      findings_so_far: 0,
      results: null,
      error: null,
      started_at: null,
      updated_at: null,
      completed_at: null,
    };
    scanJobs.set(scanId, job);
    const owner: ScanOwner | undefined = req.user
      ? {
          uid: req.user.uid,
          email: req.user.email ?? '',
          displayName: typeof req.user.name === 'string' ? req.user.name : null,
        }
      : undefined;
    setImmediate(() => {
      void runScanJob(scanId, owner);
    });

    res.json({
      scan_id: scanId,
      status: 'pending',
      message: 'Scan started. Poll /api/scan/{scan_id}/status for progress.',
    });
  });

  app.get('/api/scan/:scan_id/status', (req: Request, res: Response) => {
    const scanId = String(req.params.scan_id || '');
    if (!UUID_RE.test(scanId)) {
      res.status(422).json({ detail: 'Invalid scan_id UUID' });
      return;
    }
    const job = scanJobs.get(scanId);
    if (!job) {
      res.status(404).json({ detail: 'Scan not found' });
      return;
    }
    const now = new Date().toISOString();
    res.json({
      scan_id: job.scan_id,
      status: job.state,
      progress_pct: job.progress_pct,
      current_step: job.current_step,
      domains_total: job.domains_total,
      domains_processed: job.domains_processed,
      findings_so_far: job.findings_so_far,
      started_at: job.started_at ?? now,
      updated_at: job.updated_at ?? now,
      error: job.error,
    });
  });

  app.get('/api/scan/:scan_id/results', optionalAuth, async (req: AuthRequest, res: Response) => {
    const scanId = String(req.params.scan_id || '');
    if (!UUID_RE.test(scanId)) {
      res.status(422).json({ detail: 'Invalid scan_id UUID' });
      return;
    }
    const job = scanJobs.get(scanId);
    if (!job) {
      if (req.user) {
        try {
          const saved = await getUserScanById(req.user.uid, scanId);
          if (saved) {
            hydrateJobFromResults(scanId, saved);
            res.json(saved);
            return;
          }
        } catch (error) {
          console.error('Failed to look up scan in history:', error);
        }
      }
      res.status(404).json({ detail: 'Scan not found' });
      return;
    }
    if (job.state !== 'complete') {
      res.status(409).json({ detail: `Scan not complete (state: ${job.state})` });
      return;
    }
    if (!job.results) {
      res.status(500).json({ detail: 'Scan complete but no results' });
      return;
    }
    res.json(job.results);
  });

  app.get('/api/export/csv', (req: Request, res: Response) => {
    const scanId = String(req.query.scan_id ?? '');
    const job = scanJobs.get(scanId);
    if (!job || !job.results) {
      res.status(404).send('No scan data available');
      return;
    }
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename=proteus_triage_${scanId}.csv`
    );
    res.send(exportCsv(job.results.findings));
  });

  app.get('/api/export/json', (req: Request, res: Response) => {
    const scanId = String(req.query.scan_id ?? '');
    const job = scanJobs.get(scanId);
    if (!job || !job.results) {
      res.status(404).send('No scan data available');
      return;
    }
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename=proteus_triage_${scanId}.json`
    );
    res.send(
      exportJson(job.results.findings, job.results.brand, job.results.clusters)
    );
  });

  app.get('/api/export/misp/:domain', (req: Request, res: Response) => {
    const scanId = String(req.query.scan_id ?? '');
    const domain = String(req.params.domain ?? '');
    const job = scanJobs.get(scanId);
    if (!job || !job.results) {
      res.status(404).send('No scan data available');
      return;
    }
    const found = job.results.findings.find(
      (f) => f.candidate.domain === domain || f.candidate.ascii_form === domain
    );
    if (!found) {
      res.status(404).json({ detail: 'Domain not found in current scan' });
      return;
    }
    const safeDomain = found.candidate.ascii_form.replace(/\./g, '_');
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename=proteus_misp_${safeDomain}.json`
    );
    res.send(JSON.stringify(generateMispEvent(found), null, 2));
  });

  app.get('/api/takedown/:domain', (req: Request, res: Response) => {
    const scanId = String(req.query.scan_id ?? '');
    const channel = String(req.query.channel ?? 'Domain Registrar');
    const domain = String(req.params.domain ?? '');
    const job = scanJobs.get(scanId);
    if (!job || !job.results) {
      res.status(404).json({ detail: 'Scan not found' });
      return;
    }
    const found = job.results.findings.find((f) => f.candidate.domain === domain);
    if (!found) {
      res.status(404).json({ detail: 'Domain not found in current scan' });
      return;
    }
    if (!found.facts || !found.facts.is_live) {
      res.json({ error: 'No active hosting observed. Takedown not applicable.' });
      return;
    }
    res.json({
      report: generateTakedownReport(found, channel),
      misp: generateMispEvent(found),
    });
  });

  app.get('/api/screenshot/:scan_id/:reference_id', (req: Request, res: Response) => {
    const scanId = String(req.params.scan_id ?? '');
    const referenceId = String(req.params.reference_id ?? '');
    const job = scanJobs.get(scanId);
    if (!job || !job.results) {
      res.status(404).json({ detail: 'Scan not found' });
      return;
    }
    const authorized = job.results.findings.some((f) =>
      Object.values(f.inspection?.screenshots ?? {}).some((ref) => ref.path === referenceId)
    );
    if (!authorized) {
      const belongsElsewhere = [...scanJobs.values()].some(
        (other) =>
          other.scan_id !== scanId &&
          other.results?.findings.some((f) =>
            Object.values(f.inspection?.screenshots ?? {}).some(
              (ref) => ref.path === referenceId
            )
          )
      );
      if (belongsElsewhere) {
        res.status(403).json({ detail: 'Screenshot not authorized for this scan' });
        return;
      }
      res.status(404).json({ detail: 'Screenshot not found' });
      return;
    }
    res.status(404).json({ detail: 'Screenshot file not found' });
  });

  // Any unmatched /api/* path returns JSON 404 instead of SPA HTML
  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ detail: 'Not Found' });
  });

  const httpServer = http.createServer(app);

  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(ROOT_DIR, 'frontend', 'dist');
    app.use(express.static(distDir));
    app.use((_req: Request, res: Response) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Frontend build not found');
      }
    });
  } else {
    const { createServer } = await import('vite');
    const vite = await createServer({
      configFile: path.resolve(ROOT_DIR, 'frontend', 'vite.config.ts'),
      root: path.resolve(ROOT_DIR, 'frontend'),
      server: {
        middlewareMode: true,
        hmr: false,
        ws: { server: httpServer },
        watch: null,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`PROTEUS server listening on http://0.0.0.0:${PORT}`);
  });
}

void startServer();
