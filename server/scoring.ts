import { skeleton } from './confusables.ts';
import { luresIn, RISKY_TLD_SET, tldOf, TYPO_TLD_SET } from './lures.ts';
import {
  brandInSubdomainOnly,
  hasMixedScript,
  normalize,
  toAscii,
} from './normalize.ts';
import { damerauLevenshtein } from './similarity.ts';
import {
  TIER_ORDER,
  type BusinessImpact,
  type Candidate,
  type DnsFacts,
  type Finding,
  type InspectionResultSchema,
  type Signal,
  type Tier,
} from './types.ts';

const TECHNIQUE_CAP = 50;
const SIMILARITY_CAP = 25;
const LURE_CAP = 10;
const INFRA_CAP = 15;
const THREAT_INTEL_CAP = 20;
const BRANDING_CAP = 15;
const CREDENTIAL_FORM_CAP = 25;
const REDIRECT_CAP = 10;
const OVERALL_SCORE_CAP = 100;

const MUTATION_LABELS: Record<string, string> = {
  digit_for_letter: 'Digit-for-letter substitution',
  drop_char: 'Character omission',
  insert_char: 'Character insertion',
  double_char: 'Character repetition',
  swap_adjacent: 'Adjacent character transposition',
  insert_hyphen: 'Hyphenation',
  prepend_token: 'Prefix token addition',
  append_token: 'Suffix token addition',
  brand_plus_token: 'Combosquatting (brand + token)',
  token_plus_brand: 'Combosquatting (token + brand)',
  swap_tld: 'TLD substitution',
  single_char_swap: 'Single-character homoglyph swap',
  full_idn_label: 'Full IDN label (Punycode)',
  partial_idn_label: 'Partial IDN label (Punycode)',
  brand_as_subdomain: 'Brand as subdomain of attacker parent',
  drop_inner_letter: 'Brand abbreviation',
  first_plus_last_two: 'Abbreviated brand (first + last two)',
  initial_plus_keyword: 'Initial + keyword abbreviation',
  brand_plus_geo: 'Brand + geography',
  brand_geo_concat: 'Brand + geography (concatenated)',
  brand_plus_service: 'Brand + service word',
  typo_plus_keyword: 'Typo + keyword combo',
  transposed_plus_keyword: 'Transposition + keyword combo',
  unknown: 'Unclassified mutation',
};

function sig(
  key: string,
  label: string,
  points: number,
  evidence = '',
  provenance = ''
): Signal {
  return { key, label, points, evidence, provenance };
}

function capSignals(signals: Signal[], cap: number): Signal[] {
  const out: Signal[] = [];
  let total = 0;
  for (const s of signals) {
    if (total + s.points <= cap) {
      out.push(s);
      total += s.points;
    }
  }
  return out;
}

function brandLabelOf(brand: string): string {
  return normalize(brand).split('.')[0];
}

export function computeSimilarityPct(brandLabel: string, regLabel: string): number {
  if (!regLabel) return 0;
  if (regLabel === brandLabel) return 100;
  const brandSk = skeleton(brandLabel);
  const regSk = skeleton(regLabel);
  if (regSk === brandSk && regLabel !== brandLabel) return 96;
  if (brandSk && regSk.includes(brandSk)) {
    const extra = Math.max(0, regSk.length - brandSk.length);
    return Math.max(65, 100 - 3 * extra);
  }
  const dist = damerauLevenshtein(brandLabel, regLabel);
  const ratio = 1.0 - dist / Math.max(brandLabel.length, regLabel.length);
  return Math.max(0, Math.min(100, Math.round(ratio * 100)));
}

function techniqueSignal(candidate: Candidate): Signal {
  const base = Math.min(TECHNIQUE_CAP, Math.floor(candidate.weight / 2));
  const titleTech = candidate.technique
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());
  return sig(
    'technique_baseline',
    `Technique: ${titleTech} (${candidate.importance})`,
    base,
    `Initial heuristic weight ${candidate.weight}/100 — adjusted by context`,
    'heuristic'
  );
}

function similaritySignals(brand: string, candidate: Candidate): Signal[] {
  const out: Signal[] = [];
  const brandLabel = brandLabelOf(brand);
  const brandSk = skeleton(brandLabel);
  const reg = candidate.registrable.toLowerCase();
  const regLabel = reg.split('.')[0];
  const regSk = skeleton(regLabel);

  if (brandInSubdomainOnly(brandLabel, candidate.domain)) {
    out.push(
      sig(
        'brand_in_subdomain_only',
        'Brand only in subdomain',
        15,
        `eTLD+1=${candidate.registrable}`,
        'lexical'
      )
    );
  } else if (regSk === brandSk && regLabel !== brandLabel) {
    out.push(
      sig(
        'homoglyph_clone',
        'Skeleton-identical clone',
        15,
        `'${regLabel}' folds to '${regSk}'`,
        'lexical'
      )
    );
  } else if (regLabel === brandLabel && reg !== normalize(brand)) {
    out.push(
      sig(
        'tld_swap_same_label',
        'Brand label reused on another TLD',
        12,
        `eTLD+1=${candidate.registrable}`,
        'lexical'
      )
    );
  } else {
    const dist = damerauLevenshtein(brandLabel, regLabel);
    if (dist === 1) {
      out.push(sig('typosquat_distance_1', 'Edit distance 1 from brand', 12, '', 'lexical'));
    } else if (dist === 2) {
      out.push(sig('typosquat_distance_2', 'Edit distance 2 from brand', 7, '', 'lexical'));
    } else if (reg.includes(brandLabel)) {
      out.push(
        sig(
          'brand_in_registrable',
          'Brand embedded in registrable',
          12,
          `'${brandLabel}' in '${reg}'`,
          'lexical'
        )
      );
    }
  }

  if (hasMixedScript(reg)) {
    out.push(
      sig(
        'mixed_script',
        'Mixed-script label (Latin + Cyrillic/Greek)',
        3,
        '',
        'lexical'
      )
    );
  }
  if (
    toAscii(candidate.registrable)
      .split('.')
      .some((lbl) => lbl.startsWith('xn--'))
  ) {
    out.push(
      sig(
        'punycode_label',
        'Punycode (xn--) label present',
        2,
        candidate.ascii_form || candidate.domain,
        'lexical'
      )
    );
  }
  return capSignals(out, SIMILARITY_CAP);
}

function lureSignals(candidate: Candidate): Signal[] {
  const out: Signal[] = [];
  const lures = luresIn(candidate.registrable);
  if (lures.length > 0) {
    out.push(sig('lure_present', 'Brand-lure token present', 6, lures.join(', '), 'heuristic'));
  }
  if (
    candidate.technique === 'brand_typo_keyword' ||
    candidate.technique === 'combosquatting'
  ) {
    out.push(
      sig('technique_combo', 'Combined typo + lure construction', 4, '', 'heuristic')
    );
  }
  return capSignals(out, LURE_CAP);
}

function infraSignals(facts: DnsFacts | null, candidate: Candidate): Signal[] {
  const out: Signal[] = [];
  const fixture = Boolean(facts && facts.source !== 'LIVE PUBLIC');
  const baseProv = fixture ? 'fixture' : 'observed';

  if (facts !== null) {
    if (facts.a_records.length > 0 || facts.aaaa_records.length > 0) {
      const ips = [...facts.a_records, ...facts.aaaa_records].slice(0, 2).join(', ');
      out.push(sig('a_record', 'Live DNS (A/AAAA)', 5, ips, baseProv));
    }
    if (facts.mx_records.length > 0) {
      out.push(
        sig('mx_present', 'Mail-enabled (MX present)', 4, facts.mx_records.slice(0, 2).join(', '), baseProv)
      );
    }
    if (facts.mx_records.length > 0 && !facts.spf) {
      out.push(sig('spf_absent', 'SPF record absent or weak', 2, '', baseProv));
    }
    if (facts.mx_records.length > 0 && !facts.dmarc) {
      out.push(sig('dmarc_absent', 'DMARC record absent', 2, '', baseProv));
    }
    if (facts.created_days_ago !== null && facts.created_days_ago < 30) {
      out.push(
        sig('fresh_domain', `Registered ${facts.created_days_ago}d ago`, 2, '', baseProv)
      );
    }
  }
  const tld = tldOf(candidate.registrable);
  if (RISKY_TLD_SET.has(tld) || TYPO_TLD_SET.has(tld)) {
    out.push(sig('risky_tld', `Risky/typo TLD .${tld}`, 2, '', 'static'));
  }
  return capSignals(out, INFRA_CAP);
}

function threatIntelSignals(threatIntel: Record<string, unknown> | null): Signal[] {
  if (!threatIntel || threatIntel.stale) return [];
  const source = String(threatIntel.source || 'threat intelligence');
  const observed = String(threatIntel.checked_at || 'unknown time');
  const signals: Signal[] = [];

  const maliciousCount = Number(
    threatIntel.malicious_votes ?? threatIntel.positives ?? 0
  );
  const blocklists = (threatIntel.blocklists ?? threatIntel.threat_lists ?? []) as string[];

  if (Array.isArray(blocklists) && blocklists.length > 0) {
    signals.push(
      sig(
        'blocklist_confirmed_hit',
        'Confirmed hit on threat intelligence blocklists',
        18,
        `Listed on: ${blocklists.slice(0, 3).join(', ')} (source ${source}, observed ${observed})`,
        'threat_intel'
      )
    );
  } else if (maliciousCount > 0) {
    const pts = maliciousCount >= 3 ? 16 : 10;
    signals.push(
      sig(
        'threat_intel_flagged',
        `Flagged malicious by ${maliciousCount} security engines`,
        pts,
        `${maliciousCount} detections (${source}, observed ${observed})`,
        'threat_intel'
      )
    );
  }

  const tags = (threatIntel.tags ?? []) as string[];
  const matching = tags.filter((t) =>
    ['phishing', 'malware', 'c2', 'scam'].includes(String(t).toLowerCase())
  );
  if (matching.length > 0) {
    signals.push(
      sig(
        'phishing_threat_tag',
        `Threat intelligence category: ${matching.join(', ').toUpperCase()}`,
        6,
        `Observed tags: ${matching.join(', ')} (${source}, ${observed})`,
        'threat_intel'
      )
    );
  }

  return capSignals(signals, THREAT_INTEL_CAP);
}

function brandingSignals(
  brand: string,
  inspection: InspectionResultSchema | null
): Signal[] {
  if (!inspection) return [];
  const signals: Signal[] = [];
  const brandLabel = brandLabelOf(brand).toLowerCase();
  const title = (inspection.title ?? '').toLowerCase();
  if (title.includes(brandLabel)) {
    signals.push(
      sig(
        'brand_in_page_title',
        'Target brand explicitly declared in page title',
        6,
        `HTML <title>: '${inspection.title}'`,
        'observed'
      )
    );
  }
  const mentions = inspection.brand_mentions ?? [];
  if (mentions.length > 0 && !signals.some((s) => s.key === 'brand_in_page_title')) {
    signals.push(
      sig(
        'brand_content_mentions',
        'Frequent authentic brand mentions across page content',
        4,
        `Found mentions: ${mentions.slice(0, 3).join(', ')}`,
        'observed'
      )
    );
  }
  return capSignals(signals, BRANDING_CAP);
}

function formEvidenceSignals(inspection: InspectionResultSchema | null): Signal[] {
  if (!inspection) return [];
  const signals: Signal[] = [];
  let hasPassword = false;
  let hasPayment = false;
  let externalAction = false;

  for (const f of inspection.forms ?? []) {
    const ftype = String(f.form_type ?? '').toLowerCase();
    if (['payment', 'checkout', 'billing', 'credit_card'].includes(ftype)) {
      hasPayment = true;
    } else if (['login', 'auth', 'signin', 'otp'].includes(ftype)) {
      hasPassword = true;
    }
    for (const fld of f.fields ?? []) {
      const name = String(fld.name ?? '').toLowerCase();
      const fldType = String(fld.type ?? '').toLowerCase();
      if (fldType === 'password' || name.includes('pass') || name.includes('secret')) {
        hasPassword = true;
      }
      if (['card', 'cc_', 'cvv', 'cvc', 'expir', 'pan', 'iban'].some((k) => name.includes(k))) {
        hasPayment = true;
      }
    }
    if (f.external_destination || f.destination_domain) {
      externalAction = true;
    }
  }

  if (hasPayment) {
    signals.push(
      sig(
        'payment_form',
        'Payment / credit card collection form detected',
        18,
        'Form requests credit card numbers, CVV, or banking credentials',
        'observed'
      )
    );
  } else if (hasPassword) {
    signals.push(
      sig(
        'credential_form',
        'Credential harvesting form detected (password input)',
        14,
        'Form contains password or secret authentication inputs',
        'observed'
      )
    );
  }
  if (externalAction) {
    signals.push(
      sig(
        'external_form_action',
        'Form posts data to external or unverified destination',
        6,
        'Action URL points away from hosting origin to drop server',
        'observed'
      )
    );
  }
  return capSignals(signals, CREDENTIAL_FORM_CAP);
}

function redirectSignals(inspection: InspectionResultSchema | null): Signal[] {
  if (!inspection) return [];
  const signals: Signal[] = [];
  const redirects = inspection.redirects ?? [];
  if (redirects.length >= 2) {
    signals.push(
      sig(
        'multi_hop_redirect',
        `Multi-hop redirection chain (${redirects.length} hops)`,
        5,
        `${redirects.length} redirects before landing on final destination`,
        'observed'
      )
    );
  }
  if (redirects.length > 0) {
    const first = redirects[0];
    try {
      const fromHost = new URL(first.from_url).host;
      const toHost = new URL(first.to_url).host;
      if (fromHost && toHost && fromHost !== toHost) {
        signals.push(
          sig(
            'cross_domain_redirect',
            'Immediate cross-domain redirect to external host',
            5,
            `Redirects from ${first.from_url} to ${first.to_url}`,
            'observed'
          )
        );
      }
    } catch {
      // ignore invalid redirect URLs
    }
  }
  return capSignals(signals, REDIRECT_CAP);
}

export function determineTier(score: number, candidate?: Candidate | null): Tier {
  const isSub = candidate?.technique === 'subdomain_impersonation';
  if (score >= 75 || (isSub && score >= 60)) return 'CRITICAL';
  if (score >= 55) return 'HIGH';
  if (score >= 35) return 'WATCH';
  return 'LOW';
}

export function mutationTypeFor(candidate: Candidate): string {
  return (
    MUTATION_LABELS[candidate.rule] ??
    candidate.technique.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())
  );
}

export function isStaleTimestamp(checkedAt: string | null | undefined, maxAgeDays = 7): boolean {
  if (!checkedAt) return false;
  const hasTz = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(checkedAt);
  if (!hasTz) return true;
  const ms = Date.parse(checkedAt);
  if (Number.isNaN(ms)) return false;
  return (Date.now() - ms) / 86_400_000 > maxAgeDays;
}

export function calculateRisk(
  brand: string,
  candidate: Candidate,
  facts: DnsFacts | null = null,
  inspection: InspectionResultSchema | null = null,
  threatIntel: Record<string, unknown> | null = null
) {
  const brandLabel = brandLabelOf(brand);
  const regLabel = candidate.registrable.toLowerCase().split('.')[0];
  const similarityPct = computeSimilarityPct(brandLabel, regLabel);

  const techSigs = [techniqueSignal(candidate)];
  const simSigs = similaritySignals(brand, candidate);
  const lureSigs = lureSignals(candidate);
  const infSigs = infraSignals(facts, candidate);
  const intelSigs = threatIntelSignals(threatIntel);
  const brandSigs = brandingSignals(brand, inspection);
  const formSigs = formEvidenceSignals(inspection);
  const redirSigs = redirectSignals(inspection);

  const allSignals = [
    ...techSigs,
    ...simSigs,
    ...lureSigs,
    ...infSigs,
    ...intelSigs,
    ...brandSigs,
    ...formSigs,
    ...redirSigs,
  ];
  const rawTotal = allSignals.reduce((acc, s) => acc + s.points, 0);
  const riskScore = Math.min(OVERALL_SCORE_CAP, rawTotal);
  const severity = determineTier(riskScore, candidate);

  return {
    risk_score: riskScore,
    severity,
    signals: allSignals,
    similarity_pct: similarityPct,
  };
}

export function analyzeCandidate(
  brand: string,
  candidate: Candidate,
  facts: DnsFacts | null,
  allowlist: Set<string>,
  threatIntel: Record<string, unknown> | null = null
): Finding | null {
  if (candidate.registrable.toLowerCase() === normalize(brand)) return null;
  if (allowlist.has(candidate.registrable.toLowerCase())) return null;

  const risk = calculateRisk(brand, candidate, facts, null, threatIntel);
  if (!risk.signals.length) return null;

  return {
    brand,
    candidate,
    facts,
    signals: risk.signals,
    tier: risk.severity,
    score: risk.risk_score,
    similarity_pct: risk.similarity_pct,
    mutation_type: mutationTypeFor(candidate),
  };
}

export function calculateConfidence(
  candidate: Candidate,
  facts: DnsFacts | null,
  inspection: InspectionResultSchema | null,
  threatIntel: Record<string, unknown> | null
) {
  let score = 0;
  const factors: string[] = [];
  const missing: string[] = [];

  if (candidate.technique && candidate.technique !== 'unknown') {
    score += 10;
    factors.push('Deterministic technique classification (not independent evidence)');
  } else {
    missing.push('No deterministic technique classification');
  }

  const fixtureFacts = facts !== null && facts.source !== 'LIVE PUBLIC';
  let dnsStatus = facts !== null ? facts.dns_status : 'missing';
  const dnsStale = Boolean(
    facts !== null && !fixtureFacts && isStaleTimestamp(facts.observed_at)
  );
  if (
    dnsStatus === 'unknown' &&
    facts !== null &&
    !fixtureFacts &&
    (facts.a_records.length || facts.aaaa_records.length || facts.mx_records.length || facts.ns_records.length)
  ) {
    dnsStatus = 'resolved';
  }

  let liveDnsObserved = false;
  if (facts === null) {
    missing.push('DNS resolution not performed (unverified if domain resolves)');
  } else if (fixtureFacts) {
    score += 5;
    factors.push('Fixture DNS data (synthetic; not live corroboration)');
  } else if (dnsStale) {
    missing.push('DNS observation is stale');
  } else if (dnsStatus === 'resolved') {
    liveDnsObserved = true;
    score += 25;
    const liveRecords: string[] = [];
    const ipCount = facts.a_records.length + facts.aaaa_records.length;
    if (ipCount) liveRecords.push(`${ipCount} IP records`);
    if (facts.mx_records.length) liveRecords.push(`${facts.mx_records.length} MX records`);
    factors.push(`Direct DNS resolution confirmed (${liveRecords.join(', ')})`);
  } else if (dnsStatus === 'nxdomain') {
    score += 10;
    factors.push('Confirmed NXDOMAIN observation (not active routing)');
  } else if (dnsStatus === 'nodata') {
    score += 8;
    factors.push('Confirmed NODATA observation');
  } else {
    missing.push(`DNS lookup inconclusive or unavailable (${dnsStatus})`);
  }

  if (facts !== null && !fixtureFacts) {
    if (facts.registrar && facts.registrar !== 'N/A') {
      score += 5;
      factors.push(`Registrar records corroborated (${facts.registrar})`);
    }
    if (facts.asn && facts.asn !== 'N/A') {
      score += 5;
      factors.push(`ASN ownership identified (${facts.asn} - ${facts.asn_org || 'Org'})`);
    }
  }

  const hasInspection = Boolean(inspection && inspection.errors.length === 0);
  if (hasInspection && inspection) {
    score += 15;
    factors.push('Live HTTP connection and HTML DOM successfully parsed');
    if (inspection.forms.length > 0) {
      score += 10;
      factors.push(`Direct DOM observation of ${inspection.forms.length} input form(s)`);
    }
  } else if (inspection && inspection.errors.length > 0) {
    score = Math.max(0, score - 5);
    factors.push('Web inspection encountered network/HTTP error');
  } else {
    missing.push('Website inspection records absent (unverified landing page)');
  }

  let intelObserved = false;
  if (!threatIntel) {
    missing.push('Third-party threat intelligence not provided');
  } else if (threatIntel.stale) {
    missing.push('Threat-intelligence evidence is stale');
  } else if (threatIntel.blocklists || threatIntel.malicious_votes) {
    intelObserved = true;
    score += 15;
    const src = String(threatIntel.source || 'provider');
    const obs = String(threatIntel.checked_at || 'unknown time');
    factors.push(`Threat-intelligence hit reported by ${src} at ${obs}`);
  } else {
    intelObserved = true;
    score += 5;
    factors.push('Threat-intelligence queried (no reports observed)');
  }

  if ((liveDnsObserved || hasInspection) && intelObserved) {
    score += 5;
    factors.push(
      'External reputation provider corroborates direct observation (single provider; not multi-vendor independence)'
    );
  }

  const confidenceScore = Math.max(0, Math.min(100, score));
  const level = confidenceScore >= 75 ? 'HIGH' : confidenceScore >= 50 ? 'MEDIUM' : 'LOW';

  return {
    score: confidenceScore,
    level,
    factors,
    missing,
  };
}

export function assessBusinessImpact(
  brand: string,
  riskScore: number,
  signals: Signal[],
  similarityPct = 0,
  relatedDomainsCount = 0
): BusinessImpact {
  const signalKeys = new Set(signals.map((s) => s.key));
  const harmCategories: string[] = [];
  const stakeholders = ['Security Operations'];
  const remediation: string[] = [];

  const hasCredForm = signalKeys.has('credential_form');
  const hasPayForm = signalKeys.has('payment_form');
  let financialExposure = 'LOW';

  if (hasPayForm) {
    harmCategories.push('Payment Card Fraud & Direct Financial Extortion');
    stakeholders.push('Customers', 'Finance & Risk Team', 'Compliance / Legal');
    remediation.push('Immediate emergency registrar takedown to prevent financial card theft');
    remediation.push('Alert payment processors and merchant acquiring banks');
    financialExposure = 'HIGH';
  } else if (hasCredForm) {
    harmCategories.push('Credential Harvesting & Customer Account Takeover');
    stakeholders.push('Customers', 'Customer Support', 'Identity & Access Team');
    remediation.push('Issue domain takedown request citing active credential harvesting');
    remediation.push('Implement automated user password reset if victim telemetry surfaces');
    financialExposure = 'MEDIUM';
  }

  let reputationDamage = 'LOW';
  if (
    similarityPct >= 85 ||
    signalKeys.has('homoglyph_visual_clone') ||
    signalKeys.has('homoglyph_clone') ||
    signalKeys.has('subdomain_spoof') ||
    signalKeys.has('brand_in_subdomain_only')
  ) {
    harmCategories.push('Brand Deception & Customer Phishing');
    stakeholders.push('Marketing & Brand Communications');
    remediation.push('Submit URL to Google Safe Browsing and Microsoft Defender SmartScreen');
    reputationDamage = 'HIGH';
  } else if (similarityPct >= 60) {
    harmCategories.push('Lookalike Domain & Organic Traffic Diversion');
    reputationDamage = 'MODERATE';
  }

  const hasThreatIntel =
    signalKeys.has('blocklist_confirmed_hit') ||
    signalKeys.has('threat_intel_flagged') ||
    signalKeys.has('phishing_threat_tag');
  if (hasThreatIntel) {
    harmCategories.push('Active Phishing Campaign with External IOCs');
    remediation.push('Distribute domain to corporate DNS RPZ and perimeter firewall blocklists');
  }

  if (relatedDomainsCount >= 3) {
    harmCategories.push(
      `Distributed Attack Campaign (${relatedDomainsCount} coordinated nodes)`
    );
    remediation.push('Perform campaign-wide takedown targeting the hosting provider netblock');
  }

  if (!remediation.length) {
    remediation.push('Place domain on DNS monitoring and periodic resolution watch');
  }

  let impactLevel = 'LOW';
  if (hasPayForm || (hasCredForm && hasThreatIntel)) {
    impactLevel = 'CRITICAL';
    reputationDamage = 'CRITICAL';
  } else if (hasCredForm || (hasThreatIntel && similarityPct >= 75)) {
    impactLevel = 'HIGH';
  } else if (hasThreatIntel || similarityPct >= 80) {
    impactLevel = 'MODERATE';
  }

  const dedupStakeholders = [...new Set(stakeholders)].sort();
  const dedupHarms = [...new Set(harmCategories)].sort();

  const summary =
    `Domain presents ${impactLevel} business impact to ${brand}. ` +
    `Risk score: ${riskScore}/100. ` +
    (dedupHarms.length > 0
      ? `Immediate threats: ${dedupHarms.slice(0, 2).join(', ')}. `
      : 'Passive monitoring advised.');

  return {
    impact_level: impactLevel,
    harm_categories: dedupHarms,
    financial_exposure_level: financialExposure,
    reputation_damage_potential: reputationDamage,
    affected_stakeholders: dedupStakeholders,
    recommended_remediation: remediation,
    summary,
  };
}

export function assessDomain(params: {
  brand: string;
  candidate: Candidate;
  facts: DnsFacts | null;
  inspection: InspectionResultSchema | null;
  threatIntel: Record<string, unknown> | null;
  relatedDomainsCount: number;
}) {
  const risk = calculateRisk(
    params.brand,
    params.candidate,
    params.facts,
    params.inspection,
    params.threatIntel
  );
  const confidence = calculateConfidence(
    params.candidate,
    params.facts,
    params.inspection,
    params.threatIntel
  );
  const impact = assessBusinessImpact(
    params.brand,
    risk.risk_score,
    risk.signals,
    risk.similarity_pct,
    params.relatedDomainsCount
  );

  return {
    risk_score: risk.risk_score,
    confidence_score: confidence.score,
    severity: risk.severity,
    signals: risk.signals,
    confidence,
    business_impact: impact,
  };
}

export function sortFindings<T extends { tier: Tier; score: number; candidate: { registrable: string } }>(
  findings: T[]
): T[] {
  return [...findings].sort((a, b) => {
    const tierDiff = TIER_ORDER[a.tier] - TIER_ORDER[b.tier];
    if (tierDiff !== 0) return tierDiff;
    if (b.score !== a.score) return b.score - a.score;
    return a.candidate.registrable.localeCompare(b.candidate.registrable);
  });
}

export function tierCounts(findings: Array<{ tier: Tier }>): Record<Tier, number> {
  const counts: Record<Tier, number> = { CRITICAL: 0, HIGH: 0, WATCH: 0, LOW: 0 };
  for (const f of findings) {
    counts[f.tier] = (counts[f.tier] ?? 0) + 1;
  }
  return counts;
}
