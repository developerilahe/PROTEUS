import { isIP } from 'node:net';
import { skeleton } from './confusables.ts';
import { inspectOneUrl } from './inspection.ts';
import { RISKY_TLD_SET, tldOf, TYPO_TLD_SET } from './lures.ts';
import { hasMixedScript, normalizeDomainInput, parseUrlInput, toAscii } from './normalize.ts';
import {
  COUNTRY_INFO,
  EnrichmentCache,
  liveFactsFromEnrichment,
  lookupCertificatesLive,
  lookupDnsLive,
  lookupIpLive,
  lookupRdapLive,
} from './resolver.ts';
import {
  assessBusinessImpact,
  calculateConfidence,
  computeSimilarityPct,
  determineTier,
} from './scoring.ts';
import type {
  Candidate,
  DnsFacts,
  DomainEnrichment,
  InspectionResultSchema,
  Signal,
  Tier,
} from './types.ts';

const URL_LURE_TOKENS = [
  'login', 'signin', 'sign-in', 'verify', 'verification', 'secure',
  'security', 'account', 'billing', 'payment', 'wallet', 'banking',
  'auth', 'oauth', 'sso', 'reset', 'password', 'confirm', 'suspended',
  'unlock', 'update', 'webmail', 'support', 'helpdesk',
];

const REDIRECT_PARAM_RE = /(?:next|redirect|redir|url|return|returnurl|continue|dest|target)=/i;

export interface UrlRiskEvaluation {
  url: string;
  final_url: string;
  hostname: string;
  registrable: string;
  reference_brand: string | null;
  risk_score: number;
  severity: Tier;
  confidence_score: number;
  confidence_level: string;
  confidence_factors: string[];
  confidence_missing: string[];
  similarity_pct: number | null;
  signals: Signal[];
  registration: {
    registrar: string | null;
    registration_date: string | null;
    expiration_date: string | null;
    created_days_ago: number | null;
    abuse_contact: string | null;
    statuses: string[];
    nameservers: string[];
  };
  infrastructure: {
    ips: string[];
    mx_records: string[];
    ns_records: string[];
    spf: string | null;
    dmarc: string | null;
    asn: string | null;
    asn_org: string | null;
    country_code: string | null;
    country_name: string | null;
    region: string | null;
    netblock: string | null;
    infra_role: string | null;
    rdns: string | null;
    tls_issuer: string | null;
    tls_subject: string | null;
    tls_not_before: string | null;
    tls_not_after: string | null;
    tls_fingerprint: string | null;
  };
  inspection: InspectionResultSchema;
  business_impact: ReturnType<typeof assessBusinessImpact>;
  evaluated_at: string;
}

export async function evaluateUrlRisk(params: {
  rawUrl: string;
  referenceBrand?: string | null;
  cache: EnrichmentCache;
}): Promise<UrlRiskEvaluation> {
  const parsed = parseUrlInput(params.rawUrl);
  const hostname = parsed.hostname;
  if (!hostname) {
    throw new Error('Could not parse a valid hostname from the submitted URL');
  }

  const asciiHost = toAscii(hostname);
  const asciiReg = toAscii(parsed.registrable || hostname);
  const explicitBrand = params.referenceBrand?.trim()
    ? normalizeDomainInput(params.referenceBrand)
    : null;

  const targetHref = /^https?:\/\//i.test(params.rawUrl.trim())
    ? parsed.href
    : `https://${asciiHost}${parsed.pathname}${parsed.search}`;

  const [dnsRes, rdapRes, inspection] = await Promise.all([
    lookupDnsLive(asciiHost, 3500, params.cache),
    lookupRdapLive(asciiReg, 4500, params.cache),
    inspectOneUrl(asciiHost, explicitBrand || asciiReg, targetHref),
  ]);

  const addresses = [
    ...new Set([...(dnsRes.a.data ?? []), ...(dnsRes.aaaa.data ?? [])]),
  ];

  const [certRes, ipInfos] = await Promise.all([
    addresses.length > 0 || parsed.protocol === 'https:'
      ? lookupCertificatesLive(asciiHost, 3000, params.cache, addresses.length > 0)
      : Promise.resolve({ status: 'not_collected' as const }),
    addresses.length > 0
      ? Promise.all(addresses.slice(0, 2).map((ip) => lookupIpLive(ip, 3000, params.cache)))
      : Promise.resolve([]),
  ]);

  const domainEnrichment: DomainEnrichment = {
    domain: asciiHost,
    registrable: asciiReg,
    rdap: rdapRes,
    dns: dnsRes,
    reputation: { status: 'source_unavailable', source: 'Public Heuristic', detail: 'No paid API required' },
    certificates: certRes,
    infrastructure: ipInfos,
  };

  const facts: DnsFacts | null = liveFactsFromEnrichment(domainEnrichment);
  const signals: Signal[] = [];

  // 1. URL transport & lexical structure signals
  if (parsed.protocol === 'http:') {
    signals.push({
      key: 'insecure_http',
      label: 'Unencrypted HTTP scheme',
      points: 12,
      evidence: `Submitted scheme is ${parsed.protocol}`,
      provenance: 'lexical',
    });
  }
  if (parsed.hasUserinfo) {
    signals.push({
      key: 'url_userinfo',
      label: 'Credentials / @ obfuscation inside URL authority',
      points: 22,
      evidence: 'URL contains @ userinfo before hostname',
      provenance: 'lexical',
    });
  }
  if (isIP(asciiHost)) {
    signals.push({
      key: 'ip_host_url',
      label: 'Direct IP address used instead of domain name',
      points: 20,
      evidence: `Host=${asciiHost}`,
      provenance: 'lexical',
    });
  }
  if (parsed.port && !['80', '443'].includes(parsed.port)) {
    signals.push({
      key: 'non_standard_port',
      label: `Non-standard web port :${parsed.port}`,
      points: 10,
      evidence: `Port ${parsed.port} observed in URL`,
      provenance: 'lexical',
    });
  }

  const labelCount = asciiHost.split('.').filter(Boolean).length;
  if (labelCount >= 4) {
    signals.push({
      key: 'deep_subdomain',
      label: `Deep subdomain nesting (${labelCount} labels)`,
      points: 10,
      evidence: asciiHost,
      provenance: 'lexical',
    });
  }
  if (asciiHost.split('.').some((lbl) => lbl.startsWith('xn--')) || hasMixedScript(hostname)) {
    signals.push({
      key: 'idn_punycode',
      label: 'Punycode / mixed-script internationalized domain',
      points: 18,
      evidence: asciiHost,
      provenance: 'lexical',
    });
  }

  const tld = tldOf(asciiReg);
  if (RISKY_TLD_SET.has(tld) || TYPO_TLD_SET.has(tld)) {
    signals.push({
      key: 'risky_tld',
      label: `Elevated-abuse or typo TLD .${tld}`,
      points: 8,
      evidence: `Registrable TLD .${tld}`,
      provenance: 'static',
    });
  }

  const urlLower = `${asciiHost}${parsed.pathname}${parsed.search}`.toLowerCase();
  const matchedTokens = URL_LURE_TOKENS.filter((tok) => urlLower.includes(tok));
  if (matchedTokens.length > 0) {
    signals.push({
      key: 'url_lure_tokens',
      label: 'Credential or account lure keywords in URL',
      points: Math.min(18, 6 + matchedTokens.length * 4),
      evidence: matchedTokens.slice(0, 4).join(', '),
      provenance: 'lexical',
    });
  }

  if (REDIRECT_PARAM_RE.test(parsed.search)) {
    signals.push({
      key: 'redirect_query_param',
      label: 'Open-redirect style query parameter present',
      points: 8,
      evidence: parsed.search.slice(0, 80),
      provenance: 'lexical',
    });
  }

  // 2. Optional brand impersonation similarity check
  let similarityPct: number | null = null;
  if (explicitBrand) {
    const brandLbl = explicitBrand.split('.')[0].toLowerCase();
    const hostLbl = asciiReg.split('.')[0].toLowerCase();
    similarityPct = computeSimilarityPct(brandLbl, hostLbl);
    const sameDomain = asciiReg.toLowerCase() === explicitBrand.toLowerCase();

    if (!sameDomain) {
      if (skeleton(hostLbl) === skeleton(brandLbl)) {
        signals.push({
          key: 'homoglyph_clone',
          label: `Visually identical to protected brand (${explicitBrand})`,
          points: 28,
          evidence: `${asciiReg} vs ${explicitBrand}`,
          provenance: 'lexical',
        });
      } else if (asciiHost.toLowerCase().includes(brandLbl)) {
        signals.push({
          key: 'brand_embedded',
          label: `Protected brand string embedded inside external host`,
          points: 24,
          evidence: `'${brandLbl}' inside '${asciiHost}'`,
          provenance: 'lexical',
        });
      } else if (similarityPct >= 70) {
        signals.push({
          key: 'lookalike_similarity',
          label: `High lexical similarity (${similarityPct}%) to ${explicitBrand}`,
          points: 18,
          evidence: `${asciiReg} ~ ${explicitBrand}`,
          provenance: 'lexical',
        });
      }
    }
  }

  // 3. Registration & DNS posture signals
  if (facts?.created_days_ago != null && facts.created_days_ago < 30) {
    signals.push({
      key: 'newly_registered_30d',
      label: `Newly registered domain (${facts.created_days_ago} days old)`,
      points: 18,
      evidence: `Registered ${rdapRes.data?.registration_date?.slice(0, 10) ?? 'recently'}`,
      provenance: 'observed',
    });
  } else if (facts?.created_days_ago != null && facts.created_days_ago < 90) {
    signals.push({
      key: 'newly_registered_90d',
      label: `Young domain registration (${facts.created_days_ago} days old)`,
      points: 10,
      evidence: `Registered ${rdapRes.data?.registration_date?.slice(0, 10) ?? 'within 90d'}`,
      provenance: 'observed',
    });
  }

  if (facts && facts.mx_records.length > 0 && (!facts.spf || !facts.dmarc)) {
    signals.push({
      key: 'weak_mail_auth',
      label: 'Mail-enabled host missing SPF or DMARC enforcement',
      points: 6,
      evidence: `SPF=${facts.spf ? 'present' : 'absent'}, DMARC=${facts.dmarc ? 'present' : 'absent'}`,
      provenance: 'observed',
    });
  }

  // 4. Live HTTP / HTML DOM evidence signals
  const hasPasswordForm = inspection.forms.some(
    (f) => f.form_type === 'login' || f.form_type === 'otp'
  );
  const hasPaymentForm = inspection.forms.some((f) => f.form_type === 'payment');
  const hasExternalAction = inspection.forms.some((f) => f.external_destination);

  if (hasPaymentForm) {
    signals.push({
      key: 'payment_form',
      label: 'Payment / card collection form observed in HTML',
      points: 24,
      evidence: `${inspection.forms.length} form(s) parsed at ${inspection.final_url}`,
      provenance: 'observed',
    });
  } else if (hasPasswordForm) {
    signals.push({
      key: 'credential_form',
      label: 'Login / credential harvesting form observed in HTML',
      points: 16,
      evidence: `Title: ${inspection.title ?? 'Untitled'}`,
      provenance: 'observed',
    });
  }
  if (hasExternalAction) {
    signals.push({
      key: 'external_form_action',
      label: 'Form submits data to an external domain',
      points: 14,
      evidence:
        inspection.forms.find((f) => f.destination_domain)?.destination_domain ??
        'External destination',
      provenance: 'observed',
    });
  }
  if (inspection.redirects.length >= 2) {
    signals.push({
      key: 'multi_hop_redirect',
      label: `Multi-hop HTTP redirect chain (${inspection.redirects.length} hops)`,
      points: 8,
      evidence: `${inspection.url} -> ${inspection.final_url}`,
      provenance: 'observed',
    });
  } else if (inspection.redirects.length === 1) {
    try {
      const fromH = new URL(inspection.redirects[0].from_url).hostname;
      const toH = new URL(inspection.redirects[0].to_url).hostname;
      if (fromH && toH && fromH !== toH) {
        signals.push({
          key: 'cross_domain_redirect',
          label: 'Cross-domain redirect observed',
          points: 8,
          evidence: `${fromH} -> ${toH}`,
          provenance: 'observed',
        });
      }
    } catch {
      // ignore
    }
  }

  const rawPoints = signals.reduce((acc, s) => acc + s.points, 0);
  const riskScore = Math.min(100, rawPoints);

  const syntheticCandidate: Candidate = {
    domain: asciiHost,
    ascii_form: asciiHost,
    registrable: asciiReg,
    family: 'url_inspection',
    rule: 'url_risk_check',
    technique: explicitBrand ? 'url_impersonation_check' : 'url_risk_check',
    importance: riskScore >= 75 ? 'Very High' : riskScore >= 55 ? 'High' : 'Medium',
    weight: riskScore,
    provenance: { source: 'url_risk_framework' },
  };

  const severity = determineTier(riskScore, syntheticCandidate);
  const confidence = calculateConfidence(
    syntheticCandidate,
    facts,
    inspection,
    null
  );
  const impact = assessBusinessImpact(
    explicitBrand || asciiReg,
    riskScore,
    signals,
    similarityPct ?? 0,
    0
  );

  const countryCode = facts?.country ?? null;
  const countryName =
    ipInfos[0]?.registration.data?.country_name ??
    (countryCode && countryCode in COUNTRY_INFO ? COUNTRY_INFO[countryCode][0] : null);

  return {
    url: inspection.url,
    final_url: inspection.final_url,
    hostname: asciiHost,
    registrable: asciiReg,
    reference_brand: explicitBrand,
    risk_score: riskScore,
    severity,
    confidence_score: confidence.score,
    confidence_level: confidence.level,
    confidence_factors: confidence.factors,
    confidence_missing: confidence.missing,
    similarity_pct: similarityPct,
    signals,
    registration: {
      registrar: facts?.registrar ?? rdapRes.data?.registrar ?? null,
      registration_date: rdapRes.data?.registration_date ?? null,
      expiration_date: rdapRes.data?.expiration_date ?? null,
      created_days_ago: facts?.created_days_ago ?? null,
      abuse_contact: facts?.abuse_contact ?? rdapRes.data?.abuse_contact ?? null,
      statuses: rdapRes.data?.domain_statuses ?? [],
      nameservers: facts?.ns_records ?? [],
    },
    infrastructure: {
      ips: addresses,
      mx_records: facts?.mx_records ?? [],
      ns_records: facts?.ns_records ?? [],
      spf: facts?.spf ?? null,
      dmarc: facts?.dmarc ?? null,
      asn: facts?.asn ?? null,
      asn_org: facts?.asn_org ?? null,
      country_code: countryCode,
      country_name: countryName,
      region: facts?.region ?? null,
      netblock: facts?.netblock ?? null,
      infra_role: facts?.infra_role ?? null,
      rdns: facts?.rdns ?? null,
      tls_issuer: facts?.tls_issuer ?? null,
      tls_subject: facts?.tls_subject ?? null,
      tls_not_before: facts?.tls_not_before ?? null,
      tls_not_after: facts?.tls_not_after ?? null,
      tls_fingerprint: facts?.tls_fingerprint ?? null,
    },
    inspection,
    business_impact: impact,
    evaluated_at: new Date().toISOString(),
  };
}
