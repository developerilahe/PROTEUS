import { Fragment } from 'react';
import type { SignalDto } from '../../types/proteus-api.ts';

export {
  describeDnsFreshness,
  describeTlsFreshness,
  describeVerification,
  formatPrimaryTier,
  formatPrimaryTierShort,
  geoThreatLabel,
  geoThreatLevel,
  formatRiskLevel,
  formatStatusLabel,
  findingStatusLabel,
  isLegacyAssessment,
  getPlainTakeaway,
  getPrimaryIp,
  getRecommendedStep,
  isLiveFinding,
  primaryTier,
  threatIntelEvidence,
} from '../../lib/presentation.ts';

export function formatTechnique(technique: string): string {
  return technique
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

export function importanceClass(imp: string): string {
  if (imp === 'Very High') return 'imp-vhigh';
  if (imp === 'High') return 'imp-high';
  if (imp === 'Medium') return 'imp-med';
  return 'imp-low';
}

export function safeExternalUrl(url: string | undefined): string | null {
  if (!url) return null;
  if (url.startsWith('https://') || url.startsWith('http://')) {
    return url;
  }
  return null;
}

export function triggerUrlDownload(url: string, fallbackName?: string): void {
  const a = document.createElement('a');
  a.href = url;
  if (fallbackName) a.download = fallbackName;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
}

export interface ScoreBuckets {
  technique: number;
  similarity: number;
  lure: number;
  infra: number;
}

export function computeScoreBuckets(signals: SignalDto[]): ScoreBuckets {
  let technique = 0;
  let similarity = 0;
  let lure = 0;
  let infra = 0;

  for (const s of signals) {
    if (s.key === 'technique_baseline') {
      technique += s.points;
    } else if (s.key === 'lure_present' || s.key === 'technique_combo') {
      lure += s.points;
    } else if (
      s.key === 'a_record' ||
      s.key === 'mx_present' ||
      s.key === 'spf_absent' ||
      s.key === 'dmarc_absent' ||
      s.key === 'fresh_domain' ||
      s.key === 'risky_tld'
    ) {
      infra += s.points;
    } else {
      similarity += s.points;
    }
  }

  return {
    technique: Math.min(50, technique),
    similarity: Math.min(25, similarity),
    lure: Math.min(10, lure),
    infra: Math.min(15, infra),
  };
}

export function DomainWithConfusables({ domain }: { domain: string }) {
  const chars = Array.from(domain);
  return (
    <>
      {chars.map((ch, idx) => {
        const isNonAscii = (ch.codePointAt(0) ?? 0) > 0x7f;
        return isNonAscii ? (
          <span key={idx} className="confusable" title="Lookalike non-Latin character">
            {ch}
          </span>
        ) : (
          <Fragment key={idx}>{ch}</Fragment>
        );
      })}
    </>
  );
}

export function countryCodeToFlag(code?: string | null): string {
  const clean = (code ?? '').trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(clean)) return '--';
  if (/^(XX|ZZ|AA|Q.|X.)$/.test(clean)) return '--';
  const c0 = clean.charCodeAt(0) - 65;
  const c1 = clean.charCodeAt(1) - 65;
  return String.fromCodePoint(0x1f1e6 + c0, 0x1f1e6 + c1);
}

export function CountryFlagBadge({
  code,
  showCode = false,
}: {
  code?: string | null;
  showCode?: boolean;
}) {
  const clean = (code ?? '').trim().toUpperCase();
  const flag = countryCodeToFlag(clean);
  if (flag === '--') {
    return (
      <span className="proteus-flag-chip is-unknown" title="Country unknown">
        --
      </span>
    );
  }
  const lower = clean.toLowerCase();
  return (
    <span className="proteus-flag-chip" title={clean}>
      <img
        src={`https://flagcdn.com/w20/${lower}.png`}
        srcSet={`https://flagcdn.com/w40/${lower}.png 2x`}
        alt={clean}
        width={18}
        height={12}
        loading="lazy"
        style={{
          display: 'inline-block',
          verticalAlign: 'middle',
          borderRadius: '2px',
          objectFit: 'cover',
        }}
        onError={(e) => {
          const img = e.currentTarget;
          img.style.display = 'none';
          const fallback = img.nextElementSibling as HTMLElement | null;
          if (fallback) fallback.style.display = 'inline';
        }}
      />
      <span aria-hidden="true" style={{ display: 'none' }}>
        {flag}
      </span>
      {showCode ? <span className="proteus-flag-code">{clean}</span> : null}
    </span>
  );
}
