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
