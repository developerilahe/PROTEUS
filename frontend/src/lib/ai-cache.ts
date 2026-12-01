/**
 * Pure AI analysis cache identity helpers.
 *
 * AI answers carry scan-specific evidence provenance, so a cached answer must
 * never be reused for a different scan, organization or user. The API remains
 * the authority for provenance; these helpers only keep client caches isolated.
 */

export interface AiCacheIdentity {
  userId: string | null | undefined;
  organizationId: string | null | undefined;
  domain: string;
  scanId: string | null | undefined;
}

const NO_SCAN = 'no-scan';

/** Identity of one cached AI answer. Structured JSON avoids delimiter collisions. */
export function aiCacheKey(identity: AiCacheIdentity): string {
  return JSON.stringify([
    identity.userId ?? null,
    identity.organizationId ?? null,
    identity.domain,
    identity.scanId || NO_SCAN,
  ]);
}

/** True only while the response still belongs to the current request identity. */
export function isCurrentRequest(currentSeq: number, expectedSeq: number): boolean {
  return currentSeq === expectedSeq;
}
