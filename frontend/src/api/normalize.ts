import type {
  FindingApiDto,
  FindingDto,
  ScanRequestDto,
  ScanResultsApiDto,
  ScanResultsDto,
  ScanStatus,
} from '../types/proteus-api.ts';

/**
 * Add the client-side domain convenience field from candidate.domain.
 * The current FastAPI FindingSchema does not emit a top-level domain field.
 * No other field is invented or dropped.
 */
export function normalizeFinding(finding: FindingApiDto): FindingDto {
  return {
    ...finding,
    domain: finding.candidate.domain,
  };
}

export function normalizeScanResults(raw: ScanResultsApiDto): ScanResultsDto {
  return {
    ...raw,
    findings: raw.findings.map(normalizeFinding),
  };
}

/** Build a request containing only fields the current FastAPI ScanRequest accepts. */
export function buildScanRequest(
  brand: string,
  scanPass: 1 | 2,
  onlineEnrich: boolean,
  inspectWebsites: boolean
): ScanRequestDto {
  return {
    brand: brand.trim(),
    scan_pass: scanPass,
    online_enrich: onlineEnrich,
    inspect_websites: inspectWebsites,
  };
}

export function isTerminalScanStatus(status: ScanStatus): boolean {
  return status === 'complete' || status === 'failed';
}

export function isActiveScanStatus(status: ScanStatus): boolean {
  return status === 'pending' || status === 'running';
}
