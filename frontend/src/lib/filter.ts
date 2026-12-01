import type { FindingDto } from '../types/proteus-api.ts';
import { formatStatusLabel, getPrimaryIp, primaryTier } from './presentation.ts';

export type FindingFilter =
  | 'ALL'
  | 'ELEVATED'
  | 'LIVE'
  | 'DRIFT'
  | 'FIXTURE'
  | 'LOW';

export const FINDING_FILTERS: Array<{ id: FindingFilter; label: string }> = [
  { id: 'ALL', label: 'All Domains' },
  { id: 'ELEVATED', label: 'High & Critical' },
  { id: 'LIVE', label: 'Live Infrastructure' },
  { id: 'DRIFT', label: 'Observed Changes' },
  { id: 'FIXTURE', label: 'Fixture Evidence' },
  { id: 'LOW', label: 'Low Tier' },
];

export function filterFindings(
  findings: FindingDto[],
  filter: FindingFilter,
  query: string
): FindingDto[] {
  let items = findings;

  if (filter === 'ELEVATED') {
    // CP9.1E: modern findings filter on their evidence-aware primary tier.
    items = items.filter((f) => ['CRITICAL', 'HIGH'].includes(primaryTier(f)));
  } else if (filter === 'LIVE') {
    items = items.filter((f) => f.status === 'LIVE INFRA');
  } else if (filter === 'DRIFT') {
    items = items.filter((f) => f.status === 'DRIFT DETECTED');
  } else if (filter === 'FIXTURE') {
    items = items.filter((f) => f.status === 'FIXTURE');
  } else if (filter === 'LOW') {
    items = items.filter((f) => primaryTier(f) === 'LOW');
  }

  const normalizedQuery = query.trim().toLowerCase();
  if (!normalizedQuery) return items;

  return items.filter((f) => {
    const ip = getPrimaryIp(f).toLowerCase();
    const statusText = formatStatusLabel(f.status).toLowerCase();
    return (
      f.domain.toLowerCase().includes(normalizedQuery) ||
      f.candidate.ascii_form.toLowerCase().includes(normalizedQuery) ||
      ip.includes(normalizedQuery) ||
      statusText.includes(normalizedQuery)
    );
  });
}
