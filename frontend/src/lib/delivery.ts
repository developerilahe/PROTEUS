export function deliveryStatus(state: string): string {
  const labels: Record<string, string> = {
    pending: 'Pending',
    claimed: 'Worker processing',
    acknowledged: 'HTTP accepted — downstream ingestion and incident creation not verified',
    retry_scheduled: 'Temporary failure — retry scheduled',
    terminal_failure: 'Terminal failure',
    cancelled: 'Cancelled',
    policy_blocked: 'Blocked by current permission or credential policy',
  };
  return labels[state] ?? 'Unknown delivery state';
}

export function reportPath(org: string, kind: string, id: string, format: string): string {
  if (!['json', 'csv', 'pdf', 'stix'].includes(format)) throw new Error('Unsupported report format');
  return `/api/organizations/${encodeURIComponent(org)}/reports/${encodeURIComponent(kind)}/${encodeURIComponent(id)}?format=${format}`;
}
