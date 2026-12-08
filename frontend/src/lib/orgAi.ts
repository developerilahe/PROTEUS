/**
 * DIE-14B: organization AI settings helpers (additive, pure).
 *
 * Nothing here reads a credential value: the browser holds the write-only
 * draft in component memory for one submit, clears it immediately, and never
 * writes it to storage, the URL, analytics or logs. Provider and model ids are
 * accepted only from the server-supplied allowlists; arbitrary URLs and
 * caller-supplied endpoints are discarded.
 */
import type {
  OrgAiMode,
  OrgAiProviderOptionDto,
  OrgAiSettingsDto,
  OrgAiUsageDto,
} from '../types/proteus-api.ts';

export const ORG_AI_MODES: readonly OrgAiMode[] = ['DISABLED', 'MANAGED', 'BYOK'];

export type OrgAiStatus =
  | 'AVAILABLE'
  | 'UNAVAILABLE'
  | 'DISABLED'
  | 'MANAGED_NOT_ENABLED'
  | 'BYOK_NOT_CONFIGURED'
  | 'CONFIGURATION_ERROR'
  | 'RESTRICTED_CONTEXT'
  | 'QUOTA_EXHAUSTED'
  | 'INVALID_PROVIDER_RESPONSE';

export const ORG_AI_STATUSES: readonly OrgAiStatus[] = [
  'AVAILABLE',
  'UNAVAILABLE',
  'DISABLED',
  'MANAGED_NOT_ENABLED',
  'BYOK_NOT_CONFIGURED',
  'CONFIGURATION_ERROR',
  'RESTRICTED_CONTEXT',
  'QUOTA_EXHAUSTED',
  'INVALID_PROVIDER_RESPONSE',
];

export const ORG_AI_ENDPOINTS = {
  settings: (organizationId: string) =>
    `/api/organizations/${encodeURIComponent(organizationId)}/ai/settings`,
  credential: (organizationId: string) =>
    `/api/organizations/${encodeURIComponent(organizationId)}/ai/credential`,
};

export const ORG_AI_MODE_NOTICE: Record<OrgAiMode, { label: string; explanation: string }> = {
  DISABLED: {
    label: 'Disabled',
    explanation:
      'AI analysis is off for this organization. No question, finding or evidence is sent to any provider.',
  },
  MANAGED: {
    label: 'Managed',
    explanation:
      'The platform supplies the provider and model. Your organization does not supply a key; availability still depends on platform authorization and quotas.',
  },
  BYOK: {
    label: 'Bring your own key',
    explanation:
      'A write-only credential stored by the server is required. The key, ciphertext and secret metadata are never displayed or stored in this browser. Saving a credential does not contact the provider.',
  },
};

export const ORG_AI_CREDENTIAL_NOTE =
  'Write only. Saving or replacing a credential checks only its transport format and server-side storage; it does not verify the key with the provider, sends no test request and returns no key value.';

export const ORG_AI_STORED_STATUS_NOTE =
  'Configured status reflects stored credential metadata only. It is not evidence of a live provider check, and no key or ciphertext is shown.';

export const ORG_AI_USAGE_NOTE =
  'Usage summary is safe server metadata only (counts, period and reset time). It contains no keys, ciphertext, prompts or evidence.';

const ORG_AI_STATUS_NOTICE: Record<OrgAiStatus, { label: string; message: string }> = {
  AVAILABLE: {
    label: 'AI AVAILABLE',
    message:
      'Organization AI is enabled. Output is advisory analysis only and must be verified against collected evidence.',
  },
  UNAVAILABLE: {
    label: 'AI UNAVAILABLE',
    message:
      'Organization AI settings could not be loaded. No analysis request is made until availability is confirmed.',
  },
  DISABLED: {
    label: 'AI DISABLED',
    message:
      'This organization has disabled AI. No analysis request is sent to any provider.',
  },
  MANAGED_NOT_ENABLED: {
    label: 'MANAGED AI NOT ENABLED',
    message:
      'Managed AI is selected but the platform has not enabled it for this organization. No provider request is made.',
  },
  BYOK_NOT_CONFIGURED: {
    label: 'BYOK CREDENTIAL NOT CONFIGURED',
    message:
      'Bring-your-own-key mode is selected but no server-side credential is configured. No provider request is made.',
  },
  CONFIGURATION_ERROR: {
    label: 'AI CONFIGURATION ERROR',
    message:
      'The organization AI configuration is incomplete or invalid. No provider request is made until it is corrected.',
  },
  RESTRICTED_CONTEXT: {
    label: 'RESTRICTED CONTEXT',
    message:
      'This context is not authorized for external AI processing. No provider request is made.',
  },
  QUOTA_EXHAUSTED: {
    label: 'QUOTA EXHAUSTED',
    message:
      'The organization AI quota or rate limit is exhausted. No provider request is made; retry later.',
  },
  INVALID_PROVIDER_RESPONSE: {
    label: 'INVALID PROVIDER RESPONSE',
    message:
      'The last AI reply did not match the expected response shape and was discarded. No interpretation is shown.',
  },
};

const AI_CODE_BY_STATUS: Record<OrgAiStatus, string> = {
  AVAILABLE: 'READY',
  UNAVAILABLE: 'AI_UNAVAILABLE',
  DISABLED: 'AI_UNAVAILABLE',
  MANAGED_NOT_ENABLED: 'AI_UNAVAILABLE',
  BYOK_NOT_CONFIGURED: 'AI_UNAVAILABLE',
  CONFIGURATION_ERROR: 'INVALID_PROVIDER_RESPONSE',
  RESTRICTED_CONTEXT: 'RESTRICTED_CONTEXT',
  QUOTA_EXHAUSTED: 'QUOTA_EXHAUSTED',
  INVALID_PROVIDER_RESPONSE: 'INVALID_PROVIDER_RESPONSE',
};

/** Normalized server readback plus an explicit parse flag; never holds a key. */
export interface NormalizedOrgAiSettings extends OrgAiSettingsDto {
  configurationInvalid: boolean;
}

export interface OrgAiStateSummary {
  status: OrgAiStatus;
  mode: OrgAiMode | null;
}

export interface UsageRow {
  label: string;
  value: string;
}

function recordOf(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function pick(source: Record<string, unknown>, ...keys: string[]): unknown {
  for (const key of keys) {
    const value = source[key];
    if (value !== undefined && value !== null) return value;
  }
  return undefined;
}

function shortString(value: unknown, limit = 120): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed ? trimmed.slice(0, limit) : null;
}

/** Only opaque ids/labels survive; URLs, endpoints and secrets are dropped. */
function normalizeProviders(value: unknown): OrgAiProviderOptionDto[] {
  if (!Array.isArray(value)) return [];
  const seen = new Set<string>();
  const providers: OrgAiProviderOptionDto[] = [];
  for (const entry of value.slice(0, 20)) {
    const row = recordOf(entry);
    const id = shortString(pick(row ?? {}, 'id', 'provider', 'provider_id', 'name'), 60);
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const modelValues = pick(row ?? {}, 'models', 'approved_models', 'allowed_models');
    const models: OrgAiProviderOptionDto['models'] = [];
    const modelSeen = new Set<string>();
    if (Array.isArray(modelValues)) {
      for (const modelEntry of modelValues.slice(0, 50)) {
        const modelRow = recordOf(modelEntry);
        const modelId = modelRow
          ? shortString(pick(modelRow, 'id', 'model', 'model_id', 'name'), 60)
          : shortString(modelEntry, 60);
        if (!modelId || modelSeen.has(modelId)) continue;
        modelSeen.add(modelId);
        models.push({
          id: modelId,
          label: modelRow
            ? shortString(pick(modelRow, 'label', 'name', 'display_name'), 80)
            : modelId,
        });
      }
    }
    providers.push({
      id,
      label: row ? shortString(pick(row, 'label', 'display_name', 'name'), 80) : id,
      models,
    });
  }
  return providers;
}

function normalizeUsage(value: unknown): OrgAiUsageDto | null {
  const row = recordOf(value);
  if (!row) return null;
  const numberOrNull = (input: unknown): number | null =>
    typeof input === 'number' && Number.isFinite(input) && input >= 0 ? input : null;
  const dateOrNull = (input: unknown): string | null => {
    const text = shortString(input, 40);
    return text && !Number.isNaN(Date.parse(text)) ? text : null;
  };
  return {
    period: shortString(pick(row, 'period', 'window'), 40),
    requests_used: numberOrNull(pick(row, 'requests_used', 'used', 'requests')),
    requests_limit: numberOrNull(pick(row, 'requests_limit', 'limit')),
    tokens_used: numberOrNull(pick(row, 'tokens_used', 'tokens')),
    reset_at: dateOrNull(pick(row, 'reset_at')),
    status: shortString(pick(row, 'status'), 40),
  };
}

/**
 * Fail-closed normalization of a server settings payload. Unknown modes become
 * DISABLED with `configurationInvalid` so the UI reports an error instead of
 * assuming an enabled provider.
 */
export function normalizeOrgAiSettings(raw: unknown): NormalizedOrgAiSettings | null {
  const row = recordOf(raw);
  if (!row) return null;
  const rawMode = shortString(pick(row, 'mode', 'ai_mode'), 40)?.toUpperCase() ?? '';
  const mode: OrgAiMode = ORG_AI_MODES.includes(rawMode as OrgAiMode)
    ? (rawMode as OrgAiMode)
    : 'DISABLED';
  const rawCredential = pick(row, 'credential_configured', 'has_credential', 'credential_status');
  const credentialConfigured =
    rawCredential === true ||
    shortString(rawCredential, 40)?.toUpperCase() === 'CONFIGURED';
  const rawManaged = pick(row, 'managed_enabled', 'managed_available', 'platform_enabled');
  const allowedProviders = normalizeProviders(
    pick(row, 'allowed_providers', 'providers', 'supported_providers', 'provider_catalog')
  );
  return {
    mode,
    version: Number.isSafeInteger(row.version) && Number(row.version) >= 0 ? Number(row.version) : 0,
    availability: shortString(pick(row, 'availability', 'status', 'state'), 60),
    reason: shortString(pick(row, 'reason', 'detail', 'message'), 240),
    provider: shortString(pick(row, 'provider', 'provider_id'), 60),
    model: shortString(pick(row, 'model', 'model_id'), 60),
    credential_configured: credentialConfigured,
    external_ai_authorized:
      pick(row, 'external_ai_authorized', 'external_ai_processing_authorized') === true,
    managed_enabled:
      rawManaged === true || shortString(rawManaged, 40)?.toUpperCase() === 'ENABLED',
    allowed_providers: allowedProviders,
    usage: normalizeUsage(pick(row, 'usage', 'usage_summary')),
    updated_at: shortString(pick(row, 'updated_at'), 40),
    configurationInvalid:
      !ORG_AI_MODES.includes(rawMode as OrgAiMode) ||
      !Number.isSafeInteger(row.version) ||
      Number(row.version) < 0,
  };
}

/** Server allowlists only. No free-form provider/model input is accepted. */
export function providerOptions(settings: NormalizedOrgAiSettings | null): OrgAiProviderOptionDto[] {
  return settings?.allowed_providers ?? [];
}

export function selectedProvider(
  settings: NormalizedOrgAiSettings | null,
  providerId: string
): OrgAiProviderOptionDto | null {
  return providerOptions(settings).find((provider) => provider.id === providerId) ?? null;
}

export function modelOptions(
  settings: NormalizedOrgAiSettings | null,
  providerId: string
): OrgAiProviderOptionDto['models'] {
  return selectedProvider(settings, providerId)?.models ?? [];
}

/** Explicit state precedence; a missing or malformed readback never enables AI. */
export function orgAiStatus(settings: NormalizedOrgAiSettings | null): OrgAiStatus {
  if (!settings) return 'UNAVAILABLE';
  if (settings.configurationInvalid) return 'CONFIGURATION_ERROR';
  const availability = (settings.availability ?? '').toUpperCase();
  const reason = (settings.reason ?? '').toLowerCase();
  if (availability === 'UNAVAILABLE' || availability === 'NOT_AVAILABLE') return 'UNAVAILABLE';
  if (availability === 'MANAGED_NOT_ENABLED' || availability === 'NOT_ENABLED') {
    return 'MANAGED_NOT_ENABLED';
  }
  if (availability === 'BYOK_NOT_CONFIGURED' || availability === 'CREDENTIAL_NOT_CONFIGURED') {
    return 'BYOK_NOT_CONFIGURED';
  }
  if (availability === 'CONFIGURATION_ERROR' || availability === 'MISCONFIGURED') {
    return 'CONFIGURATION_ERROR';
  }
  if (availability === 'RESTRICTED_CONTEXT') return 'RESTRICTED_CONTEXT';
  if (availability === 'QUOTA_EXHAUSTED') return 'QUOTA_EXHAUSTED';
  if (availability === 'INVALID_PROVIDER_RESPONSE') return 'INVALID_PROVIDER_RESPONSE';
  if (availability === 'DISABLED') return 'DISABLED';
  // A server-reported explicit AVAILABLE is authoritative (e.g. allowlisted
  // anonymous demo organizations whose stored mode is DISABLED but whose
  // request-time resolver supplies credentials).
  if (availability === 'AVAILABLE' || availability === 'READY' || availability === 'ENABLED') {
    return 'AVAILABLE';
  }
  if (/configur|misconfigur|invalid configuration/.test(reason)) return 'CONFIGURATION_ERROR';
  if (/quota|rate limit|429/.test(reason)) return 'QUOTA_EXHAUSTED';
  if (/restrict|forbidden|not permitted|policy|403/.test(reason)) return 'RESTRICTED_CONTEXT';
  if (/invalid .*response|malformed|schema mismatch/.test(reason)) {
    return 'INVALID_PROVIDER_RESPONSE';
  }
  const enabled = availability === 'AVAILABLE' || availability === 'READY' || availability === 'ENABLED';
  if (settings.mode === 'DISABLED') return 'DISABLED';
  if (settings.mode === 'MANAGED' && !enabled && settings.managed_enabled !== true) {
    return 'MANAGED_NOT_ENABLED';
  }
  if (settings.mode === 'BYOK' && !settings.credential_configured) return 'BYOK_NOT_CONFIGURED';
  return 'AVAILABLE';
}

export function orgAiStateSummary(settings: NormalizedOrgAiSettings | null): OrgAiStateSummary {
  return {
    status: orgAiStatus(settings),
    mode: settings && !settings.configurationInvalid ? settings.mode : null,
  };
}

export function orgAiStatusNotice(status: OrgAiStatus): { label: string; message: string } {
  return ORG_AI_STATUS_NOTICE[status] ?? ORG_AI_STATUS_NOTICE.UNAVAILABLE;
}

export function orgAiStateCode(status: OrgAiStatus): string {
  return AI_CODE_BY_STATUS[status] ?? 'AI_UNAVAILABLE';
}

export function isAiRequestAllowed(status: OrgAiStatus): boolean {
  return status === 'AVAILABLE';
}

export function orgAiModeLabel(mode: OrgAiMode | null): string {
  return mode ? ORG_AI_MODE_NOTICE[mode].label : 'UNKNOWN';
}

/** Safe metadata rows only; absent values stay explicitly unreported. */
export function usageRows(usage: OrgAiUsageDto | null): UsageRow[] {
  if (!usage) return [];
  const numberText = (value: number | null | undefined): string =>
    typeof value === 'number' ? String(value) : 'NOT REPORTED';
  const rows: UsageRow[] = [
    { label: 'Period', value: usage.period ?? 'NOT REPORTED' },
    { label: 'Requests used', value: numberText(usage.requests_used) },
    { label: 'Request limit', value: numberText(usage.requests_limit) },
    { label: 'Tokens used', value: numberText(usage.tokens_used) },
    { label: 'Resets at', value: usage.reset_at ?? 'NOT REPORTED' },
  ];
  return rows;
}
