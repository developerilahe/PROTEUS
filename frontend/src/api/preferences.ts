/** Authenticated, typed user preferences (CP6.2). No credentials are stored here. */
import { apiFetch } from './client.ts';
import { readCsrfToken } from './auth.ts';

export interface UserPreferences {
  preferred_view: string;
  preferred_filter: string;
  launch_brand: string;
  launch_pass: 1 | 2;
  launch_online: boolean;
  launch_inspect: boolean;
}

export interface PreferencesResponse {
  preferences: UserPreferences;
  version: number;
  updated_at: string;
  storage_available: boolean;
}

export class PreferencesError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = 'PreferencesError';
    this.status = status;
  }
}

async function message(response: Response): Promise<string> {
  try {
    const body = (await response.json()) as { detail?: string };
    return typeof body.detail === 'string' ? body.detail : 'Request failed';
  } catch {
    return 'Request failed';
  }
}

export async function fetchPreferences(): Promise<PreferencesResponse> {
  const response = await apiFetch('/api/preferences', {
    headers: { Accept: 'application/json' },
  });
  if (!response.ok) throw new PreferencesError(response.status, await message(response));
  return (await response.json()) as PreferencesResponse;
}

export async function savePreferences(
  preferences: UserPreferences
): Promise<PreferencesResponse> {
  const csrf = readCsrfToken();
  const headers = new Headers({ 'Content-Type': 'application/json', Accept: 'application/json' });
  if (csrf) headers.set('X-CSRF-Token', csrf);
  const response = await apiFetch('/api/preferences', {
    method: 'PUT',
    headers,
    body: JSON.stringify(preferences),
  });
  if (!response.ok) throw new PreferencesError(response.status, await message(response));
  return (await response.json()) as PreferencesResponse;
}
