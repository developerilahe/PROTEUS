/**
 * First-party authentication client (CP2).
 *
 * Session and CSRF state live in cookies set by FastAPI. This module never
 * stores tokens in JavaScript state or browser storage.
 */
import { apiFetch } from './client.ts';

export interface AuthUser {
  id: string;
  email: string;
  display_name: string | null;
  status: string;
  email_verified_at: string | null;
  created_at: string;
}

export interface AuthSessionInfo {
  expires_at: string;
  idle_expires_at: string;
}

export interface AuthResponse {
  user: AuthUser;
  csrf_token: string;
  session: AuthSessionInfo;
}

export class AuthApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'AuthApiError';
    this.status = status;
  }
}

function readCookie(name: string): string | null {
  if (typeof document === 'undefined') return null;
  const match = document.cookie.match(
    new RegExp(`(?:^|; )${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}=([^;]*)`)
  );
  return match ? decodeURIComponent(match[1]) : null;
}

/** The backend uses `proteus_csrf` in development and `__Host-proteus_csrf` when Secure. */
export function readCsrfToken(): string | null {
  return readCookie('proteus_csrf') ?? readCookie('__Host-proteus_csrf');
}

interface RequestOptions {
  method?: string;
  body?: unknown;
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = (options.method ?? 'GET').toUpperCase();
  const headers = new Headers({ Accept: 'application/json' });
  if (options.body !== undefined) headers.set('Content-Type', 'application/json');
  if (method !== 'GET') {
    const csrf = readCsrfToken();
    if (csrf) headers.set('X-CSRF-Token', csrf);
  }

  const response = await apiFetch(path, {
    method,
    headers,
    credentials: 'include',
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });

  if (!response.ok) {
    let message = 'Request failed';
    try {
      const payload = (await response.json()) as { detail?: unknown };
      if (typeof payload.detail === 'string') message = payload.detail;
    } catch {
      // Keep the generic message when the body is not JSON.
    }
    throw new AuthApiError(response.status, message);
  }

  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

export async function fetchMe(): Promise<AuthResponse | null> {
  try {
    return await request<AuthResponse>('/api/auth/me');
  } catch (error) {
    if (error instanceof AuthApiError && error.status === 401) return null;
    throw error;
  }
}

export function login(email: string, password: string): Promise<AuthResponse> {
  return request<AuthResponse>('/api/auth/login', {
    method: 'POST',
    body: { email, password },
  });
}

export function logout(): Promise<void> {
  return request<void>('/api/auth/logout', { method: 'POST' });
}

export interface InvitationAcceptInput {
  token: string;
  email: string;
  password: string;
  display_name?: string;
}

export function acceptInvitation(input: InvitationAcceptInput): Promise<AuthResponse> {
  return request<AuthResponse>('/api/auth/invitations/accept', {
    method: 'POST',
    body: input,
  });
}

export function requestPasswordReset(email: string): Promise<{ message: string }> {
  return request<{ message: string }>('/api/auth/password-reset/request', {
    method: 'POST',
    body: { email },
  });
}

export function confirmPasswordReset(token: string, newPassword: string): Promise<void> {
  return request<void>('/api/auth/password-reset/confirm', {
    method: 'POST',
    body: { token, new_password: newPassword },
  });
}
