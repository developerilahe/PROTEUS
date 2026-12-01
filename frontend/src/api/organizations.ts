/**
 * Organization API client (CP3).
 *
 * Organization ids are selection context only. Every call is authorized by the
 * server; the client never caches an authorization decision.
 */

import { AuthApiError, readCsrfToken } from './auth.ts';
import { apiFetch } from './client.ts';
import type { OrganizationRole } from '../lib/organization.ts';

export interface Organization {
  id: string;
  name: string;
  slug: string;
  kind: 'personal' | 'shared';
  status: 'active' | 'inactive';
  owner_user_id: string | null;
  role: OrganizationRole;
  created_at: string;
}

export interface Member {
  user_id: string;
  email: string;
  display_name: string | null;
  role: OrganizationRole;
  status: 'active' | 'revoked';
  created_at: string;
}

export interface Invitation {
  id: string;
  organization_id: string;
  email: string;
  role: 'admin' | 'member' | 'viewer';
  status: 'pending' | 'accepted' | 'revoked' | 'expired';
  invited_by_user_id: string;
  created_at: string;
  expires_at: string;
  accepted_at: string | null;
  revoked_at: string | null;
  dev_invitation_token: string | null;
  dev_accept_url: string | null;
}

export interface ProtectedDomain {
  id: string;
  organization_id: string;
  domain: string;
  normalized_domain: string;
  scope: 'apex' | 'subdomain';
  verification_status:
    | 'VERIFIED_OWNED'
    | 'VERIFIED_AUTHORIZED'
    | 'VERIFIED_NOT_OWNED'
    | 'UNKNOWN'
    | 'CONFLICTED';
  verification_method: string | null;
  verified_at: string | null;
  verification_expires_at: string | null;
  last_checked_at: string | null;
  created_at: string;
  revoked_at: string | null;
}

export interface VerificationChallenge {
  challenge_id: string;
  domain_id: string;
  dns_record_type: 'TXT';
  dns_record_name: string;
  dns_record_value: string;
  expires_at: string;
  attempts_remaining: number;
}

export interface VerificationResult {
  verified: boolean;
  reason: string;
  status: string | null;
  verification_expires_at: string | null;
}

export interface VerificationAudit {
  id: string;
  action: string;
  outcome: string;
  reason_code: string | null;
  detail: Record<string, string>;
  created_at: string;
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
      // Non-JSON error body.
    }
    throw new AuthApiError(response.status, message);
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

export function fetchOrganizations(): Promise<Organization[]> {
  return request<Organization[]>('/api/organizations');
}

export function createOrganization(
  name: string,
  slug?: string
): Promise<Organization> {
  return request<Organization>('/api/organizations', {
    method: 'POST',
    body: slug ? { name, slug } : { name },
  });
}

export function updateOrganization(
  organizationId: string,
  fields: { name?: string; slug?: string }
): Promise<Organization> {
  return request<Organization>(`/api/organizations/${organizationId}`, {
    method: 'PATCH',
    body: fields,
  });
}

export function fetchDomains(
  organizationId: string
): Promise<ProtectedDomain[]> {
  return request<ProtectedDomain[]>(
    `/api/organizations/${organizationId}/domains`
  );
}

export function createDomain(
  organizationId: string,
  domain: string
): Promise<ProtectedDomain> {
  return request<ProtectedDomain>(
    `/api/organizations/${organizationId}/domains`,
    { method: 'POST', body: { domain } }
  );
}

export function createVerificationChallenge(
  organizationId: string,
  domainId: string
): Promise<VerificationChallenge> {
  return request<VerificationChallenge>(
    `/api/organizations/${organizationId}/domains/${domainId}/verification-challenges`,
    { method: 'POST' }
  );
}

export function rotateVerificationChallenge(
  organizationId: string,
  domainId: string
): Promise<VerificationChallenge> {
  return request<VerificationChallenge>(
    `/api/organizations/${organizationId}/domains/${domainId}/verification-challenges/rotate`,
    { method: 'POST' }
  );
}

export function verifyDomain(
  organizationId: string,
  domainId: string,
  challengeId: string
): Promise<VerificationResult> {
  return request<VerificationResult>(
    `/api/organizations/${organizationId}/domains/${domainId}/verify`,
    { method: 'POST', body: { challenge_id: challengeId } }
  );
}

export function revokeDomain(
  organizationId: string,
  domainId: string
): Promise<ProtectedDomain> {
  return request<ProtectedDomain>(
    `/api/organizations/${organizationId}/domains/${domainId}/revoke`,
    { method: 'POST' }
  );
}

export function fetchVerificationHistory(
  organizationId: string,
  domainId: string
): Promise<VerificationAudit[]> {
  return request<VerificationAudit[]>(
    `/api/organizations/${organizationId}/domains/${domainId}/verification-history`
  );
}

export function fetchMembers(organizationId: string): Promise<Member[]> {
  return request<Member[]>(`/api/organizations/${organizationId}/members`);
}

export function updateMemberRole(
  organizationId: string,
  userId: string,
  role: 'admin' | 'member' | 'viewer'
): Promise<Member> {
  return request<Member>(
    `/api/organizations/${organizationId}/members/${userId}`,
    { method: 'PATCH', body: { role } }
  );
}

export function removeMember(
  organizationId: string,
  userId: string
): Promise<void> {
  return request<void>(
    `/api/organizations/${organizationId}/members/${userId}`,
    { method: 'DELETE' }
  );
}

export function fetchInvitations(organizationId: string): Promise<Invitation[]> {
  return request<Invitation[]>(
    `/api/organizations/${organizationId}/invitations`
  );
}

export function createInvitation(
  organizationId: string,
  email: string,
  role: 'admin' | 'member' | 'viewer'
): Promise<Invitation> {
  return request<Invitation>(
    `/api/organizations/${organizationId}/invitations`,
    { method: 'POST', body: { email, role } }
  );
}

export function revokeInvitation(
  organizationId: string,
  invitationId: string
): Promise<void> {
  return request<void>(
    `/api/organizations/${organizationId}/invitations/${invitationId}`,
    { method: 'DELETE' }
  );
}

export function acceptOrganizationInvitation(
  token: string
): Promise<Organization> {
  return request<Organization>('/api/organization-invitations/accept', {
    method: 'POST',
    body: { token },
  });
}

export function transferOwnership(
  organizationId: string,
  userId: string
): Promise<unknown> {
  return request(`/api/organizations/${organizationId}/transfer-ownership`, {
    method: 'POST',
    body: { user_id: userId },
  });
}

export function deactivateOrganization(
  organizationId: string
): Promise<Organization> {
  return request<Organization>(
    `/api/organizations/${organizationId}/deactivate`,
    { method: 'POST' }
  );
}
