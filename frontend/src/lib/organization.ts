/**
 * Pure organization UI policy helpers.
 *
 * These mirror the server matrix for presentation only. The API remains the
 * authority; hiding a control never grants or denies access by itself.
 */

export type OrganizationRole = 'owner' | 'admin' | 'member' | 'viewer';
export type ManageableRole = 'admin' | 'member' | 'viewer';

export function canManageMembers(role: OrganizationRole): boolean {
  return role === 'owner' || role === 'admin';
}

export function assignableRoles(role: OrganizationRole): ManageableRole[] {
  if (role === 'owner') return ['admin', 'member', 'viewer'];
  if (role === 'admin') return ['member', 'viewer'];
  return [];
}

export function canInviteRole(
  actor: OrganizationRole,
  invited: ManageableRole
): boolean {
  return assignableRoles(actor).includes(invited);
}

export function canRevokeRole(
  actor: OrganizationRole,
  invited: ManageableRole
): boolean {
  if (actor === 'owner') return true;
  if (actor === 'admin') return invited === 'member' || invited === 'viewer';
  return false;
}

export function canChangeMember(
  actor: OrganizationRole,
  actorUserId: string,
  targetUserId: string,
  targetRole: OrganizationRole,
  newRole: ManageableRole
): boolean {
  if (targetUserId === actorUserId) return false;
  if (!assignableRoles(actor).includes(newRole)) return false;
  if (actor === 'owner') return targetRole !== 'owner';
  return targetRole === 'member' || targetRole === 'viewer';
}

export function canRemoveMember(
  actor: OrganizationRole,
  actorUserId: string,
  targetUserId: string,
  targetRole: OrganizationRole
): boolean {
  if (targetUserId === actorUserId) return false;
  if (actor === 'owner') return targetRole !== 'owner';
  if (actor === 'admin') return targetRole === 'member' || targetRole === 'viewer';
  return false;
}

export function isPersonalOrganization(kind: string): boolean {
  return kind === 'personal';
}

export interface ActiveOrganizationCandidate {
  id: string;
  kind: string;
}

/**
 * Choose the active organization from the server list. A previously selected
 * id is reused only if it is still present; otherwise the personal workspace
 * wins, then the first organization.
 */
export function pickActiveOrganization<T extends ActiveOrganizationCandidate>(
  organizations: T[],
  storedId: string | null
): T | null {
  if (organizations.length === 0) return null;
  if (storedId) {
    const stored = organizations.find((org) => org.id === storedId);
    if (stored) return stored;
  }
  const personal = organizations.find((org) => org.kind === 'personal');
  return personal ?? organizations[0];
}

export function invitationStatus(
  invitation: {
    revoked_at: string | null;
    accepted_at: string | null;
    expires_at: string;
  },
  now: number = Date.now()
): 'pending' | 'accepted' | 'revoked' | 'expired' {
  if (invitation.revoked_at) return 'revoked';
  if (invitation.accepted_at) return 'accepted';
  return new Date(invitation.expires_at).getTime() <= now ? 'expired' : 'pending';
}
