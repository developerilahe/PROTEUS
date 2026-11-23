import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import {
  assignableRoles,
  canChangeMember,
  canInviteRole,
  canRemoveMember,
  canRevokeRole,
  invitationStatus,
  pickActiveOrganization,
} from '../src/lib/organization.ts';

test('owner can assign every manageable role', () => {
  assert.deepEqual(assignableRoles('owner'), ['admin', 'member', 'viewer']);
  assert.equal(canInviteRole('owner', 'admin'), true);
  assert.equal(canInviteRole('owner', 'viewer'), true);
});

test('admins cannot create or manage admins or owners', () => {
  assert.deepEqual(assignableRoles('admin'), ['member', 'viewer']);
  assert.equal(canInviteRole('admin', 'admin'), false);
  assert.equal(canInviteRole('admin', 'member'), true);
  assert.equal(canRevokeRole('admin', 'admin'), false);
  assert.equal(canRevokeRole('admin', 'viewer'), true);
});

test('members and viewers cannot manage anything', () => {
  assert.deepEqual(assignableRoles('member'), []);
  assert.deepEqual(assignableRoles('viewer'), []);
  assert.equal(canInviteRole('member', 'member'), false);
  assert.equal(canRevokeRole('viewer', 'viewer'), false);
});

test('nobody can change their own role or remove themselves', () => {
  assert.equal(
    canChangeMember('owner', 'u1', 'u1', 'owner', 'admin'),
    false
  );
  assert.equal(canChangeMember('admin', 'u1', 'u1', 'admin', 'member'), false);
  assert.equal(canRemoveMember('owner', 'u1', 'u1', 'owner'), false);
  assert.equal(canRemoveMember('admin', 'u1', 'u1', 'admin'), false);
});

test('role changes respect the owner boundary', () => {
  assert.equal(canChangeMember('owner', 'u1', 'u2', 'admin', 'member'), true);
  assert.equal(canChangeMember('owner', 'u1', 'u2', 'owner', 'admin'), false);
  assert.equal(canChangeMember('admin', 'u1', 'u2', 'member', 'admin'), false);
  assert.equal(canChangeMember('admin', 'u1', 'u2', 'viewer', 'member'), true);
});

test('member removal respects the owner boundary', () => {
  assert.equal(canRemoveMember('owner', 'u1', 'u2', 'admin'), true);
  assert.equal(canRemoveMember('owner', 'u1', 'u2', 'owner'), false);
  assert.equal(canRemoveMember('admin', 'u1', 'u2', 'member'), true);
  assert.equal(canRemoveMember('admin', 'u1', 'u2', 'admin'), false);
});

test('active organization selection falls back safely', () => {
  const organizations = [
    { id: 'shared', kind: 'shared' },
    { id: 'personal', kind: 'personal' },
  ];
  assert.equal(pickActiveOrganization(organizations, 'shared')?.id, 'shared');
  assert.equal(pickActiveOrganization(organizations, 'gone')?.id, 'personal');
  assert.equal(pickActiveOrganization(organizations, null)?.id, 'personal');
  assert.equal(pickActiveOrganization([], 'shared'), null);
});

test('invitation status derives from timestamps', () => {
  const base = {
    revoked_at: null,
    accepted_at: null,
    expires_at: '2026-01-02T00:00:00Z',
  };
  const now = new Date('2026-01-01T00:00:00Z').getTime();
  assert.equal(invitationStatus(base, now), 'pending');
  assert.equal(
    invitationStatus({ ...base, expires_at: '2025-12-31T00:00:00Z' }, now),
    'expired'
  );
  assert.equal(
    invitationStatus({ ...base, accepted_at: '2026-01-01T00:00:00Z' }, now),
    'accepted'
  );
  assert.equal(
    invitationStatus({ ...base, revoked_at: '2026-01-01T00:00:00Z' }, now),
    'revoked'
  );
});

test('organization client uses the /api prefix and CSRF header', () => {
  const source = readFileSync(
    new URL('../src/api/organizations.ts', import.meta.url),
    'utf8'
  );
  assert.match(source, /'\/api\/organizations'/);
  assert.match(source, /\/api\/organization-invitations\/accept/);
  assert.match(source, /X-CSRF-Token/);
  assert.match(source, /credentials: 'include'/);
});
