/**
 * Organization and workspace management (CP3).
 *
 * Minimal member/invitation administration for the active organization. Every
 * action is re-authorized by the server; controls are hidden only for clarity.
 */

import {
  useCallback,
  useEffect,
  useState,
  type FormEvent,
  type ReactNode,
} from 'react';
import { AuthApiError } from '../../api/auth.ts';
import {
  acceptOrganizationInvitation,
  createInvitation,
  createOrganization,
  deactivateOrganization,
  fetchInvitations,
  fetchMembers,
  removeMember,
  revokeInvitation,
  transferOwnership,
  updateMemberRole,
  updateOrganization,
  type Invitation,
  type Member,
} from '../../api/organizations.ts';
import {
  assignableRoles,
  canChangeMember,
  canInviteRole,
  canManageMembers,
  canRemoveMember,
  canRevokeRole,
  isPersonalOrganization,
  type ManageableRole,
} from '../../lib/organization.ts';
import { useAuth } from '../auth/AuthProvider.tsx';
import { Link } from '../router.tsx';
import { useOrganizations } from '../organizations/OrganizationProvider.tsx';
import { DomainManagement } from '../organizations/DomainManagement.tsx';
import { OrganizationAiSettings } from './OrganizationSettingsPage.tsx';
import { IntegrationSettings } from './IntegrationSettings.tsx';

function errorMessage(caught: unknown): string {
  if (caught instanceof AuthApiError) {
    if (caught.status === 401) return 'Your session has expired. Sign in again.';
    if (caught.status === 403) return 'You do not have permission for that action.';
    if (caught.status === 404) return 'That organization or member is no longer available.';
    if (caught.status === 409) return caught.message;
    if (caught.status === 429) return 'Too many attempts. Please wait and try again.';
    return caught.message;
  }
  return 'The request failed. Please try again.';
}

function readInviteToken(): string | null {
  const hash = new URLSearchParams(window.location.hash.replace(/^#/, ''));
  return hash.get('invite') ?? new URLSearchParams(window.location.search).get('invite');
}

export function OrganizationsPage(): ReactNode {
  const { user } = useAuth();
  const {
    organizations,
    activeOrganization,
    status,
    error: listError,
    refresh,
    switchOrganization,
  } = useOrganizations();

  const [members, setMembers] = useState<Member[]>([]);
  // UIX-04: section tabs. Panels stay mounted (hidden) so in-progress form
  // state in DomainManagement/AI/integrations is never lost on tab switches.
  const [orgTab, setOrgTab] = useState<'overview' | 'assets' | 'members' | 'configuration'>('overview');
  const [membersLoading, setMembersLoading] = useState(false);
  const [membersError, setMembersError] = useState<string | null>(null);
  const [invitations, setInvitations] = useState<Invitation[]>([]);
  const [invitationsLoading, setInvitationsLoading] = useState(false);
  const [invitationsError, setInvitationsError] = useState<string | null>(null);

  const [newName, setNewName] = useState('');
  const [newSlug, setNewSlug] = useState('');
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  const [rename, setRename] = useState('');
  const [renaming, setRenaming] = useState(false);
  const [renameError, setRenameError] = useState<string | null>(null);

  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState<ManageableRole>('member');
  const [inviting, setInviting] = useState(false);
  const [inviteNotice, setInviteNotice] = useState<string | null>(null);
  const [inviteError, setInviteError] = useState<string | null>(null);

  const [transferTo, setTransferTo] = useState('');
  const [transferError, setTransferError] = useState<string | null>(null);
  const [deactivateError, setDeactivateError] = useState<string | null>(null);

  const [acceptToken, setAcceptToken] = useState(() => readInviteToken() ?? '');
  const [acceptStatus, setAcceptStatus] = useState<string | null>(null);
  const [acceptError, setAcceptError] = useState<string | null>(null);
  const [accepting, setAccepting] = useState(false);

  const activeId = activeOrganization?.id ?? null;
  const activeRole = activeOrganization?.role ?? null;
  const personal = activeOrganization
    ? isPersonalOrganization(activeOrganization.kind)
    : false;
  const canManage = activeRole ? canManageMembers(activeRole) : false;

  const loadMembers = useCallback(async (organizationId: string) => {
    setMembersLoading(true);
    setMembersError(null);
    try {
      setMembers(await fetchMembers(organizationId));
    } catch (caught) {
      setMembers([]);
      setMembersError(errorMessage(caught));
    } finally {
      setMembersLoading(false);
    }
  }, []);

  const loadInvitations = useCallback(async (organizationId: string) => {
    setInvitationsLoading(true);
    setInvitationsError(null);
    try {
      setInvitations(await fetchInvitations(organizationId));
    } catch (caught) {
      setInvitations([]);
      setInvitationsError(errorMessage(caught));
    } finally {
      setInvitationsLoading(false);
    }
  }, []);

  useEffect(() => {
    // Reset tenant-scoped state before loading a different organization so no
    // previous organization's rows can linger on screen.
    setMembers([]);
    setInvitations([]);
    setMembersError(null);
    setInvitationsError(null);
    setInviteNotice(null);
    setInviteError(null);
    setTransferTo('');
    setTransferError(null);
    setDeactivateError(null);
    setRenameError(null);
    if (!activeOrganization || !activeRole) return;
    setRename(activeOrganization.name);
    void loadMembers(activeOrganization.id);
    if (
      canManageMembers(activeRole) &&
      !isPersonalOrganization(activeOrganization.kind)
    ) {
      void loadInvitations(activeOrganization.id);
    }
  }, [activeOrganization, activeRole, loadMembers, loadInvitations]);

  async function handleCreate(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setCreateError(null);
    setCreating(true);
    try {
      const created = await createOrganization(newName.trim(), newSlug.trim() || undefined);
      setNewName('');
      setNewSlug('');
      await refresh();
      switchOrganization(created.id);
    } catch (caught) {
      setCreateError(errorMessage(caught));
    } finally {
      setCreating(false);
    }
  }

  async function handleRename(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (!activeOrganization) return;
    setRenameError(null);
    setRenaming(true);
    try {
      await updateOrganization(activeOrganization.id, { name: rename.trim() });
      await refresh();
    } catch (caught) {
      setRenameError(errorMessage(caught));
    } finally {
      setRenaming(false);
    }
  }

  async function handleRoleChange(
    member: Member,
    role: ManageableRole
  ): Promise<void> {
    if (!activeOrganization) return;
    setMembersError(null);
    try {
      await updateMemberRole(activeOrganization.id, member.user_id, role);
      await loadMembers(activeOrganization.id);
    } catch (caught) {
      setMembersError(errorMessage(caught));
    }
  }

  async function handleRemove(member: Member): Promise<void> {
    if (!activeOrganization) return;
    if (!window.confirm(`Remove ${member.email} from this organization?`)) return;
    setMembersError(null);
    try {
      await removeMember(activeOrganization.id, member.user_id);
      await loadMembers(activeOrganization.id);
      await refresh();
    } catch (caught) {
      setMembersError(errorMessage(caught));
    }
  }

  async function handleInvite(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (!activeOrganization) return;
    setInviteError(null);
    setInviteNotice(null);
    setInviting(true);
    try {
      const invitation = await createInvitation(
        activeOrganization.id,
        inviteEmail.trim(),
        inviteRole
      );
      setInviteEmail('');
      if (invitation.dev_accept_url) {
        setInviteNotice(`Development invitation link: ${invitation.dev_accept_url}`);
      } else {
        setInviteNotice('Invitation created. Delivery depends on the configured mailer.');
      }
      await loadInvitations(activeOrganization.id);
    } catch (caught) {
      setInviteError(errorMessage(caught));
    } finally {
      setInviting(false);
    }
  }

  async function handleRevoke(invitation: Invitation): Promise<void> {
    if (!activeOrganization) return;
    setInvitationsError(null);
    try {
      await revokeInvitation(activeOrganization.id, invitation.id);
      await loadInvitations(activeOrganization.id);
    } catch (caught) {
      setInvitationsError(errorMessage(caught));
    }
  }

  async function handleTransfer(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (!activeOrganization || !transferTo) return;
    const target = members.find((member) => member.user_id === transferTo);
    if (!window.confirm(`Transfer ownership to ${target?.email ?? 'this member'}?`)) return;
    setTransferError(null);
    try {
      await transferOwnership(activeOrganization.id, transferTo);
      await refresh();
      await loadMembers(activeOrganization.id);
    } catch (caught) {
      setTransferError(errorMessage(caught));
    }
  }

  async function handleDeactivate(): Promise<void> {
    if (!activeOrganization) return;
    if (!window.confirm(`Deactivate ${activeOrganization.name}? Access will stop immediately.`)) {
      return;
    }
    setDeactivateError(null);
    try {
      await deactivateOrganization(activeOrganization.id);
      await refresh();
    } catch (caught) {
      setDeactivateError(errorMessage(caught));
    }
  }

  async function handleAccept(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setAcceptError(null);
    setAcceptStatus(null);
    setAccepting(true);
    try {
      const organization = await acceptOrganizationInvitation(acceptToken.trim());
      setAcceptToken('');
      window.history.replaceState(null, '', window.location.pathname);
      setAcceptStatus(`Joined ${organization.name}.`);
      await refresh();
      switchOrganization(organization.id);
    } catch (caught) {
      setAcceptError(errorMessage(caught));
    } finally {
      setAccepting(false);
    }
  }

  if (!user) {
    return (
      <div className="org-page">
        <section className="org-panel">
          <h1 className="org-title">Organizations</h1>
          <p className="org-lede">
            Sign in to view your personal workspace, organizations, and invitations.
          </p>
          <p className="org-note">
            <Link to="/login">Sign in</Link>.
          </p>
        </section>
      </div>
    );
  }

  return (
    <div className="org-page">
      <header className="org-header">
        <h1 className="org-title">Organizations</h1>
        <p className="org-lede">
          Personal workspaces are private. Shared organizations are visible only
          to their active members.
        </p>
      </header>

      {listError && (
        <p className="org-error" role="alert">
          {listError}{' '}
          <button type="button" className="org-link-button" onClick={() => void refresh()}>
            Retry
          </button>
        </p>
      )}

      <div className="org-layout">
        <aside className="org-sidebar" aria-label="Your organizations">
          {status === 'loading' && <p className="org-muted">Loading organizations…</p>}
          {status === 'ready' && organizations.length === 0 && (
            <p className="org-muted">No organizations yet.</p>
          )}
          <ul className="org-list">
            {organizations.map((organization) => (
              <li key={organization.id}>
                <button
                  type="button"
                  className={`org-list-item${
                    organization.id === activeId ? ' is-active' : ''
                  }`}
                  onClick={() => switchOrganization(organization.id)}
                  aria-current={organization.id === activeId ? 'true' : undefined}
                >
                  <span className="org-list-name">{organization.name}</span>
                  <span className="org-list-meta">
                    {isPersonalOrganization(organization.kind) ? 'Personal' : 'Shared'} ·{' '}
                    {organization.role}
                  </span>
                </button>
              </li>
            ))}
          </ul>

          <form className="org-form org-create" onSubmit={handleCreate}>
            <h2 className="org-subtitle">New shared organization</h2>
            <label className="org-field">
              <span>Name</span>
              <input
                value={newName}
                onChange={(event) => setNewName(event.target.value)}
                minLength={2}
                maxLength={120}
                required
              />
            </label>
            <label className="org-field">
              <span>Slug (optional)</span>
              <input
                value={newSlug}
                onChange={(event) => setNewSlug(event.target.value)}
                pattern="[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?"
                maxLength={40}
              />
            </label>
            {createError && (
              <p className="org-error" role="alert">
                {createError}
              </p>
            )}
            <button type="submit" className="org-submit" disabled={creating}>
              {creating ? 'Creating…' : 'Create organization'}
            </button>
          </form>
        </aside>

        <main className="org-main">
          {!activeOrganization ? (
            <section className="org-panel">
              <p className="org-muted">Select an organization to manage it.</p>
            </section>
          ) : (
            <>
              <div className="ui-tabs" role="tablist" aria-label="Organization sections">
                {(
                  [
                    ['overview', 'Overview'],
                    ['assets', 'Protected assets'],
                    ['members', 'Members & invitations'],
                    ['configuration', 'Configuration'],
                  ] as const
                ).map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    role="tab"
                    aria-selected={orgTab === id}
                    className={`ui-tab${orgTab === id ? ' is-active' : ''}`}
                    onClick={() => setOrgTab(id)}
                  >
                    {label}
                  </button>
                ))}
              </div>

              <div hidden={orgTab !== 'assets'}>
                <DomainManagement
                  organizationId={activeOrganization.id}
                  canManage={activeRole === 'owner' || activeRole === 'admin'}
                />
                <p className="org-note">
                  Protected domains also appear in the <Link to="/assets">Assets workspace</Link> with
                  monitoring and investigation context.
                </p>
              </div>
              <div hidden={orgTab !== 'configuration'}>
                <OrganizationAiSettings
                  organizationId={activeOrganization.id}
                  canManage={activeRole === 'owner' || activeRole === 'admin'}
                  canAuthorize={activeRole === 'owner'}
                />
                <IntegrationSettings key={activeOrganization.id}
                  organizationId={activeOrganization.id}
                  canManage={activeRole === 'owner' || activeRole === 'admin'} />
              </div>
              <div hidden={orgTab !== 'overview'}>
              <section className="org-panel">
                <div className="org-panel-head">
                  <div>
                    <h2 className="org-subtitle">{activeOrganization.name}</h2>
                    <p className="org-muted">
                      {personal ? 'Personal workspace' : 'Shared organization'} · your role:{' '}
                      <strong>{activeOrganization.role}</strong> · slug{' '}
                      <code>{activeOrganization.slug}</code>
                    </p>
                  </div>
                  {activeOrganization.role === 'owner' ||
                  activeOrganization.role === 'admin' ? (
                    <span className="org-badge">Manage</span>
                  ) : (
                    <span className="org-badge org-badge-muted">Read only</span>
                  )}
                </div>

                {canManage && (
                  <form className="org-inline-form" onSubmit={handleRename}>
                    <label className="org-field org-field-inline">
                      <span>Rename</span>
                      <input
                        value={rename}
                        onChange={(event) => setRename(event.target.value)}
                        minLength={2}
                        maxLength={120}
                        required
                      />
                    </label>
                    <button type="submit" className="org-secondary" disabled={renaming}>
                      {renaming ? 'Saving…' : 'Save name'}
                    </button>
                  </form>
                )}
                {renameError && (
                  <p className="org-error" role="alert">
                    {renameError}
                  </p>
                )}

                {personal && (
                  <p className="org-note">
                    This workspace is private to you. Memberships, invitations,
                    ownership transfer, and deactivation are unavailable.
                  </p>
                )}
              </section>
              </div>

              <div hidden={orgTab !== 'members'}>
              <section className="org-panel">
                <h2 className="org-subtitle">Members</h2>
                {membersLoading && <p className="org-muted">Loading members…</p>}
                {membersError && (
                  <p className="org-error" role="alert">
                    {membersError}
                  </p>
                )}
                <table className="org-table">
                  <thead>
                    <tr>
                      <th scope="col">Member</th>
                      <th scope="col">Role</th>
                      <th scope="col">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {members.map((member) => {
                      const roleOptions = activeRole ? assignableRoles(activeRole) : [];
                      const editable =
                        activeRole &&
                        canChangeMember(
                          activeRole,
                          user.id,
                          member.user_id,
                          member.role,
                          'member'
                        );
                      const removable =
                        activeRole &&
                        canRemoveMember(
                          activeRole,
                          user.id,
                          member.user_id,
                          member.role
                        );
                      return (
                        <tr key={member.user_id}>
                          <td>
                            <span className="org-member-email">{member.email}</span>
                            {member.display_name && (
                              <span className="org-member-name">{member.display_name}</span>
                            )}
                          </td>
                          <td>
                            {editable && roleOptions.length > 0 ? (
                              <select
                                className="org-select"
                                value={member.role}
                                onChange={(event) =>
                                  void handleRoleChange(
                                    member,
                                    event.target.value as ManageableRole
                                  )
                                }
                                aria-label={`Role for ${member.email}`}
                              >
                                {member.role === 'owner' && (
                                  <option value="owner">owner</option>
                                )}
                                {roleOptions.map((role) => (
                                  <option key={role} value={role}>
                                    {role}
                                  </option>
                                ))}
                              </select>
                            ) : (
                              <span>{member.role}</span>
                            )}
                          </td>
                          <td>
                            {removable ? (
                              <button
                                type="button"
                                className="org-danger"
                                onClick={() => void handleRemove(member)}
                              >
                                Remove
                              </button>
                            ) : (
                              <span className="org-muted">—</span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>

                {activeRole === 'owner' && !personal && (
                  <form className="org-inline-form" onSubmit={handleTransfer}>
                    <label className="org-field org-field-inline">
                      <span>Transfer ownership</span>
                      <select
                        className="org-select"
                        value={transferTo}
                        onChange={(event) => setTransferTo(event.target.value)}
                        required
                      >
                        <option value="">Select an active member…</option>
                        {members
                          .filter(
                            (member) =>
                              member.user_id !== user.id && member.status === 'active'
                          )
                          .map((member) => (
                            <option key={member.user_id} value={member.user_id}>
                              {member.email} ({member.role})
                            </option>
                          ))}
                      </select>
                    </label>
                    <button type="submit" className="org-secondary">
                      Transfer
                    </button>
                  </form>
                )}
                {transferError && (
                  <p className="org-error" role="alert">
                    {transferError}
                  </p>
                )}
              </section>

              {canManage && !personal && (
                <section className="org-panel">
                  <h2 className="org-subtitle">Invitations</h2>
                  <form className="org-inline-form" onSubmit={handleInvite}>
                    <label className="org-field org-field-inline">
                      <span>Email</span>
                      <input
                        type="email"
                        value={inviteEmail}
                        onChange={(event) => setInviteEmail(event.target.value)}
                        required
                      />
                    </label>
                    <label className="org-field org-field-inline">
                      <span>Role</span>
                      <select
                        className="org-select"
                        value={inviteRole}
                        onChange={(event) =>
                          setInviteRole(event.target.value as ManageableRole)
                        }
                      >
                        {activeRole &&
                          assignableRoles(activeRole).map((role) => (
                            <option key={role} value={role}>
                              {role}
                            </option>
                          ))}
                      </select>
                    </label>
                    <button
                      type="submit"
                      className="org-submit"
                      disabled={
                        inviting || !activeRole || !canInviteRole(activeRole, inviteRole)
                      }
                    >
                      {inviting ? 'Inviting…' : 'Invite'}
                    </button>
                  </form>
                  {inviteNotice && (
                    <p className="org-notice" role="status">
                      {inviteNotice}
                    </p>
                  )}
                  {inviteError && (
                    <p className="org-error" role="alert">
                      {inviteError}
                    </p>
                  )}

                  {invitationsLoading && (
                    <p className="org-muted">Loading invitations…</p>
                  )}
                  {invitationsError && (
                    <p className="org-error" role="alert">
                      {invitationsError}
                    </p>
                  )}
                  <table className="org-table">
                    <thead>
                      <tr>
                        <th scope="col">Invitee</th>
                        <th scope="col">Role</th>
                        <th scope="col">Status</th>
                        <th scope="col">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {invitations.map((invitation) => (
                        <tr key={invitation.id}>
                          <td>{invitation.email}</td>
                          <td>{invitation.role}</td>
                          <td>{invitation.status}</td>
                          <td>
                            {activeRole &&
                            invitation.status === 'pending' &&
                            canRevokeRole(activeRole, invitation.role) ? (
                              <button
                                type="button"
                                className="org-danger"
                                onClick={() => void handleRevoke(invitation)}
                              >
                                Revoke
                              </button>
                            ) : (
                              <span className="org-muted">—</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </section>
              )}
              </div>

              <div hidden={orgTab !== 'configuration'}>
              {activeRole === 'owner' && !personal && (
                <section className="org-panel org-danger-zone">
                  <h2 className="org-subtitle">Danger zone</h2>
                  <p className="org-muted">
                    Deactivation stops access immediately and revokes pending
                    invitations. Records are retained.
                  </p>
                  <button
                    type="button"
                    className="org-danger"
                    onClick={() => void handleDeactivate()}
                  >
                    Deactivate organization
                  </button>
                  {deactivateError && (
                    <p className="org-error" role="alert">
                      {deactivateError}
                    </p>
                  )}
                </section>
              )}
              </div>
            </>
          )}

          <section className="org-panel">
            <h2 className="org-subtitle">Accept an invitation</h2>
            <p className="org-muted">
              Invitations are bound to the email address on your account.
            </p>
            <form className="org-inline-form" onSubmit={handleAccept}>
              <label className="org-field org-field-inline">
                <span>Invitation token</span>
                <input
                  value={acceptToken}
                  onChange={(event) => setAcceptToken(event.target.value)}
                  minLength={20}
                  required
                />
              </label>
              <button type="submit" className="org-submit" disabled={accepting}>
                {accepting ? 'Accepting…' : 'Accept invitation'}
              </button>
            </form>
            {acceptStatus && (
              <p className="org-notice" role="status">
                {acceptStatus}
              </p>
            )}
            {acceptError && (
              <p className="org-error" role="alert">
                {acceptError}
              </p>
            )}
          </section>
        </main>
      </div>
    </div>
  );
}
