/** Organization selection control shared by public and workspace headers (CP3/CP4). */

import type { ReactNode } from 'react';
import { useOrganizations } from './OrganizationProvider.tsx';

export function OrganizationSwitcher(): ReactNode {
  const { organizations, activeOrganization, switchOrganization } = useOrganizations();
  if (organizations.length === 0) return null;
  return (
    <select
      className="org-switcher"
      aria-label="Active organization"
      value={activeOrganization?.id ?? ''}
      onChange={(event) => switchOrganization(event.target.value)}
    >
      {organizations.map((organization) => (
        <option key={organization.id} value={organization.id}>
          {organization.name}
          {organization.kind === 'personal' ? ' (personal)' : ''}
        </option>
      ))}
    </select>
  );
}
