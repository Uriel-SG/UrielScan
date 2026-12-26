import { createContext, useContext } from 'react';
import type { UserRole } from '../types';

// Mirrors the role matrix enforced by the backend (backend/security.py). The backend stays the
// authority: these flags only avoid offering controls that would be refused.
export interface Permissions {
  role: UserRole;
  /** admin or analyst: scans, triage, reports, schedules, Responder */
  canOperate: boolean;
  /** settings, engines, Tor/proxy, probes, cloud profiles, users, deleting organizations */
  isAdmin: boolean;
}

export function permissionsFor(role: UserRole): Permissions {
  return { role, canOperate: role !== 'viewer', isAdmin: role === 'admin' };
}

export const PermissionsContext = createContext<Permissions>(permissionsFor('viewer'));

export const usePermissions = () => useContext(PermissionsContext);
