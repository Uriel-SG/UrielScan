import React, { useEffect, useRef, useState } from 'react';
import { KeyRound, Loader2, Plus, ShieldOff, Trash2, UserCheck, UserX, Users } from 'lucide-react';
import type { ManagedUser, UserRole } from '../types';
import { api } from '../services/api';
import { useI18n } from '../i18n/LanguageContext';
import { formatDateTime } from '../utils/scan';
import { useDialog } from '../utils/ui';
import { ConfirmModal, useToast } from './UIFeedback';
import { MIN_PASSWORD_LENGTH } from './ChangePasswordView';

interface UsersPanelProps {
  currentUsername?: string;
  /** Lets the audit log refresh after a change */
  onChanged?: () => void;
}

type PendingAction = { kind: 'delete' | 'disable' | 'reset2fa'; user: ManagedUser };

/** Accounts of the platform. Admin only: the backend refuses everyone else. */
export const UsersPanel: React.FC<UsersPanelProps> = ({ currentUsername, onChanged }) => {
  const { locale, L } = useI18n();
  const { showToast } = useToast();
  const [users, setUsers] = useState<ManagedUser[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [pending, setPending] = useState<PendingAction | null>(null);

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<UserRole>('analyst');
  const [isCreating, setIsCreating] = useState(false);

  const [passwordTarget, setPasswordTarget] = useState<ManagedUser | null>(null);
  const [resetPassword, setResetPassword] = useState('');
  const resetInputRef = useRef<HTMLInputElement>(null);
  const closeReset = () => {
    setPasswordTarget(null);
    setResetPassword('');
  };
  const resetDialogRef = useDialog(passwordTarget !== null, closeReset);

  const roleLabel: Record<UserRole, string> = {
    admin: L('Administrator', 'Amministratore'),
    analyst: L('Analyst', 'Analista'),
    viewer: L('Viewer', 'Sola lettura'),
  };

  const load = async () => {
    try {
      setUsers(await api.getUsers());
      setError(null);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  /** Runs one change, then reads the list again so that it shows what the server kept. */
  const apply = async (userId: number, change: () => Promise<void>, done: string): Promise<boolean> => {
    setBusyId(userId);
    try {
      await change();
      showToast(done, 'success');
      onChanged?.();
      return true;
    } catch (err: any) {
      showToast(err.message, 'error');
      return false;
    } finally {
      await load();
      setBusyId(null);
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (password.length < MIN_PASSWORD_LENGTH) {
      showToast(L(`The password needs at least ${MIN_PASSWORD_LENGTH} characters.`, `La password deve avere almeno ${MIN_PASSWORD_LENGTH} caratteri.`), 'warning');
      return;
    }
    setIsCreating(true);
    try {
      await api.createUser({ username: username.trim(), password, role });
      showToast(L(`User "${username.trim()}" created.`, `Utente "${username.trim()}" creato.`), 'success');
      setUsername('');
      setPassword('');
      setRole('analyst');
      onChanged?.();
      await load();
    } catch (err: any) {
      showToast(err.message, 'error');
    } finally {
      setIsCreating(false);
    }
  };

  const handleResetPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!passwordTarget) return;
    if (resetPassword.length < MIN_PASSWORD_LENGTH) {
      showToast(L(`The password needs at least ${MIN_PASSWORD_LENGTH} characters.`, `La password deve avere almeno ${MIN_PASSWORD_LENGTH} caratteri.`), 'warning');
      resetInputRef.current?.focus();
      return;
    }
    const ok = await apply(
      passwordTarget.id,
      () => api.updateUser(passwordTarget.id, { password: resetPassword }),
      L('Temporary password set: it must be changed at the next login.', 'Password temporanea impostata: andrà cambiata al prossimo accesso.')
    );
    if (ok) closeReset();
  };

  const runPending = async () => {
    if (!pending) return;
    const { kind, user } = pending;
    const ok =
      kind === 'delete'
        ? await apply(user.id, () => api.deleteUser(user.id), L(`User "${user.username}" deleted.`, `Utente "${user.username}" eliminato.`))
        : kind === 'disable'
        ? await apply(user.id, () => api.updateUser(user.id, { disabled: true }), L(`User "${user.username}" disabled.`, `Utente "${user.username}" disabilitato.`))
        : await apply(user.id, () => api.updateUser(user.id, { reset_2fa: true }), L(`2FA of "${user.username}" removed.`, `2FA di "${user.username}" rimossa.`));
    if (ok) setPending(null);
  };

  const pendingText = pending && {
    delete: {
      title: L(`Delete User "${pending.user.username}"`, `Elimina Utente "${pending.user.username}"`),
      description: L('The account is removed and its sessions end now. Scans and reports stay.', "L'account viene rimosso e le sue sessioni terminano subito. Scansioni e report restano."),
      confirm: L('Delete User', 'Elimina Utente'),
    },
    disable: {
      title: L(`Disable User "${pending.user.username}"`, `Disabilita Utente "${pending.user.username}"`),
      description: L('The user can no longer sign in until you enable the account again.', "L'utente non potrà più accedere finché non riabiliti l'account."),
      confirm: L('Disable', 'Disabilita'),
    },
    reset2fa: {
      title: L(`Remove 2FA of "${pending.user.username}"`, `Rimuovi 2FA di "${pending.user.username}"`),
      description: L('The account will be protected by the password alone until 2FA is configured again.', "L'account sarà protetto dalla sola password finché la 2FA non verrà riconfigurata."),
      confirm: L('Remove 2FA', 'Rimuovi 2FA'),
    },
  }[pending.kind];

  const badge = 'text-[10px] font-mono font-bold px-1.5 py-0.5 rounded border whitespace-nowrap';

  return (
    <section className="card-industrial p-4 space-y-4" aria-labelledby="users-title">
      <div>
        <h2 id="users-title" className="text-xs font-bold uppercase tracking-wider text-theme-secondary flex items-center space-x-2">
          <Users className="w-3.5 h-3.5 text-theme-accent" />
          <span>{L('Users & Roles', 'Utenti & Ruoli')}</span>
        </h2>
        <p className="text-xs text-theme-muted mt-0.5">
          {L(
            'Viewer: reads only. Analyst: runs scans, triages findings, creates reports. Administrator: everything, settings and users included.',
            'Sola lettura: consulta soltanto. Analista: avvia scansioni, gestisce i finding, crea report. Amministratore: tutto, incluse impostazioni e utenti.'
          )}
        </p>
      </div>

      <form onSubmit={handleCreate} className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 items-end p-3 rounded border border-theme bg-subtle">
        <div>
          <label htmlFor="user-new-name" className="block text-xs font-medium text-theme-secondary mb-1">{L('Username', 'Nome utente')}</label>
          <input
            id="user-new-name"
            type="text"
            required
            autoComplete="off"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            className="input-industrial w-full px-2.5 py-1.5 text-xs"
          />
        </div>
        <div>
          <label htmlFor="user-new-password" className="block text-xs font-medium text-theme-secondary mb-1">
            {L(`Temporary password (min ${MIN_PASSWORD_LENGTH})`, `Password temporanea (min ${MIN_PASSWORD_LENGTH})`)}
          </label>
          <input
            id="user-new-password"
            type="password"
            required
            autoComplete="new-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="input-industrial w-full px-2.5 py-1.5 text-xs"
          />
        </div>
        <div>
          <label htmlFor="user-new-role" className="block text-xs font-medium text-theme-secondary mb-1">{L('Role', 'Ruolo')}</label>
          <select id="user-new-role" value={role} onChange={(e) => setRole(e.target.value as UserRole)} className="input-industrial w-full px-2.5 py-1.5 text-xs">
            {(['viewer', 'analyst', 'admin'] as UserRole[]).map((r) => (
              <option key={r} value={r} className="bg-panel text-theme-primary">{roleLabel[r]}</option>
            ))}
          </select>
        </div>
        <button type="submit" disabled={isCreating} className="btn-primary px-3 py-1.5 text-xs font-semibold flex items-center justify-center space-x-1.5 disabled:opacity-50">
          {isCreating ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Plus className="w-3.5 h-3.5" />}
          <span>{L('Add User', 'Aggiungi Utente')}</span>
        </button>
      </form>

      {error && (
        <div role="alert" className="p-2.5 rounded border border-red-500/40 bg-red-950/20 text-xs text-red-400 flex flex-wrap items-center gap-3">
          <span className="flex-1">{error}</span>
          <button type="button" onClick={load} className="btn-secondary px-2.5 py-1">{L('Try again', 'Riprova')}</button>
        </div>
      )}
      {isLoading && <Loader2 className="w-4 h-4 animate-spin text-theme-accent" aria-label={L('Loading', 'Caricamento')} />}

      <ul className="space-y-2">
        {users.map((u) => {
          const isSelf = u.username === currentUsername;
          const busy = busyId === u.id;
          return (
            <li key={u.id} className="p-3 rounded border border-theme bg-subtle flex flex-col md:flex-row md:items-center justify-between gap-3">
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-xs font-bold text-theme-primary break-all">{u.username}</span>
                  {isSelf && <span className={`${badge} border-theme-accent text-theme-accent`}>{L('YOU', 'TU')}</span>}
                  {u.disabled && <span className={`${badge} bg-red-950/30 border-red-600 text-red-400`}>{L('DISABLED', 'DISABILITATO')}</span>}
                  <span className={`${badge} ${u.totp_enabled ? 'bg-emerald-950/30 border-emerald-600 text-emerald-400' : 'bg-panel border-theme text-theme-muted'}`}>
                    {u.totp_enabled ? '2FA' : L('NO 2FA', 'SENZA 2FA')}
                  </span>
                  {u.must_change_password && (
                    <span className={`${badge} bg-amber-950/30 border-amber-600 text-amber-400`}>{L('TEMPORARY PASSWORD', 'PASSWORD TEMPORANEA')}</span>
                  )}
                </div>
                <div className="text-[11px] text-theme-muted font-mono">
                  {L('Last login:', 'Ultimo accesso:')} {formatDateTime(u.last_login, locale, L('never', 'mai'))}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <select
                  aria-label={L(`Role of ${u.username}`, `Ruolo di ${u.username}`)}
                  value={u.role}
                  // Demoting yourself would lock you out of this very page
                  disabled={busy || isSelf}
                  onChange={(e) => {
                    const next = e.target.value as UserRole;
                    apply(u.id, () => api.updateUser(u.id, { role: next }), L(`"${u.username}" is now ${roleLabel[next]}.`, `"${u.username}" ora è ${roleLabel[next]}.`));
                  }}
                  className="input-industrial px-2 py-1 text-xs disabled:opacity-60"
                >
                  {(['viewer', 'analyst', 'admin'] as UserRole[]).map((r) => (
                    <option key={r} value={r} className="bg-panel text-theme-primary">{roleLabel[r]}</option>
                  ))}
                </select>
                {!isSelf && (
                  <>
                    <button type="button" disabled={busy} onClick={() => setPasswordTarget(u)} className="btn-secondary px-2 py-1 text-xs flex items-center space-x-1">
                      <KeyRound className="w-3 h-3" />
                      <span>{L('Reset Password', 'Reimposta Password')}</span>
                    </button>
                    {u.totp_enabled && (
                      <button type="button" disabled={busy} onClick={() => setPending({ kind: 'reset2fa', user: u })} className="btn-secondary px-2 py-1 text-xs flex items-center space-x-1">
                        <ShieldOff className="w-3 h-3" />
                        <span>{L('Remove 2FA', 'Rimuovi 2FA')}</span>
                      </button>
                    )}
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() =>
                        u.disabled
                          ? apply(u.id, () => api.updateUser(u.id, { disabled: false }), L(`User "${u.username}" enabled.`, `Utente "${u.username}" riabilitato.`))
                          : setPending({ kind: 'disable', user: u })
                      }
                      className="btn-secondary px-2 py-1 text-xs flex items-center space-x-1"
                    >
                      {u.disabled ? <UserCheck className="w-3 h-3" /> : <UserX className="w-3 h-3" />}
                      <span>{u.disabled ? L('Enable', 'Riabilita') : L('Disable', 'Disabilita')}</span>
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => setPending({ kind: 'delete', user: u })}
                      className="btn-secondary p-1.5 text-red-400"
                      title={L('Delete', 'Elimina')}
                      aria-label={L(`Delete ${u.username}`, `Elimina ${u.username}`)}
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </>
                )}
              </div>
            </li>
          );
        })}
      </ul>

      {passwordTarget && (
        <div className="fixed inset-0 !mt-0 z-50 flex items-center justify-center p-4 bg-black/75" onClick={(e) => e.target === e.currentTarget && closeReset()}>
          <div ref={resetDialogRef} role="dialog" aria-modal="true" aria-labelledby="reset-pw-title" tabIndex={-1} className="card-industrial w-full max-w-sm p-5 shadow-2xl">
            <form onSubmit={handleResetPassword} className="space-y-3">
              <h3 id="reset-pw-title" className="text-sm font-bold text-theme-primary break-words">
                {L(`New password for "${passwordTarget.username}"`, `Nuova password per "${passwordTarget.username}"`)}
              </h3>
              <p className="text-xs text-theme-secondary">
                {L('Its sessions end now and the user must choose a personal password at the next login.', "Le sue sessioni terminano subito e l'utente dovrà scegliere una password personale al prossimo accesso.")}
              </p>
              <label htmlFor="reset-pw" className="block text-xs font-medium text-theme-secondary">
                {L(`Temporary password (min ${MIN_PASSWORD_LENGTH})`, `Password temporanea (min ${MIN_PASSWORD_LENGTH})`)}
              </label>
              <input
                id="reset-pw"
                ref={resetInputRef}
                data-autofocus
                type="password"
                required
                autoComplete="new-password"
                value={resetPassword}
                onChange={(e) => setResetPassword(e.target.value)}
                className="input-industrial w-full px-2.5 py-1.5 text-xs"
              />
              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={closeReset} className="btn-secondary px-3 py-1.5 text-xs">{L('Cancel', 'Annulla')}</button>
                <button type="submit" disabled={busyId !== null} className="btn-primary px-3 py-1.5 text-xs font-semibold disabled:opacity-50">
                  {L('Set Password', 'Imposta Password')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      <ConfirmModal
        isOpen={pending !== null}
        title={pendingText?.title || ''}
        description={pendingText?.description || ''}
        confirmText={pendingText?.confirm}
        isLoading={busyId !== null}
        onCancel={() => setPending(null)}
        onConfirm={runPending}
      />
    </section>
  );
};
