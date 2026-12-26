import React, { useState } from 'react';
import { AlertCircle, Loader2, LogOut, ShieldAlert } from 'lucide-react';
import { api } from '../services/api';
import { useI18n } from '../i18n/LanguageContext';

export const MIN_PASSWORD_LENGTH = 12;

interface ChangePasswordViewProps {
  username: string;
  currentTheme: string;
  onChanged: () => void;
  onLogout: () => void;
}

/** Shown before anything else while the account still has a temporary or default password. */
export const ChangePasswordView: React.FC<ChangePasswordViewProps> = ({ username, currentTheme, onChanged, onLogout }) => {
  const { L } = useI18n();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [isSaving, setIsSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (next.length < MIN_PASSWORD_LENGTH) {
      setError(L(`The new password needs at least ${MIN_PASSWORD_LENGTH} characters.`, `La nuova password deve avere almeno ${MIN_PASSWORD_LENGTH} caratteri.`));
      return;
    }
    if (next !== confirm) {
      setError(L('The two new passwords do not match.', 'Le due nuove password non coincidono.'));
      return;
    }
    if (next === current) {
      setError(L('The new password must differ from the current one.', 'La nuova password deve essere diversa da quella attuale.'));
      return;
    }
    setIsSaving(true);
    setError(null);
    try {
      await api.changePassword(current, next);
      onChanged();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setIsSaving(false);
    }
  };

  const fields = [
    { id: 'cp-current', label: L('Current password', 'Password attuale'), value: current, set: setCurrent, autoComplete: 'current-password' },
    { id: 'cp-new', label: L(`New password (at least ${MIN_PASSWORD_LENGTH} characters)`, `Nuova password (almeno ${MIN_PASSWORD_LENGTH} caratteri)`), value: next, set: setNext, autoComplete: 'new-password' },
    { id: 'cp-confirm', label: L('Repeat the new password', 'Ripeti la nuova password'), value: confirm, set: setConfirm, autoComplete: 'new-password' },
  ];

  return (
    <main className="min-h-screen w-full flex items-center justify-center p-4 bg-canvas">
      <div className="w-full max-w-sm">
        <img
          src={`/urielscan-logo-${currentTheme}.png`}
          alt="UrielScan"
          className="w-56 h-auto mx-auto mb-6 object-contain select-none"
        />
        <form onSubmit={handleSubmit} className="card-industrial p-6 shadow-2xl space-y-4">
          <div className="flex items-start gap-3 pb-3 border-b border-theme-subtle">
            <ShieldAlert className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
            <div>
              <h1 className="text-sm font-bold text-theme-primary">{L('Choose a new password', 'Scegli una nuova password')}</h1>
              <p className="text-xs text-theme-secondary mt-1 leading-relaxed">
                {L(
                  'This account still uses a default or temporary password. Set your own to unlock the console; every other session of this account will be closed.',
                  'Questo account usa ancora una password predefinita o temporanea. Impostane una tua per sbloccare la console; tutte le altre sessioni di questo account verranno chiuse.'
                )}
              </p>
            </div>
          </div>

          {error && (
            <div role="alert" className="p-2.5 rounded border border-red-500/30 bg-red-950/20 text-red-400 text-xs flex items-center gap-2">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {/* Lets password managers attach the new password to the right account */}
          <input type="text" name="username" value={username} autoComplete="username" readOnly hidden />

          {fields.map((f, i) => (
            <div key={f.id}>
              <label htmlFor={f.id} className="block text-xs font-semibold text-theme-secondary mb-1">{f.label}</label>
              <input
                id={f.id}
                type="password"
                value={f.value}
                onChange={(e) => f.set(e.target.value)}
                autoComplete={f.autoComplete}
                autoFocus={i === 0}
                required
                className="input-industrial w-full px-3 py-2"
              />
            </div>
          ))}

          <div className="flex items-center gap-2 pt-2">
            <button type="button" onClick={onLogout} className="btn-secondary py-2 px-3 text-xs flex items-center gap-1.5">
              <LogOut className="w-3.5 h-3.5" />
              <span>{L('Sign out', 'Esci')}</span>
            </button>
            <button type="submit" disabled={isSaving} className="btn-primary flex-1 py-2 px-3 text-xs flex items-center justify-center gap-2 disabled:opacity-50">
              {isSaving && <Loader2 className="w-4 h-4 animate-spin" />}
              <span>{L('Save and continue', 'Salva e continua')}</span>
            </button>
          </div>
        </form>
      </div>
    </main>
  );
};
