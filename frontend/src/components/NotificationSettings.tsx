import React, { useEffect, useState } from 'react';
import { AlertCircle, Bell, CheckCircle2, Loader2, Trash2 } from 'lucide-react';
import type { NotifyMinSeverity, ScannerProfile } from '../types';
import { api } from '../services/api';
import { useI18n } from '../i18n/LanguageContext';
import { ConfirmModal, useToast } from './UIFeedback';

interface NotificationSettingsProps {
  /** null while the settings are not loaded: nothing can be saved over them */
  profile: ScannerProfile | null;
  onSaved: () => void | Promise<void>;
}

/** Message sent at the end of each scan. The address is a secret: the server never sends it back. */
export const NotificationSettings: React.FC<NotificationSettingsProps> = ({ profile, onSaved }) => {
  const { L } = useI18n();
  const { showToast } = useToast();
  const [url, setUrl] = useState('');
  const [minSeverity, setMinSeverity] = useState<NotifyMinSeverity>('high');
  const [busy, setBusy] = useState<'save' | 'test' | 'clear' | null>(null);
  const [testResult, setTestResult] = useState<{ success: boolean; message: string } | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const configured = Boolean(profile?.notify_webhook_configured);

  useEffect(() => {
    if (profile?.notify_min_severity) setMinSeverity(profile.notify_min_severity);
  }, [profile?.notify_min_severity]);

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy('save');
    try {
      await api.updateScannerProfile({ notify_webhook_url: url.trim(), notify_min_severity: minSeverity });
      setUrl('');
      setTestResult(null);
      showToast(L('Notification settings saved.', 'Impostazioni di notifica salvate.'), 'success');
      await onSaved();
    } catch (err: any) {
      showToast(err.message, 'error');
    } finally {
      setBusy(null);
    }
  };

  const test = async () => {
    setBusy('test');
    setTestResult(null);
    try {
      const res = await api.testWebhook(url.trim() || undefined);
      setTestResult({
        success: res.success,
        message: res.success ? L('Test message delivered.', 'Messaggio di prova consegnato.') : res.message || L('Delivery failed.', 'Consegna fallita.'),
      });
    } catch (err: any) {
      setTestResult({ success: false, message: err.message });
    } finally {
      setBusy(null);
    }
  };

  const clear = async () => {
    setBusy('clear');
    try {
      await api.updateScannerProfile({ clear_notify_webhook: true });
      setConfirmClear(false);
      setTestResult(null);
      showToast(L('Webhook removed: no more notifications.', 'Webhook rimosso: nessuna altra notifica.'), 'info');
      await onSaved();
    } catch (err: any) {
      showToast(err.message, 'error');
    } finally {
      setBusy(null);
    }
  };

  return (
    <form onSubmit={save} className="card-industrial p-4 space-y-4 max-w-2xl">
      <div>
        <h2 className="text-xs font-bold uppercase tracking-wider text-theme-secondary flex items-center space-x-2">
          <Bell className="w-3.5 h-3.5 text-theme-accent" />
          <span>{L('End-of-Scan Notification', 'Notifica di Fine Scansione')}</span>
        </h2>
        <p className="text-xs text-theme-muted mt-0.5">
          {L(
            'Sends a message to a webhook (Slack, Discord, Teams or your own endpoint) when a scan ends or fails.',
            'Invia un messaggio a un webhook (Slack, Discord, Teams o un tuo endpoint) quando una scansione termina o fallisce.'
          )}
        </p>
      </div>

      <div>
        <div className="flex flex-wrap items-center justify-between gap-2 mb-1">
          <label htmlFor="notify-url" className="text-xs font-medium text-theme-secondary">{L('Webhook address (https)', 'Indirizzo del webhook (https)')}</label>
          <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded border ${configured ? 'bg-emerald-950/30 border-emerald-600 text-emerald-400' : 'bg-subtle border-theme text-theme-muted'}`}>
            {!profile ? '…' : configured ? L('CONFIGURED', 'CONFIGURATO') : L('NOT CONFIGURED', 'NON CONFIGURATO')}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input
            id="notify-url"
            type="password"
            autoComplete="off"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder={configured ? L('Leave blank to keep the saved one', 'Lascia vuoto per mantenere quello salvato') : 'https://...'}
            className="input-industrial flex-1 min-w-[12rem] px-2.5 py-1.5 text-xs font-mono"
          />
          {configured && (
            <button type="button" disabled={busy !== null} onClick={() => setConfirmClear(true)} className="btn-secondary px-2.5 py-1.5 text-xs text-red-400 flex items-center space-x-1">
              <Trash2 className="w-3.5 h-3.5" />
              <span>{L('Remove', 'Rimuovi')}</span>
            </button>
          )}
        </div>
      </div>

      <div>
        <label htmlFor="notify-severity" className="block text-xs font-medium text-theme-secondary mb-1">{L('Notify', 'Notifica')}</label>
        <select
          id="notify-severity"
          value={minSeverity}
          onChange={(e) => setMinSeverity(e.target.value as NotifyMinSeverity)}
          className="input-industrial w-full px-2.5 py-1.5 text-xs"
        >
          <option value="always" className="bg-panel text-theme-primary">{L('Every scan that ends', 'Ogni scansione che termina')}</option>
          <option value="critical" className="bg-panel text-theme-primary">{L('Only with critical findings', 'Solo con finding critici')}</option>
          <option value="high" className="bg-panel text-theme-primary">{L('With high findings or worse', 'Con finding alti o peggiori')}</option>
          <option value="medium" className="bg-panel text-theme-primary">{L('With medium findings or worse', 'Con finding medi o peggiori')}</option>
          <option value="low" className="bg-panel text-theme-primary">{L('With low findings or worse', 'Con finding bassi o peggiori')}</option>
        </select>
      </div>

      {testResult && (
        <div
          role="status"
          className={`p-2.5 rounded border text-xs flex items-center gap-2 break-words ${testResult.success ? 'bg-emerald-950/20 border-emerald-500/40 text-emerald-400' : 'bg-red-950/20 border-red-500/40 text-red-400'}`}
        >
          {testResult.success ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <AlertCircle className="w-4 h-4 shrink-0" />}
          <span className="min-w-0 break-words">{testResult.message}</span>
        </div>
      )}

      <div className="flex flex-wrap justify-between items-center gap-2 pt-2 border-t border-theme-subtle">
        <button
          type="button"
          onClick={test}
          disabled={busy !== null || (!configured && !url.trim())}
          className="btn-secondary px-3 py-1.5 text-xs font-medium flex items-center space-x-1.5 disabled:opacity-50"
        >
          {busy === 'test' && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
          <span>{L('Send Test', 'Invia Prova')}</span>
        </button>
        <button type="submit" disabled={busy !== null || !profile} className="btn-primary px-4 py-1.5 text-xs font-semibold disabled:opacity-50">
          {busy === 'save' ? L('Saving...', 'Salvataggio...') : L('Save', 'Salva')}
        </button>
      </div>

      <ConfirmModal
        isOpen={confirmClear}
        title={L('Remove Webhook', 'Rimuovi Webhook')}
        description={L('The saved address is deleted and no more notifications are sent.', "L'indirizzo salvato viene eliminato e non verranno più inviate notifiche.")}
        confirmText={L('Remove', 'Rimuovi')}
        isLoading={busy === 'clear'}
        onCancel={() => setConfirmClear(false)}
        onConfirm={clear}
      />
    </form>
  );
};
