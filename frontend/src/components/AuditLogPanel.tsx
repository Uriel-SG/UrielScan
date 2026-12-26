import React, { useEffect, useState } from 'react';
import { RefreshCw, ScrollText } from 'lucide-react';
import type { AuditLogEntry } from '../types';
import { api } from '../services/api';
import { useI18n } from '../i18n/LanguageContext';
import { formatDateTime } from '../utils/scan';

const LIMIT = 200;

/** Who did what, newest first. Admin only. `refreshKey` changes when something worth logging happened. */
export const AuditLogPanel: React.FC<{ refreshKey?: number }> = ({ refreshKey = 0 }) => {
  const { locale, L } = useI18n();
  const [entries, setEntries] = useState<AuditLogEntry[]>([]);
  const [filter, setFilter] = useState('');
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setIsLoading(true);
    try {
      setEntries(await api.getAuditLog(LIMIT));
      setError(null);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [refreshKey]);

  const needle = filter.trim().toLowerCase();
  const shown = needle
    ? entries.filter((e) => [e.username, e.client_ip, e.action, e.detail, e.status].some((v) => String(v ?? '').toLowerCase().includes(needle)))
    : entries;

  return (
    <section className="card-industrial p-4 space-y-3" aria-labelledby="audit-title">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="audit-title" className="text-xs font-bold uppercase tracking-wider text-theme-secondary flex items-center space-x-2">
          <ScrollText className="w-3.5 h-3.5 text-theme-accent" />
          <span>{L(`Audit Log (last ${LIMIT})`, `Registro Attività (ultime ${LIMIT})`)}</span>
        </h2>
        <div className="flex items-center gap-2 w-full sm:w-auto">
          <input
            type="search"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            aria-label={L('Filter the audit log', 'Filtra il registro attività')}
            placeholder={L('User, address, action...', 'Utente, indirizzo, azione...')}
            className="input-industrial flex-1 sm:w-56 px-2.5 py-1 text-xs"
          />
          <button type="button" onClick={load} disabled={isLoading} className="btn-secondary p-1.5" title={L('Refresh', 'Aggiorna')} aria-label={L('Refresh', 'Aggiorna')}>
            <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {error && <p role="alert" className="text-xs text-red-400">{error}</p>}
      {!error && !isLoading && shown.length === 0 && (
        <p className="text-xs text-theme-muted">{L('No entries.', 'Nessuna voce.')}</p>
      )}

      {shown.length > 0 && (
        <div className="overflow-auto max-h-96 border border-theme rounded" tabIndex={0} aria-label={L('Audit log', 'Registro attività')}>
          <table className="w-full text-left border-collapse table-industrial text-xs">
            <thead>
              <tr>
                <th className="p-2">{L('When', 'Quando')}</th>
                <th className="p-2">{L('User', 'Utente')}</th>
                <th className="p-2">{L('Address', 'Indirizzo')}</th>
                <th className="p-2">{L('Action', 'Azione')}</th>
                <th className="p-2">{L('Result', 'Esito')}</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((e) => {
                const failed = Number(e.status) >= 400;
                return (
                  <tr key={e.id}>
                    <td className="p-2 whitespace-nowrap font-mono text-[11px] text-theme-secondary">{formatDateTime(e.created_at, locale, '—')}</td>
                    <td className="p-2 font-semibold text-theme-primary break-all">{e.username || '—'}</td>
                    <td className="p-2 font-mono text-[11px] text-theme-secondary whitespace-nowrap">{e.client_ip || '—'}</td>
                    <td className="p-2 text-theme-primary">
                      <div className="font-mono text-[11px] break-all">{e.action}</div>
                      {e.detail && <div className="text-[11px] text-theme-muted break-words">{e.detail}</div>}
                    </td>
                    <td className={`p-2 font-mono text-[11px] ${failed ? 'text-red-400' : 'text-theme-secondary'}`}>{e.status ?? '—'}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
};
