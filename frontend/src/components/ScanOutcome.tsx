import React, { useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, ChevronDown, GitCompareArrows, Loader2, MinusCircle, PlusCircle, XCircle } from 'lucide-react';
import { Finding, Scan, ScanDiff } from '../types';
import { api } from '../services/api';
import { useI18n } from '../i18n/LanguageContext';
import { clickable } from '../utils/ui';
import {
  engineLabel,
  engineOutcomeClass,
  engineOutcomeLabel,
  formatDateTime,
  isActiveScan,
  scanStatusClass,
  scanStatusLabel,
} from '../utils/scan';

export const ScanStatusPill: React.FC<{ scan: Pick<Scan, 'status' | 'incomplete'>; className?: string }> = ({ scan, className = '' }) => {
  const { L } = useI18n();
  return (
    <span className={`text-[10px] font-mono font-bold px-1.5 py-0.5 rounded border shrink-0 whitespace-nowrap ${scanStatusClass(scan)} ${className}`}>
      {scanStatusLabel(scan.status, L)}
      {scan.status === 'completed' && scan.incomplete ? ` · ${L('INCOMPLETE', 'INCOMPLETA')}` : ''}
    </span>
  );
};

/** Says what each requested engine really did, so an empty result is never mistaken for a clean one. */
export const EngineOutcomePanel: React.FC<{ scan: Scan }> = ({ scan }) => {
  const { L } = useI18n();
  const engines = Object.entries(scan.engine_status || {});
  const problems = engines.filter(([, o]) => o.status !== 'ok');
  const entries = [...engines, ...Object.entries(scan.module_problems || {})];
  const ended = !isActiveScan(scan);
  const hasProblem = ended && (scan.status === 'failed' || scan.status === 'stopped' || scan.incomplete || problems.length > 0);
  const [isOpen, setIsOpen] = useState<boolean>(hasProblem);

  useEffect(() => {
    setIsOpen(hasProblem);
  }, [scan.id, hasProblem]);

  if (!ended || (!hasProblem && entries.length === 0)) return null;

  const title =
    scan.status === 'failed'
      ? L('Scan failed: no requested engine produced a result.', 'Scansione fallita: nessun motore richiesto ha prodotto risultati.')
      : scan.status === 'stopped'
      ? L('Scan stopped before the end: the results below are partial.', 'Scansione interrotta prima della fine: i risultati qui sotto sono parziali.')
      : hasProblem
      ? L('Incomplete scan: some engines did not finish. Missing findings do not mean the target is safe.', "Scansione incompleta: alcuni motori non hanno terminato. L'assenza di finding non significa che il target sia sicuro.")
      : L(`All ${engines.length} requested engines finished.`, `Tutti i ${engines.length} motori richiesti hanno terminato.`);

  const tone = scan.status === 'failed'
    ? 'border-red-500/40 bg-red-950/20'
    : hasProblem
    ? 'border-amber-500/40 bg-amber-950/20'
    : 'border-theme bg-panel';

  return (
    <section className={`rounded border ${tone}`} role={hasProblem ? 'alert' : undefined}>
      <button
        type="button"
        onClick={() => setIsOpen((v) => !v)}
        aria-expanded={isOpen}
        disabled={entries.length === 0}
        className="w-full p-3 flex items-start gap-2 text-left text-xs"
      >
        {scan.status === 'failed' ? (
          <XCircle className="w-4 h-4 text-red-400 shrink-0" />
        ) : hasProblem ? (
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
        ) : (
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
        )}
        <span className="flex-1 min-w-0">
          <span className="font-semibold text-theme-primary">{title}</span>
          {hasProblem && scan.current_task && (
            <span className="block text-theme-secondary mt-0.5 break-words">{scan.current_task}</span>
          )}
        </span>
        {entries.length > 0 && <ChevronDown className={`w-4 h-4 text-theme-muted shrink-0 transition-transform ${isOpen ? 'rotate-180' : ''}`} />}
      </button>
      {isOpen && entries.length > 0 && (
        <ul className="border-t border-theme-subtle divide-y divide-theme-subtle text-xs">
          {entries.map(([id, outcome]) => (
            <li key={id} className="px-3 py-2 flex flex-wrap items-center gap-x-3 gap-y-1">
              <span className="font-semibold text-theme-primary w-36">{engineLabel(id)}</span>
              <span className={`text-[10px] font-mono font-bold px-1.5 py-0.5 rounded border ${engineOutcomeClass(outcome.status)}`}>
                {engineOutcomeLabel(outcome.status, L)}
              </span>
              {typeof outcome.findings === 'number' && outcome.status !== 'skipped' && (
                <span className="font-mono text-[11px] text-theme-muted">{outcome.findings} {outcome.findings === 1 ? 'finding' : L('findings', 'finding')}</span>
              )}
              {outcome.reason && <span className="text-theme-secondary basis-full sm:basis-auto sm:flex-1 min-w-0 break-words">{outcome.reason}</span>}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
};

interface ScanChangesProps {
  scan: Scan;
  scans: Scan[];
  severityBadge: (severity: Finding['severity']) => string;
  onInspect: (finding: Finding) => void;
}

/** What changed since an earlier scan of the same targets. */
export const ScanChanges: React.FC<ScanChangesProps> = ({ scan, scans, severityBadge, onInspect }) => {
  const { L, locale } = useI18n();
  const [baseId, setBaseId] = useState<string>('');
  const [diff, setDiff] = useState<ScanDiff | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const isActive = isActiveScan(scan);

  useEffect(() => {
    setBaseId('');
  }, [scan.id]);

  useEffect(() => {
    if (isActive) return;
    let cancelled = false;
    setIsLoading(true);
    setError(null);
    setDiff(null);
    api.getScanDiff(scan.id, baseId || undefined)
      .then((d) => !cancelled && setDiff(d))
      .catch((e) => !cancelled && setError(e.message))
      .finally(() => !cancelled && setIsLoading(false));
    return () => {
      cancelled = true;
    };
  }, [scan.id, baseId, isActive]);

  if (isActive) {
    return (
      <div className="card-industrial p-8 text-center text-xs text-theme-muted">
        {L('The comparison is available when the scan ends.', 'Il confronto è disponibile al termine della scansione.')}
      </div>
    );
  }

  const candidates = scans.filter((s) => s.id !== scan.id && s.org_id === scan.org_id && s.status === 'completed' && s.targets.trim() === scan.targets.trim());
  const baseScan = scans.find((s) => s.id === diff?.base_scan_id);
  const groups = diff
    ? [
        { key: 'new', label: L('New', 'Nuovi'), items: diff.new, icon: <PlusCircle className="w-4 h-4 text-red-400" />, hint: L('Not present in the earlier scan', 'Non presenti nella scansione precedente') },
        { key: 'resolved', label: L('No longer detected', 'Non più rilevati'), items: diff.resolved, icon: <CheckCircle2 className="w-4 h-4 text-emerald-400" />, hint: L('Present before, not found now', 'Presenti prima, non trovati ora') },
        { key: 'persisting', label: L('Still present', 'Ancora presenti'), items: diff.persisting, icon: <MinusCircle className="w-4 h-4 text-amber-400" />, hint: L('Found in both scans', 'Trovati in entrambe le scansioni') },
      ]
    : [];

  return (
    <div className="space-y-3">
      <div className="card-industrial p-3 flex flex-wrap items-center gap-2 text-xs">
        <GitCompareArrows className="w-4 h-4 text-theme-accent" />
        <label htmlFor="diff-base" className="font-semibold text-theme-secondary">{L('Compare with', 'Confronta con')}</label>
        <select id="diff-base" value={baseId} onChange={(e) => setBaseId(e.target.value)} className="input-industrial px-2 py-1 max-w-full">
          <option value="">{L('Previous completed scan (automatic)', 'Scansione completata precedente (automatico)')}</option>
          {candidates.map((s) => (
            <option key={s.id} value={s.id}>#{s.id} {s.name} — {formatDateTime(s.started_at, locale, L('N/A', 'N/D'))}</option>
          ))}
        </select>
        {diff?.base_scan_id && !baseId && (
          <span className="text-theme-muted font-mono text-[11px]">
            #{diff.base_scan_id} {diff.base_scan_name} — {formatDateTime(diff.base_scan_date, locale, L('N/A', 'N/D'))}
          </span>
        )}
      </div>

      {isLoading && (
        <div className="card-industrial p-8 text-center text-xs text-theme-muted" role="status">
          <Loader2 className="w-5 h-5 animate-spin mx-auto mb-2" />
          {L('Comparing scans...', 'Confronto delle scansioni...')}
        </div>
      )}
      {error && <div role="alert" className="card-industrial p-4 text-xs text-red-400">{error}</div>}

      {diff && !diff.base_scan_id && (
        <div className="card-industrial p-8 text-center text-xs text-theme-muted">
          {L('No earlier completed scan with the same targets: nothing to compare yet.', 'Nessuna scansione completata precedente con gli stessi target: ancora nulla da confrontare.')}
        </div>
      )}

      {diff?.base_scan_id && (scan.status !== 'completed' || scan.incomplete || baseScan?.incomplete) && (
        <div className="p-3 rounded border border-amber-500/40 bg-amber-950/20 text-xs text-amber-400 flex items-start gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>
            {L(
              'One of the two scans is incomplete. A finding listed as new or no longer detected may only depend on an engine that did not finish.',
              'Una delle due scansioni è incompleta. Un finding indicato come nuovo o non più rilevato può dipendere solo da un motore che non ha terminato.'
            )}
          </span>
        </div>
      )}

      {diff?.base_scan_id &&
        groups.map((g) => (
          <section key={g.key} className="card-industrial overflow-hidden">
            <h2 className="p-3 flex flex-wrap items-center gap-2 text-xs font-bold text-theme-primary bg-subtle border-b border-theme">
              {g.icon}
              <span>{g.label} ({g.items.length})</span>
              <span className="font-normal text-theme-muted">{g.hint}</span>
            </h2>
            {g.items.length === 0 ? (
              <p className="p-3 text-xs text-theme-muted">{L('None.', 'Nessuno.')}</p>
            ) : (
              <ul className="divide-y divide-theme-subtle text-xs max-h-96 overflow-y-auto">
                {g.items.map((f) => (
                  <li
                    key={f.id}
                    {...clickable(() => onInspect(f))}
                    role="button"
                    className="px-3 py-2 flex flex-wrap items-center gap-x-3 gap-y-1 cursor-pointer hover:bg-subtle"
                  >
                    <span className={`px-1.5 py-0.5 text-[10px] font-bold rounded border uppercase ${severityBadge(f.severity)}`}>{f.severity}</span>
                    <span className="font-semibold text-theme-primary flex-1 min-w-[180px] break-words">{f.title}</span>
                    <span className="font-mono text-[11px] text-theme-secondary break-all">{f.host}{f.port ? `:${f.port}` : ''}</span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        ))}
    </div>
  );
};
