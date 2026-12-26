import React, { useState } from 'react';
import { 
  Clock, 
  Play, 
  Plus, 
  Trash2, 
  Power, 
} from 'lucide-react';
import { Schedule, Organization } from '../types';
import { api } from '../services/api';
import { useToast, ConfirmModal } from './UIFeedback';
import { useI18n } from '../i18n/LanguageContext';
import { usePermissions } from '../utils/permissions';
import { engineLabel, formatDateTime } from '../utils/scan';
import { getProfiles, profileScanConfig } from '../utils/scanProfiles';

const WEEKDAYS: Array<[string, string, string]> = [
  ['MON', 'Monday', 'Lunedì'],
  ['TUE', 'Tuesday', 'Martedì'],
  ['WED', 'Wednesday', 'Mercoledì'],
  ['THU', 'Thursday', 'Giovedì'],
  ['FRI', 'Friday', 'Venerdì'],
  ['SAT', 'Saturday', 'Sabato'],
  ['SUN', 'Sunday', 'Domenica'],
];
// Five fields made of the characters cron allows: the server does the full check
const CRON_PATTERN = /^\s*(?:[\w*,/-]+\s+){4}[\w*,/-]+\s*$/;

interface SchedulerViewProps {
  schedules: Schedule[];
  organizations: Organization[];
  selectedOrgId: string;
  onRefreshSchedules: () => void | Promise<void>;
  onScanLaunched: (scanId: string) => void | Promise<void>;
}

export const SchedulerView: React.FC<SchedulerViewProps> = ({
  schedules,
  organizations,
  selectedOrgId,
  onRefreshSchedules,
  onScanLaunched,
}) => {
  const { lang, locale, L } = useI18n();
  const { showToast } = useToast();
  const { canOperate } = usePermissions();
  // Active Directory audits need credentials that are never stored: not schedulable
  const profiles = getProfiles(L).filter((p) => p.id !== 'internal-ad');
  const [isCreating, setIsCreating] = useState<boolean>(false);
  const initialOrg = organizations.find((o) => o.id === (selectedOrgId !== 'ALL' ? selectedOrgId : organizations[0]?.id)) || organizations[0];
  const [name, setName] = useState<string>(() => (lang === 'it' ? 'Scansione Periodica' : 'Periodic Scan'));
  const [orgId, setOrgId] = useState<string>(initialOrg?.id || '');
  const [targets, setTargets] = useState<string>(initialOrg?.target_scope || '');
  const [profile, setProfile] = useState<string>('full-purple');
  const [frequency, setFrequency] = useState<'hourly' | 'daily' | 'weekly' | 'monthly' | 'cron'>('daily');
  const [timeOfDay, setTimeOfDay] = useState<string>('02:30');
  const [cronExpr, setCronExpr] = useState<string>('0 2 * * *');

  const [minute, setMinute] = useState<string>('0');
  const [dayOfWeek, setDayOfWeek] = useState<string>('MON');
  const [dayOfMonth, setDayOfMonth] = useState<string>('1');
  const [isSaving, setIsSaving] = useState<boolean>(false);
  const [busyId, setBusyId] = useState<string | null>(null);

  const openForm = () => {
    // Start from the client selected now, not from the one at first render
    if (initialOrg) {
      setOrgId(initialOrg.id);
      setTargets(initialOrg.target_scope || '');
    }
    setIsCreating(true);
  };

  const selectedOrg = organizations.find((o) => o.id === orgId) || organizations[0];
  const orgNetworks = (selectedOrg?.target_scope || '')
    .split(/[,;\n]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  // Confirm delete modal state
  const [deleteTargetId, setDeleteTargetId] = useState<string | null>(null);
  const [isDeleting, setIsDeleting] = useState<boolean>(false);

  const filteredSchedules = selectedOrgId === 'ALL'
    ? schedules
    : schedules.filter((s) => s.org_id === selectedOrgId);

  const handleToggleEnable = async (schedule: Schedule) => {
    setBusyId(schedule.id);
    try {
      await api.updateSchedule(schedule.id, { enabled: !schedule.enabled });
      showToast(
        L(
          `Schedule ${!schedule.enabled ? 'enabled' : 'disabled'}.`,
          `Pianificazione ${!schedule.enabled ? 'attivata' : 'disattivata'}.`
        ),
        'info'
      );
      await onRefreshSchedules();
    } catch (err: any) {
      showToast(err.message || L('Error updating schedule.', 'Errore aggiornamento schedulazione.'), 'error');
    } finally {
      setBusyId(null);
    }
  };

  const confirmDeleteSchedule = async () => {
    if (!deleteTargetId) return;
    setIsDeleting(true);
    try {
      await api.deleteSchedule(deleteTargetId);
      showToast(L('Schedule deleted.', 'Schedulazione eliminata.'), 'info');
      setDeleteTargetId(null);
      onRefreshSchedules();
    } catch (err: any) {
      showToast(err.message || L('Error deleting schedule.', 'Errore eliminazione schedulazione.'), 'error');
    } finally {
      setIsDeleting(false);
    }
  };

  const handleRunNow = async (id: string) => {
    setBusyId(id);
    try {
      const res = await api.runScheduleNow(id);
      showToast(
        L(`Scan #${res.scan_id} started from schedule.`, `Scansione #${res.scan_id} avviata dalla schedulazione.`),
        'success',
        L('Scan Launched', 'Scansione Avviata')
      );
      await onScanLaunched(res.scan_id);
    } catch (err: any) {
      showToast(err.message, 'error');
    } finally {
      setBusyId(null);
    }
  };

  const handleCreateSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (frequency === 'cron' && !CRON_PATTERN.test(cronExpr)) {
      showToast(
        L('A cron expression has 5 fields: minute hour day month weekday.', "Un'espressione cron ha 5 campi: minuto ora giorno mese giorno-settimana."),
        'error'
      );
      return;
    }
    const template = profiles.find((p) => p.id === profile) || profiles[0];
    setIsSaving(true);
    try {
      await api.createSchedule({
        org_id: orgId,
        name: name.trim(),
        targets: targets.trim(),
        profile: template.name,
        frequency,
        time_of_day: frequency === 'hourly' ? `00:${minute.padStart(2, '0')}` : timeOfDay,
        day_of_week: frequency === 'weekly' ? dayOfWeek : undefined,
        day_of_month: frequency === 'monthly' ? Number(dayOfMonth) : undefined,
        cron_expr: frequency === 'cron' ? cronExpr.trim() : undefined,
        scan_config: profileScanConfig(template),
        enabled: true,
      });
      setIsCreating(false);
      showToast(L('New schedule saved.', 'Nuova schedulazione salvata.'), 'success');
      await onRefreshSchedules();
    } catch (err: any) {
      showToast(err.message, 'error');
    } finally {
      setIsSaving(false);
    }
  };

  const describeWhen = (s: Schedule): string => {
    const day = WEEKDAYS.find(([code]) => code === String(s.day_of_week || 'MON').toUpperCase());
    const time = s.time_of_day || '02:00';
    switch (s.frequency) {
      case 'hourly':
        return `${L('Hourly, at minute', 'Ogni ora, al minuto')} ${time.split(':')[1] || '00'}`;
      case 'daily':
        return `${L('Daily', 'Giornaliera')} @ ${time}`;
      case 'weekly':
        return `${L('Weekly', 'Settimanale')}, ${day ? L(day[1], day[2]) : s.day_of_week} @ ${time}`;
      case 'monthly':
        return `${L('Monthly, day', 'Mensile, giorno')} ${s.day_of_month || 1} @ ${time}`;
      default:
        return `Cron ${s.cron_expr || ''}`;
    }
  };

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="card-industrial p-4 flex flex-col md:flex-row md:items-center justify-between gap-2">
        <div>
          <div className="flex items-center space-x-2 text-[11px] uppercase font-bold tracking-wider text-theme-accent">
            <Clock className="w-3.5 h-3.5" />
            <span>{L('Automation & Background Scheduler', 'Automazione & Scheduler Background')}</span>
          </div>
          <h1 className="text-base font-bold text-theme-primary mt-0.5 tracking-tight">
            {L('Scheduled Periodic Scans', 'Pianificazione Scansioni Periodiche')}
          </h1>
          <p className="text-xs text-theme-secondary mt-0.5">
            {L(
              'Scheduled execution with cron and hourly intervals for continuous security posture monitoring.',
              'Esecuzione programmata con cron e intervalli orari per monitoraggio continuo della postura di sicurezza.'
            )}
          </p>
        </div>

        {canOperate && <button
          type="button"
          disabled={organizations.length === 0}
          title={organizations.length === 0 ? L('Create an organization first.', "Crea prima un'organizzazione.") : undefined}
          onClick={() => (isCreating ? setIsCreating(false) : openForm())}
          className="disabled:opacity-50 btn-primary flex items-center space-x-1.5 px-3.5 py-1.5 text-xs font-semibold self-start md:self-auto"
        >
          <Plus className="w-3.5 h-3.5" />
          <span>{isCreating ? L('Cancel', 'Annulla') : L('New Schedule', 'Nuova Pianificazione')}</span>
        </button>}
      </div>

      {/* Creation form */}
      {isCreating && canOperate && (
        <form onSubmit={handleCreateSchedule} className="card-industrial p-4 space-y-3">
          <h2 className="text-xs font-bold text-theme-primary flex items-center space-x-2">
            <Plus className="w-3.5 h-3.5 text-theme-accent" />
            <span>{L('New Scheduling Rule', 'Nuova Regola di Schedulazione')}</span>
          </h2>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div>
              <label htmlFor="sched-org" className="block text-xs font-medium text-theme-secondary mb-1">
                {L('Organization', 'Organizzazione')}
              </label>
              <select
                id="sched-org"
                value={orgId}
                onChange={(e) => {
                  setOrgId(e.target.value);
                  const nextOrg = organizations.find((o) => o.id === e.target.value);
                  setTargets(nextOrg?.target_scope || '');
                }}
                className="input-industrial w-full px-2.5 py-1.5 text-xs"
              >
                {organizations.map((org) => (
                  <option key={org.id} value={org.id} className="bg-panel text-theme-primary">
                    {org.name}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="sched-name" className="block text-xs font-medium text-theme-secondary mb-1">
                {L('Schedule Name', 'Nome Pianificazione')}
              </label>
              <input
                id="sched-name"
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="input-industrial w-full px-2.5 py-1.5 text-xs"
                required
              />
            </div>

            <div>
              <label htmlFor="sched-targets" className="block text-xs font-medium text-theme-secondary mb-1">
                {L(`Registered Network (${selectedOrg?.name || 'Company'}) / Target Scope`, `Rete Registrata (${selectedOrg?.name || 'Azienda'}) / Target Scope`)}
              </label>
              <div className="flex flex-col space-y-1.5">
                {orgNetworks.length > 0 && (
                  <select
                    aria-label={L('Registered networks', 'Reti registrate')}
                    value={orgNetworks.includes(targets.trim()) ? targets.trim() : '__custom__'}
                    onChange={(e) => {
                      if (e.target.value !== '__custom__') setTargets(e.target.value);
                    }}
                    className="input-industrial w-full px-2.5 py-1 text-xs font-mono"
                  >
                    {orgNetworks.map((net) => (
                      <option key={net} value={net} className="bg-panel text-theme-primary">
                        {L('Registered Network', 'Rete Registrata')}: {net}
                      </option>
                    ))}
                    <option value="__custom__" className="bg-panel text-theme-accent">
                      {L('Manual input...', 'Inserimento manuale...')}
                    </option>
                  </select>
                )}
                <input
                id="sched-targets"
                  type="text"
                  value={targets}
                  onChange={(e) => setTargets(e.target.value)}
                  placeholder={L('e.g. 192.168.1.0/24 or manual IP', 'es. 192.168.1.0/24 o IP manuale')}
                  className="input-industrial w-full px-2.5 py-1.5 text-xs font-mono"
                  required
                />
              </div>
            </div>

            <div>
              <label htmlFor="sched-freq" className="block text-xs font-medium text-theme-secondary mb-1">
                {L('Frequency', 'Frequenza')}
              </label>
              <select
                id="sched-freq"
                value={frequency}
                onChange={(e) => setFrequency(e.target.value as any)}
                className="input-industrial w-full px-2.5 py-1.5 text-xs"
              >
                <option value="hourly" className="bg-panel text-theme-primary">{L('Hourly', 'Ogni Ora')}</option>
                <option value="daily" className="bg-panel text-theme-primary">{L('Daily', 'Giornaliera')}</option>
                <option value="weekly" className="bg-panel text-theme-primary">{L('Weekly', 'Settimanale')}</option>
                <option value="monthly" className="bg-panel text-theme-primary">{L('Monthly', 'Mensile')}</option>
                <option value="cron" className="bg-panel text-theme-primary">{L('Cron Expression', 'Espressione Cron')}</option>
              </select>
            </div>

            {frequency === 'weekly' && (
              <div>
                <label htmlFor="sched-dow" className="block text-xs font-medium text-theme-secondary mb-1">
                  {L('Day of the Week', 'Giorno della Settimana')}
                </label>
                <select
                  id="sched-dow"
                  value={dayOfWeek}
                  onChange={(e) => setDayOfWeek(e.target.value)}
                  className="input-industrial w-full px-2.5 py-1.5 text-xs"
                >
                  {WEEKDAYS.map(([code, en, it]) => (
                    <option key={code} value={code} className="bg-panel text-theme-primary">{L(en, it)}</option>
                  ))}
                </select>
              </div>
            )}

            {frequency === 'monthly' && (
              <div>
                <label htmlFor="sched-dom" className="block text-xs font-medium text-theme-secondary mb-1">
                  {L('Day of the Month (1-28)', 'Giorno del Mese (1-28)')}
                </label>
                <input
                  id="sched-dom"
                  type="number"
                  min={1}
                  max={28}
                  required
                  value={dayOfMonth}
                  onChange={(e) => setDayOfMonth(e.target.value)}
                  className="input-industrial w-full px-2.5 py-1.5 text-xs"
                />
              </div>
            )}

            {frequency === 'hourly' && (
              <div>
                <label htmlFor="sched-minute" className="block text-xs font-medium text-theme-secondary mb-1">
                  {L('Minute of the Hour (0-59)', "Minuto dell'Ora (0-59)")}
                </label>
                <input
                  id="sched-minute"
                  type="number"
                  min={0}
                  max={59}
                  required
                  value={minute}
                  onChange={(e) => setMinute(e.target.value)}
                  className="input-industrial w-full px-2.5 py-1.5 text-xs"
                />
              </div>
            )}

            {frequency !== 'cron' && frequency !== 'hourly' && (
              <div>
                <label htmlFor="sched-time" className="block text-xs font-medium text-theme-secondary mb-1">
                  {L('Execution Time (server time zone)', 'Orario Esecuzione (fuso orario del server)')}
                </label>
                <input
                  id="sched-time"
                  type="time"
                  required
                  value={timeOfDay}
                  onChange={(e) => setTimeOfDay(e.target.value)}
                  className="input-industrial w-full px-2.5 py-1.5 text-xs"
                />
              </div>
            )}

            {frequency === 'cron' && (
              <div>
                <label htmlFor="sched-cron" className="block text-xs font-medium text-theme-secondary mb-1">
                  {L('Cron: minute hour day month weekday (server time zone)', 'Cron: minuto ora giorno mese giorno-settimana (fuso del server)')}
                </label>
                <input
                id="sched-cron"
                  type="text"
                  value={cronExpr}
                  onChange={(e) => setCronExpr(e.target.value)}
                  placeholder="0 2 * * *"
                  className="input-industrial w-full px-2.5 py-1.5 text-xs font-mono"
                />
              </div>
            )}

            <div>
              <label htmlFor="sched-profile" className="block text-xs font-medium text-theme-secondary mb-1">
                {L('Scan Profile', 'Profilo di Scansione')}
              </label>
              <select
                id="sched-profile"
                value={profile}
                onChange={(e) => setProfile(e.target.value)}
                className="input-industrial w-full px-2.5 py-1.5 text-xs"
              >
                {profiles.map((p) => (
                  <option key={p.id} value={p.id} className="bg-panel text-theme-primary">{p.name}</option>
                ))}
              </select>
              <p className="text-[11px] text-theme-muted mt-1">
                {L('Engines', 'Motori')}: {(profiles.find((p) => p.id === profile)?.engines || []).map(engineLabel).join(', ')}.{' '}
                {L('In scheduled scans Native Web sends no injection payloads and ZAP runs in baseline mode.', 'Nelle scansioni pianificate Native Web non invia payload di injection e ZAP lavora in modalità baseline.')}
              </p>
            </div>
          </div>

          <div className="flex justify-end gap-2 pt-2 border-t border-theme-subtle">
            <button
              type="button"
              onClick={() => setIsCreating(false)}
              className="btn-secondary px-3 py-1.5 text-xs font-medium"
            >
              {L('Cancel', 'Annulla')}
            </button>
            <button
              type="submit"
              disabled={isSaving}
              className="disabled:opacity-50 btn-primary px-3.5 py-1.5 text-xs font-semibold"
            >
              {isSaving ? L('Saving...', 'Salvataggio...') : L('Save Rule', 'Salva Regola')}
            </button>
          </div>
        </form>
      )}

      {/* Schedules List */}
      <div className="space-y-2.5">
        {filteredSchedules.length === 0 ? (
          <div className="card-industrial p-8 text-center text-theme-muted">
            <Clock className="w-8 h-8 mx-auto mb-2 opacity-50" />
            <div className="text-xs font-semibold text-theme-secondary">
              {L('No active schedules', 'Nessuna schedulazione attiva')}
            </div>
            <p className="text-[11px] text-theme-muted mt-0.5">
              {L(
                'Configure an automatic periodic scan to start continuous monitoring.',
                'Configura una scansione periodica automatica per iniziare il monitoraggio continuo.'
              )}
            </p>
          </div>
        ) : (
          filteredSchedules.map((sched) => {
            const org = organizations.find((o) => o.id === sched.org_id);
            return (
              <div
                key={sched.id}
                className="card-industrial p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-bold text-xs text-theme-primary">{sched.name}</span>
                    <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded border ${sched.enabled ? 'bg-emerald-950/30 border-emerald-600 text-emerald-400' : 'bg-subtle border-theme text-theme-muted'}`}>
                      {sched.enabled ? L('ACTIVE', 'ATTIVA') : L('PAUSED', 'SOSPESA')}
                    </span>
                    <span className="text-[10px] font-mono text-theme-muted">{describeWhen(sched)}</span>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 text-[11px] text-theme-secondary font-mono">
                    <span className="text-theme-accent font-semibold">{org?.name || 'MSP'}</span>
                    <span>•</span>
                    <span className="truncate max-w-xs">{sched.targets}</span>
                    <span>•</span>
                    <span>
                      {L('Next:', 'Prossima:')}{' '}
                      {!sched.enabled ? L('paused', 'sospesa') : formatDateTime(sched.next_run, locale, L('not planned: check the rule', 'non pianificata: verifica la regola'))}
                    </span>
                    {sched.last_run && (
                      <>
                        <span>•</span>
                        <span>{L('Last:', 'Ultima:')} {formatDateTime(sched.last_run, locale, '—')}</span>
                      </>
                    )}
                  </div>
                </div>

                {canOperate && <div className="flex items-center space-x-1.5 self-end sm:self-center">
                  <button
                    type="button"
                    disabled={busyId === sched.id}
                    onClick={() => handleRunNow(sched.id)}
                    className="btn-secondary px-2.5 py-1 text-xs font-semibold flex items-center space-x-1"
                    title={L('Run scan now', 'Esegui scansione adesso')}
                  >
                    <Play className="w-3 h-3 fill-current text-theme-accent" />
                    <span>{L('Run Now', 'Esegui Ora')}</span>
                  </button>

                  <button
                    type="button"
                    disabled={busyId === sched.id}
                    onClick={() => handleToggleEnable(sched)}
                    aria-label={sched.enabled ? L('Disable', 'Disattiva') : L('Enable', 'Attiva')}
                    className={`btn-secondary p-1.5 ${sched.enabled ? 'text-emerald-400' : 'text-theme-muted'}`}
                    title={sched.enabled ? L('Disable', 'Disattiva') : L('Enable', 'Attiva')}
                  >
                    <Power className="w-3.5 h-3.5" />
                  </button>

                  <button
                    type="button"
                    disabled={busyId === sched.id}
                    onClick={() => setDeleteTargetId(sched.id)}
                    aria-label={L('Delete schedule', 'Elimina pianificazione')}
                    className="btn-secondary p-1.5 text-theme-muted hover:text-red-400"
                    title={L('Delete schedule', 'Elimina pianificazione')}
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>}
              </div>
            );
          })
        )}
      </div>

      {/* Delete Confirmation Modal */}
      <ConfirmModal
        isOpen={deleteTargetId !== null}
        title={L('Delete Schedule', 'Elimina Pianificazione')}
        description={L('Are you sure you want to remove this periodic scan rule? The scheduled automation will be stopped.', "Sei sicuro di voler rimuovere questa regola di scansione periodica? L'automazione pianificata verrà interrotta.")}
        confirmText={L('Delete Schedule', 'Elimina Schedulazione')}
        isDestructive={true}
        isLoading={isDeleting}
        onCancel={() => setDeleteTargetId(null)}
        onConfirm={confirmDeleteSchedule}
      />
    </div>
  );
};
