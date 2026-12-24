import React, { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { AlertTriangle, Loader2, RefreshCw } from 'lucide-react';
import { Navbar, PortalTheme } from './components/Navbar';
import { Sidebar, ViewType } from './components/Sidebar';
import { CommandCenter } from './components/CommandCenter';
import { NewScanStudio } from './components/NewScanStudio';
import { CloudSecurityView } from './components/CloudSecurityView';
import { ScansExplorer, type ExplorerTab } from './components/ScansExplorer';
import { AIPurpleHub } from './components/AIPurpleHub';
import { ReportCenter } from './components/ReportCenter';
import { SchedulerView } from './components/SchedulerView';
import { SettingsAndOrgs } from './components/SettingsAndOrgs';
import { LoginView } from './components/LoginView';
import { ChangePasswordView } from './components/ChangePasswordView';
import { ToastProvider, useToast } from './components/UIFeedback';
import { useI18n } from './i18n/LanguageContext';
import { PermissionsContext, permissionsFor } from './utils/permissions';
import { isActiveScan } from './utils/scan';

import { 
  Organization, 
  ScannerProfile, 
  EngineStatus, 
  Scan, 
  Finding, 
  NSEScript, 
  Schedule,
  AuthUser,
  ResponderSessionStatus,
} from './types';
import { api, ApiError, AUTH_EXPIRED_EVENT, PASSWORD_CHANGE_EVENT, RESPONDER_CHANGED_EVENT } from './services/api';

const SCAN_POLL_MS = 2000;
const SCAN_POLL_ERROR_MS = 8000;
const LIST_REFRESH_MS = 30000;
const RESPONDER_POLL_MS = 10000;

const THEMES: PortalTheme[] = ['uriel-ops', 'foundry-dark', 'swiss-light', 'phosphor-ops'];

// Shown as "not detected" by the views until the backend has answered.
const NO_ENGINES: EngineStatus = {
  nmap: { available: false, scripts_count: 0 },
  nuclei: { available: false },
  native: { available: true },
  ai: { configured: false, provider: '', model: '' },
};

const EMPTY_PROFILE: ScannerProfile = {
  company_name: '',
  contact_email: '',
  website: '',
  report_footer: '',
  ai_provider: 'gemini',
  ai_model: '',
};

const FullScreenMessage: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <div className="min-h-screen w-full flex items-center justify-center bg-canvas p-4">{children}</div>
);

const AppContent: React.FC = () => {
  const { showToast } = useToast();
  const { L } = useI18n();

  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [isAuthChecking, setIsAuthChecking] = useState<boolean>(true);
  const [authCheckError, setAuthCheckError] = useState<string | null>(null);

  // Theme State (Persisted in localStorage, defaults to 'uriel-ops')
  const [currentTheme, setCurrentTheme] = useState<PortalTheme>(() => {
    const saved = localStorage.getItem('uriel_portal_theme') as PortalTheme;
    return THEMES.includes(saved) ? saved : 'uriel-ops';
  });

  // Apply theme to document root & dynamically sync Chrome tab favicon to active theme
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', currentTheme);
    document.documentElement.classList.toggle('dark', currentTheme !== 'swiss-light');
    localStorage.setItem('uriel_portal_theme', currentTheme);
    const favLink = document.querySelector("link[rel='icon']") as HTMLLinkElement | null;
    if (favLink) {
      favLink.href = `/favicon-${currentTheme}.png`;
    }
  }, [currentTheme]);

  // Check auth session on startup. The token is dropped only when the backend rejects it (401):
  // a server restart or a network hiccup must not sign the user out.
  const checkSession = useCallback(async () => {
    setAuthCheckError(null);
    if (!localStorage.getItem('uriel_token')) {
      setIsAuthChecking(false);
      return;
    }
    setIsAuthChecking(true);
    try {
      setCurrentUser((await api.getAuthMe()).user);
    } catch (err: any) {
      if (!(err instanceof ApiError && err.status === 401)) setAuthCheckError(err.message);
    } finally {
      setIsAuthChecking(false);
    }
  }, []);

  useEffect(() => {
    checkSession();
  }, [checkSession]);

  const showToastRef = useRef(showToast);
  const LRef = useRef(L);
  useEffect(() => {
    showToastRef.current = showToast;
    LRef.current = L;
  });

  useEffect(() => {
    const onExpired = () => {
      setCurrentUser(null);
      showToastRef.current(LRef.current('Session expired. Please sign in again.', 'Sessione scaduta. Accedi di nuovo.'), 'warning');
    };
    const onPasswordChange = () =>
      setCurrentUser((prev) => (prev ? { ...prev, must_change_password: true } : prev));
    window.addEventListener(AUTH_EXPIRED_EVENT, onExpired);
    window.addEventListener(PASSWORD_CHANGE_EVENT, onPasswordChange);
    return () => {
      window.removeEventListener(AUTH_EXPIRED_EVENT, onExpired);
      window.removeEventListener(PASSWORD_CHANGE_EVENT, onPasswordChange);
    };
  }, []);

  const handleLogout = useCallback(async () => {
    setCurrentUser(null);
    await api.logout();
    showToastRef.current(LRef.current('Session disconnected.', 'Sessione disconnessa.'), 'info');
  }, []);

  if (isAuthChecking) {
    return (
      <FullScreenMessage>
        <div className="flex items-center space-x-2 text-xs font-mono text-theme-muted" role="status">
          <span className="w-2 h-2 rounded-full bg-theme-accent animate-pulse" />
          <span>{L('Verifying security session...', 'Verifica sessione di sicurezza...')}</span>
        </div>
      </FullScreenMessage>
    );
  }

  if (authCheckError) {
    return (
      <FullScreenMessage>
        <div className="card-industrial p-6 max-w-sm text-center space-y-3" role="alert">
          <AlertTriangle className="w-6 h-6 mx-auto text-amber-400" />
          <p className="text-xs text-theme-secondary">{authCheckError}</p>
          <button onClick={checkSession} className="btn-primary px-4 py-2 text-xs">{L('Try again', 'Riprova')}</button>
        </div>
      </FullScreenMessage>
    );
  }

  if (!currentUser) {
    return (
      <LoginView
        currentTheme={currentTheme}
        onLoginSuccess={(user) => {
          setCurrentUser(user);
          if (user.must_change_password) return;
          showToast(
            L(`Welcome operator ${user.username}.`, `Benvenuto operatore ${user.username}.`),
            'success',
            L('Authentication Successful', 'Accesso Effettuato')
          );
        }}
      />
    );
  }

  if (currentUser.must_change_password) {
    return (
      <ChangePasswordView
        username={currentUser.username}
        currentTheme={currentTheme}
        onLogout={handleLogout}
        onChanged={() => {
          setCurrentUser((prev) => (prev ? { ...prev, must_change_password: false } : prev));
          showToast(L('Password changed.', 'Password modificata.'), 'success');
        }}
      />
    );
  }

  // All data lives in Workspace: signing out unmounts it, so nothing leaks into the next session.
  return (
    <PermissionsContext.Provider value={permissionsFor(currentUser.role)}>
      <Workspace
        key={currentUser.username}
        currentUser={currentUser}
        onUserUpdated={setCurrentUser}
        onLogout={handleLogout}
        currentTheme={currentTheme}
        onThemeChange={setCurrentTheme}
      />
    </PermissionsContext.Provider>
  );
};

interface WorkspaceProps {
  currentUser: AuthUser;
  onUserUpdated: (user: AuthUser) => void;
  onLogout: () => void;
  currentTheme: PortalTheme;
  onThemeChange: (theme: PortalTheme) => void;
}

const Workspace: React.FC<WorkspaceProps> = ({ currentUser, onUserUpdated, onLogout, currentTheme, onThemeChange }) => {
  const { showToast } = useToast();
  const { L } = useI18n();
  const { canOperate } = permissionsFor(currentUser.role);

  // Navigation & Global Scope
  const [currentView, setCurrentView] = useState<ViewType>('dashboard');
  const [isMenuOpen, setIsMenuOpen] = useState<boolean>(false);
  const [selectedOrgId, setSelectedOrgId] = useState<string>('ALL');

  // Core Data State
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [scannerProfile, setScannerProfile] = useState<ScannerProfile | null>(null);
  const [engineStatus, setEngineStatus] = useState<EngineStatus | null>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [nseScripts, setNseScripts] = useState<NSEScript[]>([]);
  const [schedules, setSchedules] = useState<Schedule[]>([]);
  const [isLoaded, setIsLoaded] = useState<boolean>(false);
  const [loadErrors, setLoadErrors] = useState<string[]>([]);
  const [isReloading, setIsReloading] = useState<boolean>(false);
  const [isPollFailing, setIsPollFailing] = useState<boolean>(false);

  // Selection states
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [explorerTab, setExplorerTab] = useState<ExplorerTab>('findings');
  const [explorerSeverityFilter, setExplorerSeverityFilter] = useState<string>('all');
  const [explorerEngineFilter, setExplorerEngineFilter] = useState<string>('all');
  const [aiFindingIds, setAiFindingIds] = useState<string[]>([]);

  // Responder keeps poisoning/listening on the server whatever page is open.
  const [responder, setResponder] = useState<ResponderSessionStatus | null>(null);
  const [isStoppingResponder, setIsStoppingResponder] = useState<boolean>(false);

  // The ref is the source of truth for the poller: it is updated together with the state, so an
  // answer never compares against an outdated list.
  const scansRef = useRef<Scan[]>([]);
  const updateScans = useCallback((fn: (prev: Scan[]) => Scan[]) => {
    scansRef.current = fn(scansRef.current);
    setScans(scansRef.current);
  }, []);

  const aliveRef = useRef(true);
  useEffect(() => {
    aliveRef.current = true;
    return () => {
      aliveRef.current = false;
    };
  }, []);

  const refreshFindings = useCallback(async () => {
    try {
      const [updatedFindings, updatedOrgs] = await Promise.all([api.getFindings(), api.getOrganizations()]);
      if (!aliveRef.current) return;
      setFindings(updatedFindings);
      setOrganizations(updatedOrgs);
    } catch (e) {
      console.warn('Findings refresh failed:', e);
    }
  }, []);

  /** Merges fresh scans, announces the ones that ended and reloads their findings. */
  const applyScanUpdates = useCallback(
    (incoming: Scan[], isFullList: boolean) => {
      const previous = new Map(scansRef.current.map((s) => [s.id, s]));
      const ended = incoming.filter((s) => {
        const before = previous.get(s.id);
        return before && isActiveScan(before) && !isActiveScan(s);
      });

      updateScans((prev) => {
        const fresh = new Map(
          incoming.map((s) => {
            const before = previous.get(s.id);
            // The light list has no logs or hosts: keep the ones already received.
            return [s.id, before && isFullList
              ? {
                  ...s,
                  logs: s.logs.length ? s.logs : before.logs,
                  hosts: s.hosts?.length ? s.hosts : before.hosts,
                  hosts_count: s.hosts_count || before.hosts_count,
                }
              : s] as const;
          })
        );
        if (isFullList) return [...fresh.values()];
        return prev.map((s) => fresh.get(s.id) || s);
      });

      for (const s of ended) {
        const c = s.findings_count;
        const total = c.critical + c.high + c.medium + c.low + c.info;
        if (s.status === 'completed') {
          showToast(
            L(
              `Scan "${s.name}" completed: ${total} finding(s), ${s.hosts_count} host(s).`,
              `Scansione "${s.name}" completata: ${total} finding, ${s.hosts_count} host.`
            ) + (s.incomplete ? ` ${L('Some engines did not finish: results are incomplete.', 'Alcuni motori non hanno terminato: i risultati sono incompleti.')}` : ''),
            s.incomplete ? 'warning' : 'success',
            s.incomplete ? L('Scan finished with gaps', 'Scansione terminata con lacune') : L('Scan Finished', 'Scansione Terminata')
          );
        } else if (s.status === 'failed') {
          showToast(
            s.current_task || L('No engine produced a result. Open the scan log for details.', 'Nessun motore ha prodotto risultati. Apri il log della scansione per i dettagli.'),
            'error',
            L(`Scan "${s.name}" failed`, `Scansione "${s.name}" fallita`)
          );
        } else {
          showToast(L(`Scan "${s.name}" stopped.`, `Scansione "${s.name}" interrotta.`), 'info');
        }
      }
      if (ended.length > 0) refreshFindings();
    },
    [L, showToast, refreshFindings, updateScans]
  );
  const applyScanUpdatesRef = useRef(applyScanUpdates);
  useEffect(() => {
    applyScanUpdatesRef.current = applyScanUpdates;
  }, [applyScanUpdates]);

  // Each part loads on its own: one failing endpoint keeps the previous data of that part only.
  const loadSeqRef = useRef(0);
  const loadInitialData = useCallback(async () => {
    const seq = ++loadSeqRef.current;
    setIsReloading(true);
    const [orgs, profile, eng, scs, fnds, nse, scheds] = await Promise.allSettled([
      api.getOrganizations(),
      api.getScannerProfile(),
      api.getEngineStatus(),
      api.getScans({ light: true }),
      api.getFindings(),
      api.getNSEScripts(),
      api.getSchedules(),
    ]);
    if (!aliveRef.current || seq !== loadSeqRef.current) return;

    if (orgs.status === 'fulfilled') {
      setOrganizations(orgs.value);
      setSelectedOrgId((prev) => (prev === 'ALL' || orgs.value.some((o) => o.id === prev) ? prev : 'ALL'));
    }
    if (profile.status === 'fulfilled') setScannerProfile(profile.value);
    if (eng.status === 'fulfilled') setEngineStatus(eng.value);
    if (scs.status === 'fulfilled') {
      applyScanUpdatesRef.current(scs.value, true);
      setSelectedScanId((prev) => {
        if (prev === 'ALL' && scs.value.length > 0) return 'ALL';
        if (prev && scs.value.some((s) => s.id === prev)) return prev;
        return scs.value[0]?.id ?? null;
      });
      if (scs.value.length === 0) setSelectedFinding(null);
    }
    if (fnds.status === 'fulfilled') setFindings(fnds.value);
    if (nse.status === 'fulfilled') setNseScripts(nse.value);
    if (scheds.status === 'fulfilled') setSchedules(scheds.value);

    const errors = [orgs, profile, eng, scs, fnds, nse, scheds]
      .filter((r): r is PromiseRejectedResult => r.status === 'rejected')
      .map((r) => r.reason?.message || String(r.reason));
    setLoadErrors([...new Set(errors)]);
    setIsLoaded(true);
    setIsReloading(false);
  }, []);

  useEffect(() => {
    loadInitialData();
  }, [loadInitialData]);

  // Live polling while background engine bootstrap (Nmap/Nuclei/ZAP) installs missing tools
  const isBootstrapping = Boolean(engineStatus?.bootstrap?.running);
  useEffect(() => {
    if (!isBootstrapping) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      try {
        const updated = await api.getEngineStatus();
        if (cancelled) return;
        setEngineStatus(updated);
        if (!updated.bootstrap?.running) {
          const scripts = await api.getNSEScripts();
          if (!cancelled) setNseScripts(scripts);
          return;
        }
      } catch {
        // ignore transient poll error
      }
      if (!cancelled) timer = setTimeout(tick, 5000);
    };
    timer = setTimeout(tick, 5000);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [isBootstrapping]);

  // Real polling of the active scans only. The next request starts after the previous answer, so
  // slow answers cannot pile up or arrive out of order.
  const activeIds = scans.filter(isActiveScan).map((s) => s.id).sort().join(',');
  useEffect(() => {
    if (!activeIds) {
      setIsPollFailing(false);
      return;
    }
    let cancelled = false;
    let failures = 0;
    let timer: ReturnType<typeof setTimeout>;
    const abort = new AbortController();
    const tick = async () => {
      let delay = SCAN_POLL_MS;
      try {
        const updated = await api.getScans({ ids: activeIds.split(','), signal: abort.signal });
        if (cancelled) return;
        failures = 0;
        setIsPollFailing(false);
        applyScanUpdatesRef.current(updated, false);
      } catch {
        if (cancelled) return;
        failures += 1;
        if (failures >= 3) setIsPollFailing(true);
        delay = SCAN_POLL_ERROR_MS;
      }
      timer = setTimeout(tick, delay);
    };
    timer = setTimeout(tick, SCAN_POLL_MS);
    return () => {
      cancelled = true;
      abort.abort();
      clearTimeout(timer);
    };
  }, [activeIds]);

  // Slow refresh of the list: shows scans started by the scheduler or by other operators.
  useEffect(() => {
    const timer = setInterval(async () => {
      if (document.hidden) return;
      const seq = loadSeqRef.current;
      const knownIds = new Set(scansRef.current.map((s) => s.id));
      try {
        const list = await api.getScans({ light: true });
        if (!aliveRef.current || seq !== loadSeqRef.current) return;
        // A scan created while the request was travelling is not in this answer yet.
        const justCreated = scansRef.current.filter((s) => !knownIds.has(s.id) && !list.some((x) => x.id === s.id));
        const hasUnseenResults = list.some((s) => !knownIds.has(s.id) && !isActiveScan(s));
        applyScanUpdatesRef.current([...justCreated, ...list], true);
        if (hasUnseenResults) refreshFindings();
      } catch {
        // the next round tries again
      }
    }, LIST_REFRESH_MS);
    return () => clearInterval(timer);
  }, [refreshFindings]);

  // Responder badge
  useEffect(() => {
    let cancelled = false;
    const refresh = async () => {
      if (document.hidden) return;
      try {
        const status = await api.getResponderStatus();
        if (!cancelled) setResponder(status);
      } catch {
        // keep the last known state: hiding the badge would wrongly suggest it stopped
      }
    };
    refresh();
    const timer = setInterval(refresh, RESPONDER_POLL_MS);
    window.addEventListener(RESPONDER_CHANGED_EVENT, refresh);
    document.addEventListener('visibilitychange', refresh);
    return () => {
      cancelled = true;
      clearInterval(timer);
      window.removeEventListener(RESPONDER_CHANGED_EVENT, refresh);
      document.removeEventListener('visibilitychange', refresh);
    };
  }, []);

  const handleStopResponder = async () => {
    setIsStoppingResponder(true);
    try {
      setResponder(await api.stopResponder());
      showToast(L('Responder stopped.', 'Responder fermato.'), 'success');
    } catch (err: any) {
      showToast(err.message, 'error');
    } finally {
      setIsStoppingResponder(false);
    }
  };

  // Navigation handlers
  const navigate = (view: ViewType) => {
    setCurrentView(view);
    setIsMenuOpen(false);
    if (view !== 'scans') setSelectedFinding(null);
    if (view !== 'ai-hub') setAiFindingIds([]);
  };

  const openExplorer = (options: { scanId?: string | null; tab?: ExplorerTab; severity?: string; engine?: string; finding?: Finding | null }) => {
    if (options.scanId) setSelectedScanId(options.scanId);
    setSelectedFinding(options.finding || null);
    setExplorerTab(options.tab || 'findings');
    setExplorerSeverityFilter(options.severity || 'all');
    setExplorerEngineFilter(options.engine || 'all');
    setCurrentView('scans');
  };

  const handleScanCreated = (newScan: Scan) => {
    updateScans((prev) => [newScan, ...prev.filter((s) => s.id !== newScan.id)]);
    if (selectedOrgId !== 'ALL' && selectedOrgId !== newScan.org_id) {
      setSelectedOrgId(newScan.org_id);
    }
    // An uploaded archive is analysed at once: its findings are already there.
    if (!isActiveScan(newScan)) refreshFindings();
    openExplorer({ scanId: newScan.id });
  };

  const handleStopScan = async (scanId: string) => {
    try {
      await api.stopScan(scanId);
      applyScanUpdates(await api.getScans({ ids: [scanId] }), false);
    } catch (err: any) {
      showToast(err.message, 'error');
    }
  };

  /** Rejects on failure, so that the confirmation dialog stays open. */
  const handleDeleteScan = async (scanId: string) => {
    try {
      await api.deleteScan(scanId);
    } catch (err: any) {
      showToast(err.message, 'error');
      throw err;
    }
    updateScans((prev) => prev.filter((s) => s.id !== scanId));
    setSelectedScanId((prev) => (prev === scanId ? scansRef.current[0]?.id || null : prev));
    setFindings((prev) => prev.filter((f) => f.scan_id !== scanId));
    showToast(L(`Scan #${scanId} deleted.`, `Scansione #${scanId} eliminata.`), 'info');
  };

  const handleAnalyzeWithAI = (scanId: string, findingIds?: string[]) => {
    setSelectedScanId(scanId);
    setAiFindingIds(findingIds || []);
    setSelectedFinding(null);
    setCurrentView('ai-hub');
  };

  const handleFindingUpdated = useCallback((updated: Finding) => {
    setFindings((prev) => prev.map((f) => (f.id === updated.id ? { ...f, ...updated } : f)));
  }, []);

  const closeMenu = useCallback(() => setIsMenuOpen(false), []);

  // Tenant scope applies to every view, not only to the explorer.
  const tenantScans = useMemo(
    () => (selectedOrgId === 'ALL' ? scans : scans.filter((s) => s.org_id === selectedOrgId)),
    [scans, selectedOrgId]
  );
  const tenantFindings = useMemo(
    () => (selectedOrgId === 'ALL' ? findings : findings.filter((f) => f.org_id === selectedOrgId)),
    [findings, selectedOrgId]
  );

  const runningScansCount = scans.filter(isActiveScan).length;

  const banner = (loadErrors.length > 0 || isPollFailing) && (
    <div role="alert" className="shrink-0 px-4 py-2 border-b border-red-500/40 bg-red-950/40 text-xs text-red-400 flex flex-wrap items-center gap-x-3 gap-y-1.5">
      <AlertTriangle className="w-4 h-4 shrink-0" />
      <span className="flex-1 min-w-[200px]">
        {isPollFailing
          ? L('Live updates are interrupted: scan progress may be outdated. Retrying automatically.', "Aggiornamenti in tempo reale interrotti: l'avanzamento può non essere attuale. Nuovo tentativo automatico.")
          : `${L('Some data could not be loaded:', 'Alcuni dati non sono stati caricati:')} ${loadErrors.join(' ')}`}
      </span>
      <button onClick={loadInitialData} disabled={isReloading} className="btn-secondary px-2.5 py-1 flex items-center gap-1.5 disabled:opacity-50">
        <RefreshCw className={`w-3 h-3 ${isReloading ? 'animate-spin' : ''}`} />
        <span>{L('Reload', 'Ricarica')}</span>
      </button>
    </div>
  );

  return (
    <div className="h-screen h-[100dvh] overflow-hidden bg-canvas text-theme-primary flex flex-col font-sans">
      {/* Topbar */}
      <Navbar
        selectedOrgId={selectedOrgId}
        onSelectOrg={setSelectedOrgId}
        organizations={organizations}
        engineStatus={engineStatus}
        onNewScanClick={() => navigate('new-scan')}
        currentUser={currentUser}
        onLogout={onLogout}
        currentTheme={currentTheme}
        onThemeChange={onThemeChange}
        responder={responder}
        onStopResponder={handleStopResponder}
        isStoppingResponder={isStoppingResponder}
        isMenuOpen={isMenuOpen}
        onToggleMenu={() => setIsMenuOpen((v) => !v)}
      />

      {banner}

      {/* Main Container */}
      <div className="flex-1 min-h-0 flex overflow-hidden">
        {/* Sidebar */}
        <Sidebar
          currentView={currentView}
          onNavigate={navigate}
          runningScansCount={runningScansCount}
          isDrawerOpen={isMenuOpen}
          onCloseDrawer={closeMenu}
        />

        {/* Content Area */}
        {!isLoaded ? (
          <main className="flex-1 min-w-0 flex items-center justify-center text-xs text-theme-muted" role="status">
            <Loader2 className="w-4 h-4 animate-spin mr-2" />
            {L('Loading data...', 'Caricamento dati...')}
          </main>
        ) : currentView === 'new-scan' && canOperate ? (
          <main className="flex-1 min-w-0 min-h-0 overflow-hidden bg-canvas flex flex-col">
            <NewScanStudio
              organizations={organizations}
              selectedOrgId={selectedOrgId}
              nseScripts={nseScripts}
              onScanCreated={handleScanCreated}
              onStartScan={(payload: any) => api.createScan(payload)}
              scans={scans}
              onRefreshData={loadInitialData}
            />
          </main>
        ) : (
          <main className="flex-1 min-w-0 min-h-0 overflow-y-auto p-3 sm:p-4 lg:p-6 bg-canvas">
            <div className="max-w-7xl mx-auto pb-16">
              {currentView === 'dashboard' && (
                <CommandCenter
                  scans={scans}
                  findings={findings}
                  selectedOrgId={selectedOrgId}
                  organizations={organizations}
                  onNavigateToScan={(scanId) => openExplorer({ scanId })}
                  onNavigateToNewScan={() => navigate('new-scan')}
                  onSelectFinding={(finding) => openExplorer({ scanId: finding.scan_id, finding })}
                  onDeleteScan={handleDeleteScan}
                  onNavigateToScansWithFilter={(o) => openExplorer({ ...o, scanId: o.scanId || selectedScanId || scans[0]?.id })}
                />
              )}

              {currentView === 'cloud-security' && (
                <CloudSecurityView
                  organizations={organizations}
                  selectedOrgId={selectedOrgId}
                  scans={scans}
                  onScanCreated={handleScanCreated}
                  onNavigateToScan={(scanId: string) => openExplorer({ scanId })}
                  onRefreshData={loadInitialData}
                />
              )}

              {currentView === 'scans' && (
                <ScansExplorer
                  scans={tenantScans}
                  organizations={organizations}
                  selectedScanId={selectedScanId}
                  onSelectScan={(id) => {
                    setSelectedScanId(id);
                    setSelectedFinding(null);
                  }}
                  onStopScan={handleStopScan}
                  onDeleteScan={handleDeleteScan}
                  onAnalyzeWithAI={handleAnalyzeWithAI}
                  onFindingUpdated={handleFindingUpdated}
                  onNavigateToNewScan={canOperate ? () => navigate('new-scan') : undefined}
                  initialSelectedFinding={selectedFinding}
                  initialTab={explorerTab}
                  initialSeverityFilter={explorerSeverityFilter}
                  initialEngineFilter={explorerEngineFilter}
                />
              )}

              {currentView === 'ai-hub' && (
                <AIPurpleHub
                  scans={tenantScans}
                  findings={tenantFindings}
                  selectedScanId={selectedScanId}
                  selectedOrgId={selectedOrgId}
                  preselectedFindingIds={aiFindingIds}
                  onNavigateToReport={() => navigate('reports')}
                />
              )}

              {currentView === 'reports' && (
                <ReportCenter
                  scans={tenantScans}
                  findings={tenantFindings}
                  organizations={organizations}
                  scannerProfile={scannerProfile || EMPTY_PROFILE}
                  selectedScanId={selectedScanId}
                  selectedOrgId={selectedOrgId}
                />
              )}

              {currentView === 'scheduler' && (
                <SchedulerView
                  schedules={schedules}
                  organizations={organizations}
                  selectedOrgId={selectedOrgId}
                  onRefreshSchedules={loadInitialData}
                  onScanLaunched={async (scanId) => {
                    // The new scan must be in the list before the explorer looks for it.
                    await loadInitialData();
                    openExplorer({ scanId });
                  }}
                />
              )}

              {currentView === 'settings' && (
                <SettingsAndOrgs
                  organizations={organizations}
                  scannerProfile={scannerProfile}
                  engineStatus={engineStatus || NO_ENGINES}
                  engineStatusLoaded={engineStatus !== null}
                  onRefreshData={loadInitialData}
                  currentUser={currentUser}
                  onUserUpdated={onUserUpdated}
                />
              )}
            </div>
          </main>
        )}
      </div>
    </div>
  );
};

export const App: React.FC = () => {
  return (
    <ToastProvider>
      <AppContent />
    </ToastProvider>
  );
};

export default App;
