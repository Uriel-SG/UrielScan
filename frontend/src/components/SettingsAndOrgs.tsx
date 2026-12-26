import React, { useState, useEffect, useRef } from 'react';
import { createPortal } from 'react-dom';
import { 
  Bell,
  Building2, 
  Settings, 
  Sparkles, 
  Cpu, 
  Check, 
  Plus, 
  Trash2, 
  Edit3, 
  DownloadCloud, 
  Globe, 
  CheckCircle2, 
  AlertCircle,
  RefreshCw,
  ShieldCheck,
  Lock,
  KeyRound,
  Copy,
  Loader2,
  Database,
  Radio,
  ChevronDown,
  Terminal,
  Link2
} from 'lucide-react';
import { Organization, ScannerProfile, EngineStatus, AuthUser, RemoteAgent, ProbeInstallerPackage } from '../types';
import { api } from '../services/api';
import { useToast, ConfirmModal } from './UIFeedback';
import { useI18n } from '../i18n/LanguageContext';
import { usePermissions } from '../utils/permissions';
import { copyText, useDialog } from '../utils/ui';
import { formatDateTime } from '../utils/scan';
import { MIN_PASSWORD_LENGTH } from './ChangePasswordView';
import { UsersPanel } from './UsersPanel';
import { AuditLogPanel } from './AuditLogPanel';
import { NotificationSettings } from './NotificationSettings';

type Section = 'orgs' | 'branding' | 'ai' | 'notifications' | 'engines' | 'security' | 'database' | 'probes';

/** Providers that cannot answer without an API key */
const CLOUD_AI_PROVIDERS = ['gemini', 'openai', 'anthropic'];
const sameAddress = (a?: string, b?: string) => (a || '').trim().replace(/\/+$/, '') === (b || '').trim().replace(/\/+$/, '');

interface SettingsAndOrgsProps {
  organizations: Organization[];
  /** null until the server has answered: forms stay locked, so defaults cannot overwrite what is stored */
  scannerProfile: ScannerProfile | null;
  engineStatus: EngineStatus;
  engineStatusLoaded: boolean;
  onRefreshData: () => void | Promise<void>;
  currentUser?: AuthUser | null;
  onUserUpdated?: (user: AuthUser) => void;
}

export const SettingsAndOrgs: React.FC<SettingsAndOrgsProps> = ({
  organizations,
  scannerProfile,
  engineStatus,
  engineStatusLoaded,
  onRefreshData,
  currentUser,
  onUserUpdated,
}) => {
  const { locale, L } = useI18n();
  const { showToast } = useToast();
  const { canOperate, isAdmin } = usePermissions();
  const [auditRefresh, setAuditRefresh] = useState<number>(0);
  const refreshAudit = () => setAuditRefresh((n) => n + 1);
  const [activeSection, setActiveSection] = useState<Section>('orgs');

  // Remote Probes state
  const [agents, setAgents] = useState<RemoteAgent[]>([]);
  const [agentsError, setAgentsError] = useState<string | null>(null);
  const [isLoadingAgents, setIsLoadingAgents] = useState<boolean>(false);
  const [probeOrgId, setProbeOrgId] = useState<string>('');
  const [probeName, setProbeName] = useState<string>('');
  const [isCreatingProbe, setIsCreatingProbe] = useState<boolean>(false);
  const [newlyCreatedProbe, setNewlyCreatedProbe] = useState<RemoteAgent | null>(null);
  const [probeServerUrl, setProbeServerUrl] = useState<string>(() => (typeof window !== 'undefined' ? window.location.origin : ''));
  const [downloadingInstallerKey, setDownloadingInstallerKey] = useState<string | null>(null);
  const [openInstallerMenu, setOpenInstallerMenu] = useState<{ agentId: string; top: number; right: number } | null>(null);

  useEffect(() => {
    if (!openInstallerMenu) return;
    const closeMenu = () => setOpenInstallerMenu(null);
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && closeMenu();
    window.addEventListener('keydown', onKey);
    window.addEventListener('click', closeMenu);
    window.addEventListener('scroll', closeMenu, true);
    return () => {
      window.removeEventListener('keydown', onKey);
      window.removeEventListener('click', closeMenu);
      window.removeEventListener('scroll', closeMenu, true);
    };
  }, [openInstallerMenu]);
  const [installerPackage, setInstallerPackage] = useState<ProbeInstallerPackage | null>(null);
  // Keys seen in this session: with them another installer can be made without disconnecting the probe
  const probeKeys = useRef<Record<string, string>>({});
  const installerDialogRef = useDialog(installerPackage !== null, () => setInstallerPackage(null));
  const [installerInsecure, setInstallerInsecure] = useState<boolean>(false);
  const [copiedPkgField, setCopiedPkgField] = useState<'url' | 'cmd' | null>(null);

  // Client Org Form state
  const [editingOrg, setEditingOrg] = useState<Organization | null>(null);
  const [isCreatingOrg, setIsCreatingOrg] = useState<boolean>(false);
  const [orgName, setOrgName] = useState<string>('');
  const [orgEmail, setOrgEmail] = useState<string>('');
  const [orgIndustry, setOrgIndustry] = useState<string>('');
  const [orgScope, setOrgScope] = useState<string>('');
  const [orgNotes, setOrgNotes] = useState<string>('');
  const [orgLogoBase64, setOrgLogoBase64] = useState<string>('');

  // Scanner Profile state
  const [scannerName, setScannerName] = useState<string>('');
  const [scannerEmail, setScannerEmail] = useState<string>('');
  const [scannerWebsite, setScannerWebsite] = useState<string>('');
  const [scannerFooter, setScannerFooter] = useState<string>('');
  const [scannerLogoBase64, setScannerLogoBase64] = useState<string>('');
  const [brandingSaved, setBrandingSaved] = useState<boolean>(false);

  // AI Configuration state
  const [aiProvider, setAiProvider] = useState<string>('offline');
  const [aiApiKey, setAiApiKey] = useState<string>('');
  const [hasSavedAiKey, setHasSavedAiKey] = useState<boolean>(false);
  const [maskedAiKey, setMaskedAiKey] = useState<string>('');
  const [aiModel, setAiModel] = useState<string>('');
  const [aiBaseUrl, setAiBaseUrl] = useState<string>('');
  const [isTestingAI, setIsTestingAI] = useState<boolean>(false);
  const [aiTestResult, setAiTestResult] = useState<{ success: boolean; message: string } | null>(null);

  // Fill the forms when a stored value arrives or changes. The periodic reload brings equal values,
  // so it does not run and what is being typed stays.
  const profileLoaded = scannerProfile !== null;
  useEffect(() => {
    if (!scannerProfile) return;
    setScannerName(scannerProfile.company_name);
    setScannerEmail(scannerProfile.contact_email);
    setScannerWebsite(scannerProfile.website);
    setScannerFooter(scannerProfile.report_footer);
    setScannerLogoBase64(scannerProfile.logo_url || '');
  }, [
    profileLoaded,
    scannerProfile?.company_name,
    scannerProfile?.contact_email,
    scannerProfile?.website,
    scannerProfile?.report_footer,
    scannerProfile?.logo_url,
  ]);
  useEffect(() => {
    if (!scannerProfile) return;
    setAiProvider(scannerProfile.ai_provider);
    setAiModel(scannerProfile.ai_model);
    setAiBaseUrl(scannerProfile.ai_base_url || '');
  }, [profileLoaded, scannerProfile?.ai_provider, scannerProfile?.ai_model, scannerProfile?.ai_base_url]);
  useEffect(() => {
    if (!scannerProfile) return;
    setHasSavedAiKey(Boolean(scannerProfile.ai_api_key_configured));
    setMaskedAiKey(scannerProfile.ai_api_key_masked || '');
  }, [profileLoaded, scannerProfile?.ai_api_key_configured, scannerProfile?.ai_api_key_masked]);

  const aiDestinationChanged =
    scannerProfile !== null &&
    (aiProvider !== scannerProfile.ai_provider || !sameAddress(aiBaseUrl, scannerProfile.ai_base_url));
  const needsAiKey = CLOUD_AI_PROVIDERS.includes(aiProvider) && (!hasSavedAiKey || aiDestinationChanged);
  const aiKeyMissing = needsAiKey && !aiApiKey.trim();

  const handleAiProviderChange = (next: string) => {
    setAiProvider(next);
    setAiTestResult(null);
    // Model names and addresses belong to one provider: never carry them over to another
    const isStored = next === scannerProfile?.ai_provider;
    setAiModel(isStored ? scannerProfile?.ai_model || '' : '');
    setAiBaseUrl(isStored ? scannerProfile?.ai_base_url || '' : '');
  };

  // Engine auto-installer state (Nmap, Nuclei, OWASP ZAP + JRE, Tor Onion, Subfinder, httpx, Feroxbuster, Subzy)
  const [installingEngine, setInstallingEngine] = useState<
    'nmap' | 'nuclei' | 'zap' | 'tor' | 'subfinder' | 'httpx' | 'feroxbuster' | 'subzy' | 'all' | null
  >(null);
  const [torBusyAction, setTorBusyAction] = useState<'start' | 'stop' | 'rotate' | null>(null);
  const [torExitInfo, setTorExitInfo] = useState<{ ip?: string; is_tor?: boolean } | null>(null);
  const [engineInstallResult, setEngineInstallResult] = useState<string | null>(null);

  // Security & 2FA State
  const [twoFactorEnabled, setTwoFactorEnabled] = useState<boolean>(Boolean(currentUser?.two_factor_enabled));
  const [setupData, setSetupData] = useState<{ secret: string; otpauth_uri: string; qr_svg: string } | null>(null);
  const [totpVerifyCode, setTotpVerifyCode] = useState<string>('');
  const [isSettingUp2FA, setIsSettingUp2FA] = useState<boolean>(false);
  const [disablePassword, setDisablePassword] = useState<string>('');
  const [disableTotpCode, setDisableTotpCode] = useState<string>('');
  const [currentPassword, setCurrentPassword] = useState<string>('');
  const [newPassword, setNewPassword] = useState<string>('');
  const [confirmPassword, setConfirmPassword] = useState<string>('');
  const [isChangingPassword, setIsChangingPassword] = useState<boolean>(false);
  const [isCopiedSecret, setIsCopiedSecret] = useState<boolean>(false);

  // Modal confirm states
  const [confirmModal, setConfirmModal] = useState<{
    isOpen: boolean;
    title: string;
    description: string;
    confirmText: string;
    isDestructive: boolean;
    action: () => Promise<void>;
  }>({
    isOpen: false,
    title: '',
    description: '',
    confirmText: L('Confirm', 'Conferma'),
    isDestructive: true,
    action: async () => {},
  });
  const [isModalLoading, setIsModalLoading] = useState<boolean>(false);

  /** The change already happened: a failure to read the user again must not look like its failure. */
  const refreshMe = async () => {
    try {
      const res = await api.getAuthMe();
      setTwoFactorEnabled(Boolean(res.user.two_factor_enabled));
      onUserUpdated?.(res.user);
    } catch {
      // the next request will tell
    }
  };

  // Once: updating the user re-renders the parent, so depending on its callback would loop
  useEffect(() => {
    refreshMe();
  }, []);

  const fetchAgents = async () => {
    setIsLoadingAgents(true);
    try {
      const data = await api.getAgents();
      setAgents(data);
      setAgentsError(null);
    } catch (err: any) {
      setAgentsError(err.message);
    } finally {
      setIsLoadingAgents(false);
    }
  };

  useEffect(() => {
    fetchAgents();
  }, []);

  const handleCreateProbe = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!probeName.trim()) {
      showToast(L('Please enter a probe name.', 'Inserisci un nome per la sonda.'), 'warning');
      return;
    }
    const targetOrgId = probeOrgId || organizations[0]?.id;
    if (!targetOrgId) {
      showToast(L('Please select an organization first.', 'Seleziona prima un\'organizzazione.'), 'warning');
      return;
    }
    setIsCreatingProbe(true);
    try {
      const created = await api.createAgent({ org_id: targetOrgId, name: probeName.trim() });
      if (created.token) probeKeys.current[String(created.id)] = created.token;
      setNewlyCreatedProbe(created);
      setProbeName('');
      showToast(L(`Probe "${created.name}" created successfully.`, `Sonda "${created.name}" creata con successo.`), 'success');
      await fetchAgents();
    } catch (err: any) {
      showToast(err.message || L('Failed to create probe.', 'Creazione sonda fallita.'), 'error');
    } finally {
      setIsCreatingProbe(false);
    }
  };

  type InstallerPlatform = 'windows_msi' | 'linux_sh';

  /** Throws on failure. `rotate` makes a new key, which disconnects a probe already installed. */
  const requestInstaller = async (agentId: string, platform: InstallerPlatform, insecure: boolean, rotate = false) => {
    setDownloadingInstallerKey(`${agentId}:${platform}`);
    try {
      const pkg = await api.createProbeInstallerLink(agentId, {
        platform,
        server_url: probeServerUrl.trim() || window.location.origin,
        insecure,
        ...(rotate ? { rotate: true } : { token: probeKeys.current[agentId] }),
      });
      if (pkg.token) probeKeys.current[agentId] = pkg.token;
      setInstallerInsecure(insecure);
      setInstallerPackage(pkg);
      setCopiedPkgField(null);
      if (rotate) await fetchAgents();
    } catch (err) {
      // The key may have been replaced elsewhere: ask again before making a new one
      if (!rotate) delete probeKeys.current[agentId];
      throw err;
    } finally {
      setDownloadingInstallerKey(null);
    }
  };

  const handlePrepareInstaller = async (agentId: string, platform: InstallerPlatform, insecure = false) => {
    setOpenInstallerMenu(null);
    if (probeKeys.current[agentId]) {
      try {
        await requestInstaller(agentId, platform, insecure);
      } catch (err: any) {
        showToast(err.message, 'error');
      }
      return;
    }
    const agent = agents.find((a) => String(a.id) === agentId);
    setConfirmModal({
      isOpen: true,
      title: L(`New Key for "${agent?.name || agentId}"`, `Nuova Chiave per "${agent?.name || agentId}"`),
      description: L(
        'The installer carries the probe key, and the server does not keep a readable copy of it: a new one must be created. A probe already installed with the old key stops working until you reinstall it.',
        "L'installer contiene la chiave della sonda e il server non ne conserva una copia leggibile: bisogna crearne una nuova. Una sonda già installata con la vecchia chiave smette di funzionare finché non la reinstalli."
      ),
      confirmText: L('Create New Key', 'Crea Nuova Chiave'),
      isDestructive: true,
      action: () => requestInstaller(agentId, platform, insecure, true),
    });
  };

  const triggerDirectInstallerDownload = (pkg: ProbeInstallerPackage) => {
    const a = document.createElement('a');
    a.href = pkg.local_download_path;
    a.download = pkg.filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    showToast(
      L(`Downloading ${pkg.filename}...`, `Download di ${pkg.filename} avviato...`),
      'success'
    );
  };

  const promptDeleteProbe = (agent: RemoteAgent) => {
    setConfirmModal({
      isOpen: true,
      title: L(`Revoke Probe "${agent.name}"`, `Revoca Sonda "${agent.name}"`),
      description: L(
        `Are you sure you want to revoke and delete probe "${agent.name}"? It will no longer be able to poll or execute scans.`,
        `Sei sicuro di voler revocare ed eliminare la sonda "${agent.name}"? Non potrà più eseguire il polling né ricevere scansioni.`
      ),
      confirmText: L('Revoke Probe', 'Revoca Sonda'),
      isDestructive: true,
      action: async () => {
        await api.deleteAgent(agent.id);
        delete probeKeys.current[String(agent.id)];
        setNewlyCreatedProbe((cur) => (cur && String(cur.id) === String(agent.id) ? null : cur));
        showToast(L(`Probe "${agent.name}" revoked.`, `Sonda "${agent.name}" revocata.`), 'info');
        await fetchAgents();
      },
    });
  };

  // Logo upload helper (converts to base64 Data URI, capped at 512 KB, raster formats only)
  const handleLogoUpload = (e: React.ChangeEvent<HTMLInputElement>, target: 'org' | 'scanner') => {
    const file = e.target.files?.[0];
    // Let the same file be chosen again after removing it
    e.target.value = '';
    if (!file) return;
    if (!['image/png', 'image/jpeg', 'image/webp', 'image/gif'].includes(file.type)) {
      showToast(L('Only PNG, JPEG, WebP, or GIF logos are allowed.', 'Sono consentiti solo loghi PNG, JPEG, WebP o GIF.'), 'warning');
      return;
    }
    if (file.size > 512 * 1024) {
      showToast(L('Logo exceeds maximum size (512 KB).', 'Il logo supera la dimensione massima (512 KB).'), 'warning');
      return;
    }
    const reader = new FileReader();
    reader.onloadend = () => {
      const base64 = reader.result as string;
      if (target === 'org') {
        setOrgLogoBase64(base64);
      } else {
        setScannerLogoBase64(base64);
      }
    };
    reader.readAsDataURL(file);
  };

  // Save Org
  const handleSaveOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      if (editingOrg) {
        await api.updateOrganization(editingOrg.id, {
          name: orgName,
          contact_email: orgEmail,
          industry: orgIndustry,
          target_scope: orgScope,
          notes: orgNotes,
          logo_url: orgLogoBase64,
        });
        showToast(L(`Organization "${orgName}" updated.`, `Organizzazione "${orgName}" aggiornata.`), 'success');
        setEditingOrg(null);
        setIsCreatingOrg(false);
      } else {
        await api.createOrganization({
          name: orgName,
          contact_email: orgEmail,
          industry: orgIndustry,
          target_scope: orgScope,
          notes: orgNotes,
          logo_url: orgLogoBase64,
        });
        showToast(L(`New organization "${orgName}" registered.`, `Nuova organizzazione "${orgName}" registrata.`), 'success');
        setIsCreatingOrg(false);
      }
      setOrgName('');
      setOrgEmail('');
      setOrgIndustry('');
      setOrgScope('');
      setOrgNotes('');
      setOrgLogoBase64('');
      await onRefreshData();
    } catch (err: any) {
      showToast(err.message || L('Error saving organization.', 'Errore salvataggio organizzazione.'), 'error');
    }
  };

  // Delete Org with custom modal
  const promptDeleteOrg = (org: Organization) => {
    setConfirmModal({
      isOpen: true,
      title: L(`Delete Organization "${org.name}"`, `Elimina Organizzazione "${org.name}"`),
      description: L(
        'WARNING: This action will remove the client organization and all associated scans, findings, and reports.',
        "ATTENZIONE: Questa azione rimuoverà l'organizzazione cliente e tutte le scansioni, i finding e i report ad essa collegati."
      ),
      confirmText: L('Delete Organization', 'Elimina Organizzazione'),
      isDestructive: true,
      action: async () => {
        await api.deleteOrganization(org.id);
        showToast(L(`Organization "${org.name}" deleted.`, `Organizzazione "${org.name}" eliminata.`), 'info');
        onRefreshData();
      },
    });
  };

  const startEditOrg = (org: Organization) => {
    setEditingOrg(org);
    setOrgName(org.name);
    setOrgEmail(org.contact_email);
    setOrgIndustry(org.industry);
    setOrgScope(org.target_scope);
    setOrgNotes(org.notes || '');
    setOrgLogoBase64(org.logo_url || '');
    setIsCreatingOrg(true);
  };

  // Save Branding
  const handleSaveBranding = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.updateScannerProfile({
        company_name: scannerName,
        contact_email: scannerEmail,
        website: scannerWebsite,
        report_footer: scannerFooter,
        logo_url: scannerLogoBase64,
      });
      setBrandingSaved(true);
      showToast(L('Company profile saved.', 'Profilo aziendale salvato.'), 'success');
      setTimeout(() => setBrandingSaved(false), 2500);
      onRefreshData();
    } catch (err: any) {
      showToast(err.message || L('Error saving branding.', 'Errore salvataggio branding.'), 'error');
    }
  };

  // Save AI Config & Test
  const showAiKeyMissing = () =>
    showToast(
      hasSavedAiKey
        ? L('Provider or address changed: type the API key again.', "Provider o indirizzo cambiato: inserisci di nuovo la chiave API.")
        : L('This provider needs an API key.', 'Questo provider richiede una chiave API.'),
      'warning'
    );

  const handleSaveAIConfig = async () => {
    if (aiKeyMissing) {
      showAiKeyMissing();
      return;
    }
    try {
      const updated = await api.updateScannerProfile({
        ai_provider: aiProvider as any,
        ai_api_key: aiApiKey,
        ai_model: aiModel,
        ai_base_url: aiBaseUrl,
      });
      setHasSavedAiKey(Boolean(updated.ai_api_key_configured));
      setMaskedAiKey(updated.ai_api_key_masked || '');
      if (aiApiKey.trim()) setAiApiKey('');
      showToast(L('AI engine configuration saved.', 'Configurazione motore AI salvata.'), 'success');
      onRefreshData();
    } catch (err: any) {
      showToast(err.message || L('Error saving AI config.', 'Errore salvataggio AI.'), 'error');
    }
  };

  const promptClearAiApiKey = () => {
    setConfirmModal({
      isOpen: true,
      title: L('Remove Stored AI API Key', 'Elimina Chiave API AI'),
      description: L(
        'Are you sure you want to remove the stored AI API key? UrielScan will revert to the offline engine or local configuration unless a new key is saved.',
        'Sei sicuro di voler eliminare la chiave API AI salvata? UrielScan userà il motore offline o la configurazione locale finché non verrà salvata una nuova chiave.'
      ),
      confirmText: L('Remove Key', 'Elimina Chiave'),
      isDestructive: true,
      action: async () => {
        const updated = await api.clearAiApiKey();
        setAiApiKey('');
        setHasSavedAiKey(Boolean(updated.ai_api_key_configured));
        setMaskedAiKey(updated.ai_api_key_masked || '');
        setAiTestResult(null);
        showToast(L('AI API key removed.', 'Chiave API AI eliminata.'), 'info');
        onRefreshData();
      },
    });
  };

  const handleTestAI = async () => {
    if (aiKeyMissing) {
      showAiKeyMissing();
      return;
    }
    setIsTestingAI(true);
    setAiTestResult(null);
    try {
      const result = await api.testAIConnection({
        provider: aiProvider,
        api_key: aiApiKey,
        model: aiModel,
        base_url: aiBaseUrl,
      });
      setAiTestResult(result);
      if (result.success) {
        showToast(L('AI connection verified successfully.', 'Connessione AI verificata con successo.'), 'success');
      } else {
        showToast(result.message || L('AI test failed.', 'Test AI non riuscito.'), 'warning');
      }
    } catch (err: any) {
      const msg = err.message || L('Connection error to AI provider.', 'Errore di connessione al provider AI.');
      setAiTestResult({ success: false, message: msg });
      showToast(msg, 'error');
    } finally {
      setIsTestingAI(false);
    }
  };

  // Auto-install individual or all missing engines (Nmap, Nuclei, OWASP ZAP + JRE, Tor Onion, Subfinder, httpx, Feroxbuster, Subzy)
  const handleInstallEngine = async (
    engine: 'nmap' | 'nuclei' | 'zap' | 'tor' | 'subfinder' | 'httpx' | 'feroxbuster' | 'subzy' | 'all'
  ) => {
    setInstallingEngine(engine);
    setEngineInstallResult(null);
    try {
      if (engine === 'all') {
        await api.installAllEngines();
        const msg = L(
          'Background installation started for all missing engines (Nmap, Nuclei, OWASP ZAP + JRE, Tor, Subfinder, httpx, Feroxbuster, Subzy DB). Status updates automatically.',
          'Installazione in background avviata per tutti i motori mancanti (Nmap, Nuclei, OWASP ZAP + JRE, Tor, Subfinder, httpx, Feroxbuster, Subzy DB). Lo stato si aggiorna automaticamente.'
        );
        setEngineInstallResult(msg);
        showToast(msg, 'info');
        onRefreshData();
        return;
      }
      const res =
        engine === 'nmap'
          ? await api.installNmap()
          : engine === 'zap'
          ? await api.installZap()
          : engine === 'tor'
          ? await api.installTor()
          : engine === 'subfinder'
          ? await api.installSubfinder()
          : engine === 'httpx'
          ? await api.installHttpx()
          : engine === 'feroxbuster'
          ? await api.installFeroxbuster()
          : engine === 'subzy'
          ? await api.installSubzy()
          : await api.installNuclei();
      setEngineInstallResult(res.message);
      showToast(res.message, res.success ? 'success' : 'warning');
      onRefreshData();
    } catch (err: any) {
      const msg = err?.message || L(`Error installing ${engine}.`, `Errore installazione ${engine}.`);
      setEngineInstallResult(msg);
      showToast(msg, 'error');
    } finally {
      setInstallingEngine(null);
    }
  };

  const handleTorAction = async (action: 'start' | 'stop' | 'rotate') => {
    setTorBusyAction(action);
    setEngineInstallResult(null);
    try {
      if (action === 'stop') {
        const res = await api.stopTor();
        setTorExitInfo(null);
        const msg = res.message || L('Tor daemon stopped.', 'Demone Tor arrestato.');
        setEngineInstallResult(msg);
        showToast(msg, 'info');
      } else {
        const res = action === 'rotate' ? await api.newTorIdentity() : await api.startTor();
        if (res.ip) setTorExitInfo({ ip: res.ip, is_tor: res.is_tor });
        const msg = res.ip
          ? `${L('Tor daemon active — Exit IP', 'Demone Tor attivo — Exit IP')}: ${res.ip}`
          : res.ok
          ? L('Tor daemon active.', 'Demone Tor attivo.')
          : res.error || res.message || L('Tor is not available.', 'Tor non è disponibile.');
        setEngineInstallResult(msg);
        showToast(msg, res.ok ? 'success' : 'error');
      }
      onRefreshData();
    } catch (err: any) {
      const msg = err?.message || L('Tor operation failed.', 'Operazione Tor fallita.');
      setEngineInstallResult(msg);
      showToast(msg, 'error');
    } finally {
      setTorBusyAction(null);
    }
  };

  // 2FA Setup Flow
  const handleStart2FASetup = async () => {
    setIsSettingUp2FA(true);
    try {
      const res = await api.setup2FA();
      setSetupData(res);
      showToast(L('2FA QR Code generated. Scan it with your authenticator app.', 'QR Code 2FA generato. Scansionalo con la tua app.'), 'info');
    } catch (err: any) {
      showToast(err.message || L('Unable to configure 2FA.', 'Impossibile configurare 2FA.'), 'error');
    } finally {
      setIsSettingUp2FA(false);
    }
  };

  const handleConfirm2FA = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!totpVerifyCode || totpVerifyCode.trim().length !== 6) {
      showToast(L('Enter the 6-digit code.', 'Inserisci il codice a 6 cifre.'), 'warning');
      return;
    }
    try {
      await api.enable2FA(totpVerifyCode.trim());
      setTwoFactorEnabled(true);
      setSetupData(null);
      setTotpVerifyCode('');
      showToast(L('Two-factor authentication successfully enabled!', 'Autenticazione a due fattori attivata con successo!'), 'success', L('2FA Protected', '2FA Protetto'));
      refreshAudit();
      await refreshMe();
    } catch (err: any) {
      showToast(err.message || L('Incorrect code. Please try again.', 'Codice errato. Riprova.'), 'error');
    }
  };

  const handleDisable2FA = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!disablePassword || disableTotpCode.trim().length < 6) {
      showToast(L('Enter your password and the current 6-digit OTP code.', 'Inserisci la tua password e il codice OTP a 6 cifre.'), 'warning');
      return;
    }
    try {
      await api.disable2FA(disablePassword, disableTotpCode.trim());
      setTwoFactorEnabled(false);
      setDisablePassword('');
      setDisableTotpCode('');
      showToast(L('Two-factor authentication disabled.', 'Autenticazione a due fattori disabilitata.'), 'info');
      refreshAudit();
      await refreshMe();
    } catch (err: any) {
      showToast(err.message || L('Invalid password or TOTP code.', 'Password o codice OTP non corretti.'), 'error');
    }
  };

  // Change Password
  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!currentPassword || !newPassword) {
      showToast(L('Please fill in all password fields.', 'Compila tutti i campi password.'), 'warning');
      return;
    }
    if (newPassword.length < MIN_PASSWORD_LENGTH) {
      showToast(L(`The new password needs at least ${MIN_PASSWORD_LENGTH} characters.`, `La nuova password deve avere almeno ${MIN_PASSWORD_LENGTH} caratteri.`), 'warning');
      return;
    }
    if (newPassword !== confirmPassword) {
      showToast(L('Passwords do not match.', 'Le due password non corrispondono.'), 'warning');
      return;
    }
    setIsChangingPassword(true);
    try {
      await api.changePassword(currentPassword, newPassword);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      showToast(L('Password updated. Your other sessions have been closed.', 'Password aggiornata. Le altre tue sessioni sono state chiuse.'), 'success');
      refreshAudit();
    } catch (err: any) {
      showToast(err.message || L('Error changing password.', 'Errore cambio password.'), 'error');
    } finally {
      setIsChangingPassword(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="card-industrial p-4 flex flex-col md:flex-row md:items-center justify-between gap-2">
        <div>
          <div className="flex items-center space-x-2 text-[11px] uppercase font-bold tracking-wider text-theme-accent">
            <Settings className="w-3.5 h-3.5" />
            <span>{L('Platform & Administration', 'Piattaforma & Amministrazione')}</span>
          </div>
          <h1 className="text-base font-bold text-theme-primary mt-0.5 tracking-tight">
            {L('Global Settings, Security & Tenants', 'Impostazioni Globali, Sicurezza & Tenant')}
          </h1>
          <p className="text-xs text-theme-secondary mt-0.5">
            {L(
              'Manage client perimeters, MSSP white-labeling, 2FA TOTP authentication, and database maintenance.',
              'Gestisci perimetri clienti, white-label MSSP, autenticazione 2FA TOTP e manutenzione del database.'
            )}
          </p>
        </div>
      </div>

      {!profileLoaded && isAdmin && (
        <div role="alert" className="p-3 rounded border border-amber-500/60 bg-amber-950/20 text-xs text-amber-400">
          {L('Settings not loaded yet: saving is locked so that stored values are not overwritten.', 'Impostazioni non ancora caricate: il salvataggio è bloccato per non sovrascrivere i valori esistenti.')}
        </div>
      )}

      {/* Navigation tabs */}
      <nav aria-label={L('Settings sections', 'Sezioni impostazioni')} className="flex items-center space-x-1.5 border-b border-theme pb-2 overflow-x-auto lg:overflow-visible lg:flex-wrap lg:gap-y-1.5 text-xs">
        {([
          { id: 'orgs', label: L('Client Organizations', 'Organizzazioni Clienti'), icon: Building2 },
          { id: 'probes', label: L('Remote Probes', 'Sonde Remote'), icon: Radio },
          { id: 'branding', label: L('MSSP Branding', 'Branding MSSP'), icon: Globe, admin: true },
          { id: 'ai', label: L('AI Configuration', 'Configurazione AI'), icon: Sparkles, admin: true },
          { id: 'notifications', label: L('Notifications', 'Notifiche'), icon: Bell, admin: true },
          { id: 'engines', label: L('Engines & Nuclei', 'Motori & Nuclei'), icon: Cpu },
          { id: 'security', label: isAdmin ? L('Security & Users', 'Sicurezza & Utenti') : L('My Security', 'La Mia Sicurezza'), icon: Lock },
          { id: 'database', label: L('Data Management & Reset', 'Gestione Dati & Reset'), icon: Database, admin: true },
        ] as Array<{ id: Section; label: string; icon: React.ElementType; admin?: boolean }>).filter((tab) => isAdmin || !tab.admin).map((tab) => {
          const Icon = tab.icon;
          const isActive = activeSection === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              aria-current={isActive ? 'page' : undefined}
              onClick={() => setActiveSection(tab.id)}
              className={`shrink-0 whitespace-nowrap flex items-center space-x-1.5 px-3 py-1.5 rounded text-xs font-semibold border transition ${
                isActive
                  ? 'border-theme-accent bg-subtle text-theme-primary'
                  : 'border-transparent text-theme-muted hover:text-theme-primary'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </nav>

      {/* SECTION 1: ORGANIZATIONS */}
      {activeSection === 'orgs' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-bold uppercase tracking-wider text-theme-secondary">
              {L(`Client Tenant Portfolio (${organizations.length})`, `Portafoglio Tenant Clienti (${organizations.length})`)}
            </h2>
            {canOperate && <button
              type="button"
              onClick={() => {
                setEditingOrg(null);
                setOrgName('');
                setOrgEmail('');
                setOrgIndustry('');
                setOrgScope('');
                setOrgNotes('');
                setOrgLogoBase64('');
                setIsCreatingOrg(!isCreatingOrg);
              }}
              className="btn-primary flex items-center space-x-1 px-3 py-1.5 text-xs font-semibold"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>{isCreatingOrg ? L('Close Form', 'Chiudi Form') : L('Add Organization', 'Aggiungi Organizzazione')}</span>
            </button>}
          </div>

          {isCreatingOrg && canOperate && (
            <form onSubmit={handleSaveOrg} className="card-industrial p-4 space-y-3">
              <h3 className="text-xs font-bold text-theme-primary">
                {editingOrg ? L(`Edit Organization #${editingOrg.id}`, `Modifica Organizzazione #${editingOrg.id}`) : L('New Client Organization', 'Nuova Organizzazione Cliente')}
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label htmlFor="settings-field-1" className="block text-xs font-medium text-theme-secondary mb-1">
                    {L('Company Name / Client Name *', 'Ragione Sociale / Nome Cliente *')}
                  </label>
                  <input
                    id="settings-field-1"
                    type="text"
                    required
                    value={orgName}
                    onChange={(e) => setOrgName(e.target.value)}
                    placeholder={L('e.g. Acme Corporation LLC', 'es. Acme Corporation S.r.l.')}
                    className="input-industrial w-full px-2.5 py-1.5 text-xs"
                  />
                </div>
                <div>
                  <label htmlFor="settings-field-2" className="block text-xs font-medium text-theme-secondary mb-1">
                    {L('Contact Email / CISO *', 'Email Contatto / CISO *')}
                  </label>
                  <input
                    id="settings-field-2"
                    type="email"
                    required
                    value={orgEmail}
                    onChange={(e) => setOrgEmail(e.target.value)}
                    placeholder="security@acme.it"
                    className="input-industrial w-full px-2.5 py-1.5 text-xs"
                  />
                </div>
                <div>
                  <label htmlFor="settings-field-3" className="block text-xs font-medium text-theme-secondary mb-1">
                    {L('Industry Sector', 'Settore Industriale')}
                  </label>
                  <input
                    id="settings-field-3"
                    type="text"
                    value={orgIndustry}
                    onChange={(e) => setOrgIndustry(e.target.value)}
                    placeholder={L('Fintech, Healthcare, Industry 4.0...', 'Fintech, Sanità, Industria 4.0...')}
                    className="input-industrial w-full px-2.5 py-1.5 text-xs"
                  />
                </div>
                <div>
                  <label htmlFor="settings-field-4" className="block text-xs font-medium text-theme-secondary mb-1">
                    {L('Default Target Scope (CIDR / Domains)', 'Target Scope Predefinito (CIDR / Domini)')}
                  </label>
                  <input
                    id="settings-field-4"
                    type="text"
                    value={orgScope}
                    onChange={(e) => setOrgScope(e.target.value)}
                    placeholder="192.168.0.0/24, api.acme.it"
                    className="input-industrial w-full px-2.5 py-1.5 text-xs font-mono"
                  />
                </div>
                <div className="md:col-span-2">
                  <label htmlFor="settings-field-5" className="block text-xs font-medium text-theme-secondary mb-1">
                    {L('Operational Notes / Compliance', 'Note Operative / Conformità')}
                  </label>
                  <textarea
                    id="settings-field-5"
                    rows={2}
                    value={orgNotes}
                    onChange={(e) => setOrgNotes(e.target.value)}
                    placeholder={L('PCI-DSS, authorized scope, SOC escalation contacts...', 'PCI-DSS, perimetro autorizzato, contatti SOC di escalation...')}
                    className="input-industrial w-full px-2.5 py-1.5 text-xs"
                  />
                </div>
                <div>
                  <label htmlFor="settings-field-6" className="block text-xs font-medium text-theme-secondary mb-1">
                    {L('Company Logo (PNG, JPEG, WebP or GIF, max 512 KB)', 'Logo Aziendale (PNG, JPEG, WebP o GIF, max 512 KB)')}
                  </label>
                  <input
                    id="settings-field-6"
                    type="file"
                    accept="image/png,image/jpeg,image/webp,image/gif"
                    onChange={(e) => handleLogoUpload(e, 'org')}
                    className="text-xs text-theme-secondary file:mr-2 file:py-1 file:px-2 file:rounded file:border file:border-theme file:text-xs file:bg-subtle file:text-theme-primary cursor-pointer"
                  />
                  {orgLogoBase64 && (
                    <div className="mt-2 flex items-center gap-2">
                      <img src={orgLogoBase64} alt={L('Current logo', 'Logo attuale')} className="h-8 max-w-[8rem] object-contain rounded border border-theme bg-subtle" />
                      <button type="button" onClick={() => setOrgLogoBase64('')} className="btn-secondary px-2 py-1 text-xs text-red-400">
                        {L('Remove Logo', 'Rimuovi Logo')}
                      </button>
                    </div>
                  )}
                </div>
              </div>
              <div className="flex justify-end gap-2 pt-2 border-t border-theme-subtle">
                <button
                  type="button"
                  onClick={() => setIsCreatingOrg(false)}
                  className="btn-secondary px-3 py-1.5 text-xs"
                >
                  {L('Cancel', 'Annulla')}
                </button>
                <button
                  type="submit"
                  className="btn-primary px-3 py-1.5 text-xs font-semibold"
                >
                  {editingOrg ? L('Save Changes', 'Salva Modifiche') : L('Register Organization', 'Registra Organizzazione')}
                </button>
              </div>
            </form>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {organizations.map((org) => (
              <div key={org.id} className="card-industrial p-3.5 flex flex-col justify-between">
                <div>
                  <div className="flex items-start justify-between gap-2 mb-2">
                    <div className="flex items-center space-x-2">
                      {org.logo_url ? (
                        <img src={org.logo_url} alt="" className="w-7 h-7 object-contain rounded border border-theme bg-subtle" />
                      ) : (
                        <div className="w-7 h-7 rounded border border-theme bg-subtle flex items-center justify-center text-theme-accent">
                          <Building2 className="w-4 h-4" />
                        </div>
                      )}
                      <div>
                        <div className="font-bold text-xs text-theme-primary tracking-tight break-words">{org.name}</div>
                        <div className="text-[10px] text-theme-muted font-mono">{org.industry}</div>
                      </div>
                    </div>
                    {canOperate && <div className="flex items-center space-x-1">
                      <button
                        type="button"
                        aria-label={L(`Edit ${org.name}`, `Modifica ${org.name}`)}
                        onClick={() => startEditOrg(org)}
                        className="btn-secondary p-1 text-theme-secondary hover:text-theme-primary"
                        title={L('Edit', 'Modifica')}
                      >
                        <Edit3 className="w-3 h-3" />
                      </button>
                      {isAdmin && <button
                        type="button"
                        aria-label={L(`Delete ${org.name}`, `Elimina ${org.name}`)}
                        onClick={() => promptDeleteOrg(org)}
                        className="btn-secondary p-1 text-red-400 hover:text-red-300"
                        title={L('Delete', 'Elimina')}
                      >
                        <Trash2 className="w-3 h-3" />
                      </button>}
                    </div>}
                  </div>
                  <div className="text-[11px] text-theme-secondary space-y-1 pt-1">
                    <div className="font-mono text-[10px] text-theme-muted truncate">Scope: {org.target_scope}</div>
                    <div className="text-[10px] text-theme-muted truncate">Email: {org.contact_email}</div>
                  </div>
                </div>
                <div className="flex items-center justify-between pt-2.5 mt-2 border-t border-theme-subtle text-[10px] font-mono text-theme-secondary">
                  <span>{org.scans_count || 0} {L('scans', 'scansioni')}</span>
                  <span className="text-red-400 font-bold">{org.open_vulns_count || 0} {L('open findings', 'finding aperti')}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* SECTION 2: BRANDING */}
      {activeSection === 'branding' && isAdmin && (
        <form onSubmit={handleSaveBranding} className="card-industrial p-4 space-y-4 max-w-2xl">
          <h2 className="text-xs font-bold uppercase tracking-wider text-theme-secondary">
            {L('MSSP White-Label Customization', 'Personalizzazione White-Label MSSP')}
          </h2>
          <div className="space-y-3">
            <div>
              <label htmlFor="settings-field-7" className="block text-xs font-medium text-theme-secondary mb-1">
                {L('Cybersecurity Firm / MSSP Name', 'Nome Società di Cybersecurity / MSSP')}
              </label>
              <input
                id="settings-field-7"
                type="text"
                value={scannerName}
                onChange={(e) => setScannerName(e.target.value)}
                className="input-industrial w-full px-2.5 py-1.5 text-xs"
              />
            </div>
            <div>
              <label htmlFor="settings-field-8" className="block text-xs font-medium text-theme-secondary mb-1">
                {L('SOC Operations Email', 'Email Operazioni SOC')}
              </label>
              <input
                id="settings-field-8"
                type="email"
                value={scannerEmail}
                onChange={(e) => setScannerEmail(e.target.value)}
                className="input-industrial w-full px-2.5 py-1.5 text-xs"
              />
            </div>
            <div>
              <label htmlFor="settings-field-9" className="block text-xs font-medium text-theme-secondary mb-1">
                {L('Corporate Website', 'Sito Web Istituzionale')}
              </label>
              <input
                id="settings-field-9"
                type="text"
                value={scannerWebsite}
                onChange={(e) => setScannerWebsite(e.target.value)}
                className="input-industrial w-full px-2.5 py-1.5 text-xs"
              />
            </div>
            <div>
              <label htmlFor="settings-field-10" className="block text-xs font-medium text-theme-secondary mb-1">
                {L('Confidential Report Footer', 'Footer Report Riservati')}
              </label>
              <textarea
                id="settings-field-10"
                rows={2}
                value={scannerFooter}
                onChange={(e) => setScannerFooter(e.target.value)}
                className="input-industrial w-full px-2.5 py-1.5 text-xs"
              />
            </div>
            <div>
              <label htmlFor="settings-field-11" className="block text-xs font-medium text-theme-secondary mb-1">
                {L('MSSP Logo (PNG, JPEG, WebP or GIF, max 512 KB)', 'Logo MSSP (PNG, JPEG, WebP o GIF, max 512 KB)')}
              </label>
              <input
                id="settings-field-11"
                type="file"
                accept="image/png,image/jpeg,image/webp,image/gif"
                onChange={(e) => handleLogoUpload(e, 'scanner')}
                className="text-xs text-theme-secondary file:mr-2 file:py-1 file:px-2 file:rounded file:border file:border-theme file:text-xs file:bg-subtle file:text-theme-primary cursor-pointer"
              />
                  {scannerLogoBase64 && (
                    <div className="mt-2 flex items-center gap-2">
                      <img src={scannerLogoBase64} alt={L('Current logo', 'Logo attuale')} className="h-8 max-w-[8rem] object-contain rounded border border-theme bg-subtle" />
                      <button type="button" onClick={() => setScannerLogoBase64('')} className="btn-secondary px-2 py-1 text-xs text-red-400">
                        {L('Remove Logo', 'Rimuovi Logo')}
                      </button>
                    </div>
                  )}
            </div>
          </div>
          <div className="flex justify-end pt-2 border-t border-theme-subtle">
            <button type="submit" disabled={!profileLoaded} className="btn-primary px-4 py-1.5 text-xs font-semibold disabled:opacity-50">
              {brandingSaved ? L('Saved!', 'Salvato!') : L('Save Branding Settings', 'Salva Impostazioni Branding')}
            </button>
          </div>
        </form>
      )}

      {/* SECTION 3: AI CONFIG */}
      {activeSection === 'ai' && isAdmin && (
        <div className="card-industrial p-4 space-y-4 max-w-2xl">
          <h2 className="text-xs font-bold uppercase tracking-wider text-theme-secondary">
            {L('AI Purple Team Engine Configuration', 'Configurazione Motore AI Purple Team')}
          </h2>
          <div className="space-y-3">
            <div>
              <label htmlFor="settings-field-12" className="block text-xs font-medium text-theme-secondary mb-1">
                {L('AI Provider', 'Provider AI')}
              </label>
              <select
                id="settings-field-12"
                value={aiProvider}
                onChange={(e) => handleAiProviderChange(e.target.value)}
                className="input-industrial w-full px-2.5 py-1.5 text-xs"
              >
                <option value="offline" className="bg-panel text-theme-primary">{L('Offline Heuristic Engine (Zero External Data)', 'Motore Euristico Offline (Zero Dati Esterni)')}</option>
                <option value="gemini" className="bg-panel text-theme-primary">{L('Google Gemini (Recommended)', 'Google Gemini (Consigliato)')}</option>
                <option value="openai" className="bg-panel text-theme-primary">OpenAI</option>
                <option value="anthropic" className="bg-panel text-theme-primary">Anthropic Claude</option>
                <option value="ollama" className="bg-panel text-theme-primary">{L('Ollama (Local Offline)', 'Ollama (Locale Offline)')}</option>
              </select>
            </div>
            <div>
              <div className="flex items-center justify-between mb-1">
                <label htmlFor="ai-api-key" className="block text-xs font-medium text-theme-secondary">
                  API Key
                </label>
                {hasSavedAiKey && (
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-950/30 border border-emerald-600/50 text-emerald-400">
                    {L('Saved:', 'Salvata:')} {maskedAiKey || '****'}
                  </span>
                )}
              </div>
              <div className="flex items-center space-x-2">
                <input
                  id="ai-api-key"
                  type="password"
                  autoComplete="off"
                  value={aiApiKey}
                  onChange={(e) => setAiApiKey(e.target.value)}
                  placeholder={
                    hasSavedAiKey && !needsAiKey
                      ? L('Leave blank to keep stored key, or enter a new key', 'Lascia vuoto per mantenere la chiave o inseriscine una nuova')
                      : 'sk-... / AIza...'
                  }
                  className="input-industrial w-full px-2.5 py-1.5 text-xs font-mono"
                />
                {hasSavedAiKey && (
                  <button
                    type="button"
                    onClick={promptClearAiApiKey}
                    className="btn-secondary px-2.5 py-1.5 text-xs text-red-400 hover:text-red-300 hover:border-red-500/60 flex items-center space-x-1 shrink-0"
                    title={L('Delete saved AI API key', 'Elimina chiave API salvata')}
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    <span>{L('Remove Key', 'Elimina')}</span>
                  </button>
                )}
              </div>
              {needsAiKey && hasSavedAiKey && (
                <p className="text-[11px] text-amber-400 mt-1">
                  {L(
                    'The saved key belongs to the previous provider or address: type the key for the new one.',
                    'La chiave salvata appartiene al provider o indirizzo precedente: inserisci quella per il nuovo.'
                  )}
                </p>
              )}
            </div>
            <div>
              <label htmlFor="settings-field-13" className="block text-xs font-medium text-theme-secondary mb-1">
                {L('Model (blank = default of the provider)', 'Modello (vuoto = predefinito del provider)')}
              </label>
              <input
                id="settings-field-13"
                type="text"
                value={aiModel}
                onChange={(e) => setAiModel(e.target.value)}
                placeholder={{ gemini: 'gemini-2.5-flash', openai: 'gpt-4o', anthropic: 'claude-opus-5-6', ollama: 'llama3' }[aiProvider] || ''}
                className="input-industrial w-full px-2.5 py-1.5 text-xs font-mono"
              />
            </div>
            {aiProvider === 'ollama' && (
              <div>
                <label htmlFor="settings-field-14" className="block text-xs font-medium text-theme-secondary mb-1">
                  Base URL Ollama
                </label>
                <input
                  id="settings-field-14"
                  type="text"
                  value={aiBaseUrl}
                  onChange={(e) => setAiBaseUrl(e.target.value)}
                  placeholder="http://localhost:11434/v1"
                  className="input-industrial w-full px-2.5 py-1.5 text-xs font-mono"
                />
              </div>
            )}
          </div>

          {aiTestResult && (
            <div role="status" className={`p-2.5 rounded border text-xs flex items-center gap-2 ${aiTestResult.success ? 'bg-emerald-950/20 border-emerald-500/40 text-emerald-400' : 'bg-red-950/20 border-red-500/40 text-red-400'}`}>
              {aiTestResult.success ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <AlertCircle className="w-4 h-4 shrink-0" />}
              <span>{aiTestResult.message}</span>
            </div>
          )}

          <div className="flex justify-between items-center pt-2 border-t border-theme-subtle">
            <button
              type="button"
              onClick={handleTestAI}
              disabled={isTestingAI || !profileLoaded}
              className="disabled:opacity-50 btn-secondary px-3 py-1.5 text-xs font-medium flex items-center space-x-1.5"
            >
              {isTestingAI && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              <span>{isTestingAI ? L('Testing...', 'Test in corso...') : L('Test Connection', 'Testa Connessione')}</span>
            </button>
            <button
              type="button"
              disabled={!profileLoaded}
              onClick={handleSaveAIConfig}
              className="disabled:opacity-50 btn-primary px-4 py-1.5 text-xs font-semibold"
            >
              {L('Save Configuration', 'Salva Configurazione')}
            </button>
          </div>
        </div>
      )}

      {activeSection === 'notifications' && isAdmin && <NotificationSettings profile={scannerProfile} onSaved={onRefreshData} />}

      {/* SECTION 4: ENGINES */}
      {activeSection === 'engines' && (
        <div className="space-y-4 max-w-2xl">
          <div className="card-industrial p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-xs font-bold uppercase tracking-wider text-theme-secondary">
                {L('Scanning Engines Status', 'Stato Motori di Scansione')}
              </h2>
              {isAdmin && engineStatusLoaded && (!engineStatus.nmap.available ||
                !engineStatus.nuclei.available ||
                !engineStatus.zap?.available ||
                !engineStatus.tor?.installed ||
                !engineStatus.subfinder?.available ||
                !engineStatus.httpx?.available ||
                !engineStatus.feroxbuster?.available ||
                !engineStatus.subzy?.available) && (
                <button
                  type="button"
                  onClick={() => handleInstallEngine('all')}
                  disabled={installingEngine !== null || Boolean(engineStatus.bootstrap?.running)}
                  className="btn-primary px-3 py-1 text-xs font-semibold flex items-center space-x-1.5 disabled:opacity-50"
                >
                  {(installingEngine === 'all' || engineStatus.bootstrap?.running) && (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  )}
                  <span>
                    {engineStatus.bootstrap?.running
                      ? L('Auto-Installing Missing...', 'Installazione Automatica...')
                      : L('Auto-Install Missing Engines', 'Installa Motori Mancanti')}
                  </span>
                </button>
              )}
            </div>

            {!engineStatusLoaded && (
              <p role="alert" className="text-xs text-amber-400">
                {L('Engine status not available: what is shown below is not verified.', 'Stato dei motori non disponibile: quanto mostrato sotto non è verificato.')}
              </p>
            )}

            {engineStatus.bootstrap?.running && (
              <div className="p-2.5 rounded border border-theme-accent/50 bg-subtle text-xs text-theme-primary flex items-center space-x-2">
                <Loader2 className="w-4 h-4 animate-spin text-theme-accent shrink-0" />
                <span>
                  {L(
                    'First-launch auto-setup is downloading and configuring missing engines in the background (Nmap / Nuclei / OWASP ZAP + Java 17 JRE / Tor Onion Engine)...',
                    'Configurazione automatica iniziale in corso in background per i motori mancanti (Nmap / Nuclei / OWASP ZAP + Java 17 JRE / Tor Onion Engine)...'
                  )}
                </span>
              </div>
            )}

            <div className="space-y-2">
              <div className="p-3 rounded border border-theme bg-subtle flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div>
                  <div className="text-xs font-bold text-theme-primary">Nmap Engine</div>
                  <div className="text-[11px] text-theme-secondary">
                    {engineStatus.nmap.available
                      ? `${L('Version:', 'Versione:')} ${engineStatus.nmap.version || L('Detected', 'Rilevato')} • ${engineStatus.nmap.scripts_count} ${L('NSE scripts', 'script NSE')}`
                      : (engineStatus.bootstrap?.engines?.nmap?.message || L('Not installed — auto-installs portable Nmap & NSE scripts', 'Non installato — scarica automaticamente Nmap + script NSE'))}
                  </div>
                </div>
                <div className="flex items-center space-x-2 shrink-0">
                  <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded border ${
                    engineStatus.nmap.available
                      ? 'bg-emerald-950/30 border-emerald-600 text-emerald-400'
                      : engineStatus.bootstrap?.engines?.nmap?.status === 'installing'
                      ? 'bg-sky-950/30 border-sky-600 text-sky-400'
                      : 'bg-red-950/30 border-red-600 text-red-400'
                  }`}>
                    {engineStatus.nmap.available
                      ? L('AVAILABLE', 'DISPONIBILE')
                      : engineStatus.bootstrap?.engines?.nmap?.status === 'installing'
                      ? L('INSTALLING...', 'INSTALLAZIONE...')
                      : L('NOT FOUND', 'NON TROVATO')}
                  </span>
                  {isAdmin && !engineStatus.nmap.available && (
                    <button
                      type="button"
                      onClick={() => handleInstallEngine('nmap')}
                      disabled={installingEngine !== null}
                      className="btn-primary px-2.5 py-1 text-xs flex items-center space-x-1 disabled:opacity-50"
                    >
                      {installingEngine === 'nmap' && <Loader2 className="w-3 h-3 animate-spin" />}
                      <span>{installingEngine === 'nmap' ? L('Installing...', 'Installazione...') : L('Install Nmap', 'Installa Nmap')}</span>
                    </button>
                  )}
                </div>
              </div>

              <div className="p-3 rounded border border-theme bg-subtle flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div>
                  <div className="text-xs font-bold text-theme-primary">Nuclei Template Engine</div>
                  <div className="text-[11px] text-theme-secondary">
                    {engineStatus.nuclei.available
                      ? `${L('Version:', 'Versione:')} ${engineStatus.nuclei.version || L('Active', 'Attivo')}`
                      : (engineStatus.bootstrap?.engines?.nuclei?.message || L('Not installed — auto-installs latest binary', 'Non installato — scarica automaticamente'))}
                  </div>
                </div>
                <div className="flex items-center space-x-2 shrink-0">
                  <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded border ${
                    engineStatus.nuclei.available
                      ? 'bg-emerald-950/30 border-emerald-600 text-emerald-400'
                      : engineStatus.bootstrap?.engines?.nuclei?.status === 'installing'
                      ? 'bg-sky-950/30 border-sky-600 text-sky-400'
                      : 'bg-amber-950/30 border-amber-600 text-amber-400'
                  }`}>
                    {engineStatus.nuclei.available
                      ? L('ACTIVE', 'ATTIVO')
                      : engineStatus.bootstrap?.engines?.nuclei?.status === 'installing'
                      ? L('INSTALLING...', 'INSTALLAZIONE...')
                      : L('NOT CONFIGURED', 'NON CONFIGURATO')}
                  </span>
                  {isAdmin && !engineStatus.nuclei.available && (
                    <button
                      type="button"
                      onClick={() => handleInstallEngine('nuclei')}
                      disabled={installingEngine !== null}
                      className="btn-primary px-2.5 py-1 text-xs flex items-center space-x-1 disabled:opacity-50"
                    >
                      {installingEngine === 'nuclei' && <Loader2 className="w-3 h-3 animate-spin" />}
                      <span>{installingEngine === 'nuclei' ? L('Installing...', 'Installazione...') : L('Install Nuclei', 'Installa Nuclei')}</span>
                    </button>
                  )}
                </div>
              </div>

              <div className="p-3 rounded border border-theme bg-subtle flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div>
                  <div className="text-xs font-bold text-theme-primary">OWASP ZAP Web Scanner</div>
                  <div className="text-[11px] text-theme-secondary">
                    {engineStatus.zap?.available
                      ? `${engineStatus.zap.version || 'OWASP ZAP'} • ${L('Cross-engine deduplication enabled', 'Deduplicazione integrata con Nuclei/Nmap attiva')}`
                      : (engineStatus.bootstrap?.engines?.zap?.message || L('Not detected — auto-installs OWASP ZAP + portable JRE 17 in bin/', 'Non rilevato — scarica automaticamente OWASP ZAP + JRE 17 in bin/'))}
                  </div>
                </div>
                <div className="flex items-center space-x-2 shrink-0">
                  <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded border ${
                    engineStatus.zap?.available
                      ? 'bg-emerald-950/30 border-emerald-600 text-emerald-400'
                      : engineStatus.bootstrap?.engines?.zap?.status === 'installing'
                      ? 'bg-sky-950/30 border-sky-600 text-sky-400'
                      : 'bg-amber-950/30 border-amber-600 text-amber-400'
                  }`}>
                    {engineStatus.zap?.available
                      ? L('ACTIVE', 'ATTIVO')
                      : engineStatus.bootstrap?.engines?.zap?.status === 'installing'
                      ? L('INSTALLING...', 'INSTALLAZIONE...')
                      : L('NOT CONFIGURED', 'NON CONFIGURATO')}
                  </span>
                  {isAdmin && !engineStatus.zap?.available && (
                    <button
                      type="button"
                      onClick={() => handleInstallEngine('zap')}
                      disabled={installingEngine !== null}
                      className="btn-primary px-2.5 py-1 text-xs flex items-center space-x-1 disabled:opacity-50"
                    >
                      {installingEngine === 'zap' && <Loader2 className="w-3 h-3 animate-spin" />}
                      <span>{installingEngine === 'zap' ? L('Installing...', 'Installazione...') : L('Install OWASP ZAP', 'Installa OWASP ZAP')}</span>
                    </button>
                  )}
                </div>
              </div>

              <div className="p-3 rounded border border-theme bg-subtle flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div>
                  <div className="text-xs font-bold text-theme-primary flex items-center space-x-1.5">
                    <ShieldCheck className="w-3.5 h-3.5 text-purple-400" />
                    <span>Tor Onion Routing Engine (SOCKS5h)</span>
                  </div>
                  <div className="text-[11px] text-theme-secondary">
                    {engineStatus.tor?.installed
                      ? `${L('Version:', 'Versione:')} ${engineStatus.tor.version || 'Tor Expert Bundle'} • ${engineStatus.tor.running ? `${L('Running', 'In funzione')} (${engineStatus.tor.proxy_url})` : L('Ready on demand (127.0.0.1:19050)', 'Pronto su richiesta (127.0.0.1:19050)')}`
                      : (engineStatus.bootstrap?.engines?.tor?.message || L('Embedded Tor Expert Bundle — auto-installs in bin/tor/ for Onion Routing & .onion scanning', 'Tor Expert Bundle integrato — scaricato automaticamente in bin/tor/ per Onion Routing e .onion'))}
                    {torExitInfo?.ip && (
                      <span className="ml-2 font-mono text-emerald-400">
                        • Exit IP: {torExitInfo.ip} {torExitInfo.is_tor ? '(Tor Verified)' : ''}
                      </span>
                    )}
                  </div>
                </div>
                <div className="flex items-center space-x-2 shrink-0 flex-wrap gap-y-1">
                  <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded border ${
                    engineStatus.tor?.running
                      ? 'bg-purple-950/40 border-purple-500 text-purple-300'
                      : engineStatus.tor?.installed
                      ? 'bg-emerald-950/30 border-emerald-600 text-emerald-400'
                      : engineStatus.bootstrap?.engines?.tor?.status === 'installing'
                      ? 'bg-sky-950/30 border-sky-600 text-sky-400'
                      : 'bg-subtle border-theme text-theme-muted'
                  }`}>
                    {engineStatus.tor?.running
                      ? L('CIRCUIT ACTIVE', 'CIRCUITO ATTIVO')
                      : engineStatus.tor?.installed
                      ? L('INSTALLED', 'INSTALLATO')
                      : engineStatus.bootstrap?.engines?.tor?.status === 'installing'
                      ? L('INSTALLING...', 'INSTALLAZIONE...')
                      : L('NOT INSTALLED', 'NON INSTALLATO')}
                  </span>
                  {!isAdmin ? null : !engineStatus.tor?.installed ? (
                    <button
                      type="button"
                      onClick={() => handleInstallEngine('tor')}
                      disabled={installingEngine !== null}
                      className="btn-primary px-2.5 py-1 text-xs flex items-center space-x-1 disabled:opacity-50"
                    >
                      {installingEngine === 'tor' && <Loader2 className="w-3 h-3 animate-spin" />}
                      <span>{installingEngine === 'tor' ? L('Installing...', 'Installazione...') : L('Install Tor', 'Installa Tor')}</span>
                    </button>
                  ) : (
                    <>
                      {!engineStatus.tor?.running ? (
                        <button
                          type="button"
                          onClick={() => handleTorAction('start')}
                          disabled={torBusyAction !== null}
                          className="btn-primary px-2.5 py-1 text-xs flex items-center space-x-1 disabled:opacity-50"
                        >
                          {torBusyAction === 'start' && <Loader2 className="w-3 h-3 animate-spin" />}
                          <span>{L('Start & Verify', 'Avvia e Verifica')}</span>
                        </button>
                      ) : (
                        <>
                          <button
                            type="button"
                            onClick={() => handleTorAction('rotate')}
                            disabled={torBusyAction !== null}
                            className="px-2.5 py-1 text-xs rounded border border-purple-500/60 bg-purple-950/30 text-purple-200 hover:bg-purple-900/40 flex items-center space-x-1 disabled:opacity-50"
                          >
                            {torBusyAction === 'rotate' ? <Loader2 className="w-3 h-3 animate-spin" /> : <RefreshCw className="w-3 h-3" />}
                            <span>{L('New Circuit', 'Nuovo Circuito')}</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => handleTorAction('stop')}
                            disabled={torBusyAction !== null}
                            className="px-2.5 py-1 text-xs rounded border border-theme bg-panel text-theme-secondary hover:text-theme-primary disabled:opacity-50"
                          >
                            {torBusyAction === 'stop' ? L('Stopping...', 'Arresto...') : L('Stop', 'Ferma')}
                          </button>
                        </>
                      )}
                    </>
                  )}
                </div>
              </div>

              {[
                {
                  key: 'subfinder' as const,
                  title: 'Subfinder Engine (SubRaptor)',
                  desc: L('Passive subdomain enumeration aggregator source', 'Sorgente passiva ad alte prestazioni per sottodomini'),
                  statusObj: engineStatus.subfinder,
                  bootObj: engineStatus.bootstrap?.engines?.subfinder,
                  installLabel: L('Install Subfinder', 'Installa Subfinder'),
                },
                {
                  key: 'httpx' as const,
                  title: 'ProjectDiscovery httpx',
                  desc: L('Fast live HTTP/S probing & technology fingerprinting', 'Verifica live HTTP/S e detection stack tecnologico'),
                  statusObj: engineStatus.httpx,
                  bootObj: engineStatus.bootstrap?.engines?.httpx,
                  installLabel: L('Install httpx', 'Installa httpx'),
                },
                {
                  key: 'feroxbuster' as const,
                  title: 'Feroxbuster Directory Scanner',
                  desc: L('High-speed content & directory discovery with wildcard filter', 'Enumerazione directory ad alta velocità con filtro wildcard'),
                  statusObj: engineStatus.feroxbuster,
                  bootObj: engineStatus.bootstrap?.engines?.feroxbuster,
                  installLabel: L('Install Feroxbuster', 'Installa Feroxbuster'),
                },
                {
                  key: 'subzy' as const,
                  title: 'Subzy / Takeover Fingerprints DB',
                  desc: L('76+ dangling CNAME Subdomain Takeover signatures', 'Database firme Subdomain Takeover (can-i-take-over-xyz)'),
                  statusObj: engineStatus.subzy,
                  bootObj: engineStatus.bootstrap?.engines?.subzy,
                  installLabel: L('Install Takeover DB', 'Installa Takeover DB'),
                },
              ].map((eng) => (
                <div key={eng.key} className="p-3 rounded border border-theme bg-subtle flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div>
                    <div className="text-xs font-bold text-theme-primary">{eng.title}</div>
                    <div className="text-[11px] text-theme-secondary">
                      {eng.statusObj?.available
                        ? `${L('Version:', 'Versione:')} ${eng.statusObj.version || L('Ready', 'Pronto')}`
                        : (eng.bootObj?.message || eng.desc)}
                    </div>
                  </div>
                  <div className="flex items-center space-x-2 shrink-0">
                    <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded border ${
                      eng.statusObj?.available
                        ? 'bg-emerald-950/30 border-emerald-600 text-emerald-400'
                        : eng.bootObj?.status === 'installing'
                        ? 'bg-sky-950/30 border-sky-600 text-sky-400'
                        : 'bg-amber-950/30 border-amber-600 text-amber-400'
                    }`}>
                      {eng.statusObj?.available
                        ? L('ACTIVE', 'ATTIVO')
                        : eng.bootObj?.status === 'installing'
                        ? L('INSTALLING...', 'INSTALLAZIONE...')
                        : L('NOT CONFIGURED', 'NON CONFIGURATO')}
                    </span>
                    {isAdmin && !eng.statusObj?.available && (
                      <button
                        type="button"
                        onClick={() => handleInstallEngine(eng.key)}
                        disabled={installingEngine !== null}
                        className="btn-primary px-2.5 py-1 text-xs flex items-center space-x-1 disabled:opacity-50"
                      >
                        {installingEngine === eng.key && <Loader2 className="w-3 h-3 animate-spin" />}
                        <span>{installingEngine === eng.key ? L('Installing...', 'Installazione...') : eng.installLabel}</span>
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
            {engineInstallResult && (
              <div className="p-2 rounded bg-subtle text-xs font-mono text-theme-secondary border border-theme">
                {engineInstallResult}
              </div>
            )}
          </div>
        </div>
      )}

      {/* SECTION 5: SECURITY & 2FA ADMIN */}
      {activeSection === 'security' && (
        <div className="space-y-4 max-w-5xl">
          {/* 2FA Card */}
          <div className="card-industrial p-4 space-y-3">
            <div className="flex items-center gap-3 justify-between border-b border-theme-subtle pb-2">
              <div>
                <h2 className="text-xs font-bold uppercase tracking-wider text-theme-secondary flex items-center space-x-2">
                  <Lock className="w-3.5 h-3.5 text-theme-accent" />
                  <span>{L('Two-Factor Authentication (2FA TOTP RFC 6238)', 'Autenticazione a Due Fattori (2FA TOTP RFC 6238)')}</span>
                </h2>
                <p className="text-xs text-theme-muted mt-0.5">
                  {L(
                    'Protect your account by requiring a time-based code generated in Google Authenticator, Authy, or Microsoft Authenticator.',
                    "Proteggi il tuo account richiedendo un codice temporaneo generato su Google Authenticator, Authy o Microsoft Authenticator."
                  )}
                </p>
              </div>
              <div>
                <span className={`text-[11px] font-mono font-bold px-2 py-0.5 rounded border ${twoFactorEnabled ? 'bg-emerald-950/30 border-emerald-600 text-emerald-400' : 'bg-subtle border-theme text-theme-muted'}`}>
                  {twoFactorEnabled ? L('2FA ACTIVE', '2FA ATTIVO') : L('DISABLED', 'DISATTIVATO')}
                </span>
              </div>
            </div>

            {!twoFactorEnabled ? (
              <div className="space-y-4 pt-1">
                {!setupData ? (
                  <div>
                    <button
                      type="button"
                      onClick={handleStart2FASetup}
                      disabled={isSettingUp2FA}
                      className="btn-primary flex items-center space-x-2 px-3.5 py-2 text-xs font-semibold"
                    >
                      {isSettingUp2FA ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <KeyRound className="w-3.5 h-3.5" />}
                      <span>{L('Configure Authenticator App (2FA TOTP)', 'Configura App di Autenticazione (2FA TOTP)')}</span>
                    </button>
                  </div>
                ) : (
                  <div className="p-4 rounded border border-theme bg-subtle space-y-4">
                    <div className="text-xs font-bold text-theme-primary">
                      {L('1. Scan the QR Code with your authenticator app:', '1. Scansiona il QR Code con la tua app di autenticazione:')}
                    </div>

                    <div className="flex flex-col sm:flex-row items-center gap-4">
                                            <div className="w-44 h-44 p-2 bg-white rounded border border-theme shrink-0 flex items-center justify-center">
                        {/* As an image: markup inside an SVG image cannot run */}
                        <img
                          src={setupData.qr_svg.startsWith('data:') ? setupData.qr_svg : `data:image/svg+xml;charset=utf-8,${encodeURIComponent(setupData.qr_svg)}`}
                          alt={L('QR code for the authenticator app', "Codice QR per l'app di autenticazione")}
                          className="w-full h-full object-contain"
                        />
                      </div>

                      <div className="space-y-2 text-xs">
                        <p className="text-theme-secondary leading-relaxed">
                          {L(
                            'If you cannot scan the QR code, enter the secret Base32 key manually:',
                            'Se non puoi scansionare il codice QR, inserisci manualmente la chiave Base32 segreta:'
                          )}
                        </p>
                        <div className="flex items-center space-x-2">
                          <code className="break-all p-1.5 rounded bg-panel border border-theme text-theme-primary font-mono text-xs select-all">
                            {setupData.secret}
                          </code>
                          <button
                            type="button"
                            onClick={async () => {
                              if (!(await copyText(setupData.secret))) {
                                showToast(L('Copy failed: select the key by hand.', 'Copia non riuscita: seleziona la chiave a mano.'), 'warning');
                                return;
                              }
                              setIsCopiedSecret(true);
                              setTimeout(() => setIsCopiedSecret(false), 2000);
                              showToast(L('Base32 key copied.', 'Chiave Base32 copiata.'), 'info');
                            }}
                            className="btn-secondary p-1.5"
                            title={L('Copy key', 'Copia chiave')}
                            aria-label={L('Copy key', 'Copia chiave')}
                          >
                            <Copy className="w-3.5 h-3.5" />
                          </button>
                        </div>
                        {isCopiedSecret && <span className="text-[10px] text-emerald-400 font-mono">{L('Copied!', 'Copiata!')}</span>}
                      </div>
                    </div>

                    <form onSubmit={handleConfirm2FA} className="pt-2 border-t border-theme-subtle space-y-2">
                      <label htmlFor="totp-confirm" className="block text-xs font-semibold text-theme-primary">
                        {L("2. Enter the 6-digit code to confirm activation:", "2. Inserisci il codice a 6 cifre per confermare l'attivazione:")}
                      </label>
                      <div className="flex items-center space-x-2 max-w-xs">
                        <input
                          id="totp-confirm"
                          type="text"
                          inputMode="numeric"
                          autoComplete="one-time-code"
                          maxLength={6}
                          value={totpVerifyCode}
                          onChange={(e) => setTotpVerifyCode(e.target.value.replace(/\D/g, ''))}
                          placeholder="000000"
                          className="input-industrial px-3 py-1.5 text-center font-mono text-sm tracking-wider w-36"
                          required
                        />
                        <button type="submit" className="btn-primary px-3 py-1.5 text-xs font-semibold">
                          {L('Enable 2FA', 'Attiva 2FA')}
                        </button>
                      </div>
                    </form>
                  </div>
                )}
              </div>
            ) : (
              <form onSubmit={handleDisable2FA} className="space-y-3 pt-2">
                <p className="text-xs text-theme-secondary">
                  {L(
                    "Your account is currently protected with 2FA TOTP. To disable it, enter your password and the current 6-digit OTP code:",
                    "Il tuo account è attualmente protetto con 2FA TOTP. Per disattivarlo, inserisci la tua password e il codice OTP corrente:"
                  )}
                </p>
                <div className="flex flex-wrap items-center gap-2 max-w-md">
                  <input
                    type="password"
                    value={disablePassword}
                    onChange={(e) => setDisablePassword(e.target.value)}
                    placeholder={L('Your password', 'La tua password')}
                    aria-label={L('Your password', 'La tua password')}
                    autoComplete="current-password"
                    className="input-industrial px-3 py-1.5 text-xs flex-1 min-w-[160px]"
                    required
                  />
                  <input
                    type="text"
                    maxLength={6}
                    inputMode="numeric"
                    aria-label={L('6-digit code', 'Codice a 6 cifre')}
                    autoComplete="one-time-code"
                    value={disableTotpCode}
                    onChange={(e) => setDisableTotpCode(e.target.value.replace(/\D/g, ''))}
                    placeholder="000000"
                    className="input-industrial px-3 py-1.5 text-center font-mono text-xs tracking-wider w-24"
                    required
                  />
                  <button
                    type="submit"
                    className="px-3 py-1.5 text-xs font-semibold bg-red-600 hover:bg-red-700 text-white rounded"
                  >
                    {L('Disable 2FA', 'Disabilita 2FA')}
                  </button>
                </div>
              </form>
            )}
          </div>

          {/* Change Password Card */}
          <form onSubmit={handleChangePassword} className="card-industrial p-4 space-y-3">
            <h2 className="text-xs font-bold uppercase tracking-wider text-theme-secondary flex items-center space-x-2">
              <KeyRound className="w-3.5 h-3.5 text-theme-accent" />
              <span>{L('Change Your Password', 'Cambia la Tua Password')}</span>
            </h2>

            <div className="space-y-2.5 max-w-sm">
              <div>
                <label htmlFor="settings-field-15" className="block text-xs font-medium text-theme-secondary mb-1">
                  {L('Current Password', 'Password Attuale')}
                </label>
                <input
                  id="settings-field-15"
                  type="password"
                  autoComplete="current-password"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  placeholder="••••••••"
                  className="input-industrial w-full px-2.5 py-1.5 text-xs"
                  required
                />
              </div>

              <div>
                <label htmlFor="settings-field-16" className="block text-xs font-medium text-theme-secondary mb-1">
                  {L(`New Password (min ${MIN_PASSWORD_LENGTH} characters)`, `Nuova Password (min ${MIN_PASSWORD_LENGTH} caratteri)`)}
                </label>
                <input
                  id="settings-field-16"
                  type="password"
                  autoComplete="new-password"
                  minLength={MIN_PASSWORD_LENGTH}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder={L('New secure password', 'Nuova password sicura')}
                  className="input-industrial w-full px-2.5 py-1.5 text-xs"
                  required
                />
              </div>

              <div>
                <label htmlFor="settings-field-17" className="block text-xs font-medium text-theme-secondary mb-1">
                  {L('Confirm New Password', 'Conferma Nuova Password')}
                </label>
                <input
                  id="settings-field-17"
                  type="password"
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder={L('Repeat new password', 'Ripeti nuova password')}
                  className="input-industrial w-full px-2.5 py-1.5 text-xs"
                  required
                />
              </div>
            </div>

            <div className="pt-2">
              <button
                type="submit"
                disabled={isChangingPassword}
                className="btn-primary px-4 py-1.5 text-xs font-semibold"
              >
                {isChangingPassword ? L('Saving...', 'Salvataggio...') : L('Update Password', 'Aggiorna Password')}
              </button>
            </div>
          </form>

          {isAdmin && (
            <>
              <UsersPanel currentUsername={currentUser?.username} onChanged={refreshAudit} />
              <AuditLogPanel refreshKey={auditRefresh} />
            </>
          )}
        </div>
      )}

      {/* SECTION 6: DATABASE & RESET */}
      {activeSection === 'database' && isAdmin && (
        <div className="card-industrial p-4 space-y-4 max-w-2xl">
          <h2 className="text-xs font-bold uppercase tracking-wider text-theme-secondary flex items-center space-x-2">
            <Database className="w-3.5 h-3.5 text-theme-accent" />
            <span>{L('Data Management, Maintenance & Reset', 'Gestione Dati, Manutenzione & Reset')}</span>
          </h2>

          <p className="text-xs text-theme-secondary leading-relaxed">
            {L(
              'Clear operational scan data or load demo sample data. Make a backup first: deletions cannot be undone.',
              'Azzera i dati operativi di scansione o carica dati dimostrativi. Fai prima un backup: le eliminazioni non si possono annullare.'
            )}
          </p>

          <div className="space-y-3 pt-1">
            <div className="p-3 rounded border border-theme bg-subtle flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <div className="text-xs font-bold text-theme-primary">{L('Load Demo Organizations', 'Carica Organizzazioni Demo')}</div>
                <div className="text-[11px] text-theme-secondary">
                  {L(
                    'Adds the sample client organizations. Existing data is not touched.',
                    'Aggiunge le organizzazioni cliente di esempio. I dati esistenti non vengono toccati.'
                  )}
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  setConfirmModal({
                    isOpen: true,
                    title: L('Load Demo Organizations', 'Carica Organizzazioni Demo'),
                    description: L(
                      'The sample organizations will be added to the ones already present.',
                      'Le organizzazioni di esempio verranno aggiunte a quelle già presenti.'
                    ),
                    confirmText: L('Load Demo', 'Carica Demo'),
                    isDestructive: false,
                    action: async () => {
                      await api.seedDemoData();
                      await onRefreshData();
                      showToast(L('Demo organizations added.', 'Organizzazioni demo aggiunte.'), 'success');
                    },
                  });
                }}
                className="btn-secondary px-3 py-1.5 text-xs font-semibold shrink-0"
              >
                {L('Load Demo', 'Carica Demo')}
              </button>
            </div>

            <div className="p-3 rounded border border-red-500/30 bg-red-950/10 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <div className="text-xs font-bold text-theme-primary">{L('Clear Scans & Results', 'Svuota Scansioni & Risultati')}</div>
                <div className="text-[11px] text-theme-secondary">
                  {L(
                    'Deletes all scans, findings, logs, and reports, keeping client organizations, schedules, probes and settings.',
                    'Elimina tutte le scansioni, i finding, i log e i report, mantenendo organizzazioni clienti, pianificazioni, sonde e impostazioni.'
                  )}
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  setConfirmModal({
                    isOpen: true,
                    title: L('Delete Scans & Operational Data', 'Elimina Scansioni & Dati Operativi'),
                    description: L(
                      'All scans, findings and reports will be permanently removed; scans in progress are stopped. Schedules stay active and will create new scans.',
                      'Tutte le scansioni, i finding e i report verranno rimossi definitivamente; le scansioni in corso vengono fermate. Le pianificazioni restano attive e creeranno nuove scansioni.'
                    ),
                    confirmText: L('Clear Scans', 'Svuota Scansioni'),
                    isDestructive: true,
                    action: async () => {
                      await api.resetAllData(false);
                      await onRefreshData();
                      showToast(L('All scans and findings have been deleted.', 'Tutte le scansioni e i finding sono stati eliminati.'), 'info');
                    },
                  });
                }}
                className="px-3 py-1.5 text-xs font-semibold rounded bg-red-950/60 hover:bg-red-900 border border-red-800 text-red-300 shrink-0"
              >
                {L('Clear Scans', 'Svuota Scansioni')}
              </button>
            </div>

            <div className="p-3 rounded border border-red-500/50 bg-red-950/20 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <div className="text-xs font-bold text-red-400">{L('Total Database Reset', 'Reset Totale Database')}</div>
                <div className="text-[11px] text-theme-secondary">
                  {L(
                    'Completely wipes the entire database (organizations, scans, findings, reports, schedules, probes and cloud profiles). Users and settings stay.',
                    "Azzera completamente l'intero archivio (organizzazioni, scansioni, finding, report, pianificazioni, sonde e profili cloud). Utenti e impostazioni restano."
                  )}
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  setConfirmModal({
                    isOpen: true,
                    title: L('WARNING: Complete Database Reset', 'ATTENZIONE: Reset Completo del Database'),
                    description: L(
                      'You are about to delete ALL organizations, scans, reports, schedules, remote probes and cloud profiles. This operation cannot be undone.',
                      'Stai per eliminare TUTTE le organizzazioni, scansioni, report, pianificazioni, sonde remote e profili cloud. Questa operazione non può essere annullata.'
                    ),
                    confirmText: L('Reset All', 'Azzera Tutto'),
                    isDestructive: true,
                    action: async () => {
                      await api.resetAllData(true);
                      await onRefreshData();
                      showToast(L('Database completely emptied.', 'Database completamente svuotato.'), 'info');
                    },
                  });
                }}
                className="px-3 py-1.5 text-xs font-semibold rounded bg-red-600 hover:bg-red-700 text-white shrink-0"
              >
                {L('Full Reset', 'Reset Completo')}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* SECTION 7: REMOTE PROBES */}
      {activeSection === 'probes' && (
        <div className="space-y-4">
          {/* Outbound Pull Architecture Info Card */}
          <div className="card-industrial p-4 flex flex-col md:flex-row md:items-center justify-between gap-4 border-l-4 border-l-theme-accent">
            <div className="space-y-1 max-w-3xl">
              <div className="flex items-center space-x-2 text-xs font-bold uppercase tracking-wider text-theme-accent">
                <Radio className="w-4 h-4" />
                <span>{L('Outbound Pull Remote Probes Architecture', 'Architettura Sonde Remote Outbound Pull')}</span>
              </div>
              <h2 className="text-sm font-bold text-theme-primary">
                {L('Zero-Trust Network Scanning Behind Client Firewalls & NAT', 'Scansione Zero-Trust Dietro Firewall e NAT Aziendali')}
              </h2>
              <p className="text-xs text-theme-secondary leading-relaxed">
                {L(
                  'Remote probes run lightweight Python daemons inside customer perimeter networks. They make strictly outbound HTTPS pull requests to poll for pending scan jobs and stream execution logs and findings back in real time. No incoming ports, port-forwarding, or site-to-site VPNs are required.',
                  "Le sonde remote eseguono un demone Python leggero all'interno delle reti dei clienti. Effettuano richieste HTTPS esclusivamente in uscita (outbound pull) per prelevare i job di scansione e inviare log e finding in tempo reale. Non è richiesta l'apertura di porte firewall, port-forwarding o VPN site-to-site."
                )}
              </p>
            </div>
            <div className="shrink-0 flex flex-col items-end gap-1">
              <span className="text-[10px] font-mono px-2.5 py-1 rounded bg-subtle border border-theme text-theme-accent uppercase tracking-wider">
                {L('Self-Contained Packages: .MSI + .SH', 'Pacchetti Autoconclusivi: .MSI + .SH')}
              </span>
              <span className="text-[10px] text-theme-muted font-mono">
                {L('Includes embedded key, Python & TLS certs', 'Include chiave, Python e certificati TLS')}
              </span>
            </div>
          </div>

          {/* Form to register a new probe */}
          {isAdmin && <form onSubmit={handleCreateProbe} className="card-industrial p-4 space-y-3">
            <div className="flex items-center justify-between border-b border-theme-subtle pb-2">
              <h3 className="text-xs font-bold uppercase tracking-wider text-theme-primary flex items-center space-x-2">
                <Plus className="w-3.5 h-3.5 text-theme-accent" />
                <span>{L('Enroll New Remote Probe', 'Registra Nuova Sonda Remota')}</span>
              </h3>
              <span className="text-[10px] font-mono text-theme-muted">
                {L('Generates packaged .msi & .sh installers', 'Genera installer pronti .msi e .sh')}
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
              <div>
                <label htmlFor="settings-field-18" className="block text-xs font-medium text-theme-secondary mb-1">
                  {L('Assign to Organization *', 'Assegna a Organizzazione *')}
                </label>
                <select
                  id="settings-field-18"
                  value={probeOrgId || organizations[0]?.id || ''}
                  onChange={(e) => setProbeOrgId(e.target.value)}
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
                <label htmlFor="settings-field-19" className="block text-xs font-medium text-theme-secondary mb-1">
                  {L('Probe Server URL', 'URL Server Sonda')}
                </label>
                <input
                  id="settings-field-19"
                  type="text"
                  value={probeServerUrl}
                  onChange={(e) => setProbeServerUrl(e.target.value)}
                  placeholder="https://uriel.example.com"
                  className="input-industrial w-full px-2.5 py-1.5 text-xs font-mono"
                />
              </div>

              <div className="md:col-span-2">
                <label htmlFor="settings-field-20" className="block text-xs font-medium text-theme-secondary mb-1">
                  {L('Probe Name / Location Identifier *', 'Nome Sonda / Identificatore Sede *')}
                </label>
                <div className="flex items-center space-x-2">
                  <input
                    id="settings-field-20"
                    type="text"
                    required
                    value={probeName}
                    onChange={(e) => setProbeName(e.target.value)}
                    placeholder={L('e.g. Milan HQ Internal Core, AWS VPC Probe, DMZ Agent', 'es. HQ Milano Core Interno, AWS VPC Probe, DMZ Agent')}
                    className="input-industrial w-full px-2.5 py-1.5 text-xs"
                  />
                  <button
                    type="submit"
                    disabled={isCreatingProbe}
                    className="btn-primary px-4 py-1.5 text-xs font-semibold whitespace-nowrap flex items-center space-x-1.5 shrink-0"
                  >
                    {isCreatingProbe ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <ShieldCheck className="w-3.5 h-3.5" />}
                    <span>{isCreatingProbe ? L('Creating...', 'Creazione...') : L('Create Probe', 'Crea Sonda')}</span>
                  </button>
                </div>
              </div>
            </div>
          </form>}

          {/* Clean Download Card upon Probe Creation */}
          {newlyCreatedProbe && isAdmin && (
            <div className="p-4 rounded border-2 border-emerald-500/60 bg-emerald-950/20 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="space-y-0.5">
                <div className="flex items-center space-x-2 text-emerald-400 font-bold text-xs uppercase tracking-wider">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>{L('Probe Ready:', 'Sonda Pronta:')} {newlyCreatedProbe.name}</span>
                </div>
                <p className="text-[11px] text-theme-secondary">
                  {L(
                    'Download — Auth key, Python runtime & TLS certificates are embedded inside the installer:',
                    'Download — Chiave di autenticazione, runtime Python e certificati TLS sono incorporati nell\'installer:'
                  )}
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => handlePrepareInstaller(String(newlyCreatedProbe.id), 'windows_msi')}
                  disabled={downloadingInstallerKey !== null}
                  className="btn-primary px-3.5 py-2 text-xs font-semibold flex items-center space-x-1.5"
                >
                  {downloadingInstallerKey === `${newlyCreatedProbe.id}:windows_msi` ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <DownloadCloud className="w-3.5 h-3.5" />
                  )}
                  <span>{L('Download Windows (.msi)', 'Download Windows (.msi)')}</span>
                </button>
                <button
                  type="button"
                  onClick={() => handlePrepareInstaller(String(newlyCreatedProbe.id), 'linux_sh')}
                  disabled={downloadingInstallerKey !== null}
                  className="btn-secondary px-3.5 py-2 text-xs font-semibold flex items-center space-x-1.5"
                >
                  {downloadingInstallerKey === `${newlyCreatedProbe.id}:linux_sh` ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <DownloadCloud className="w-3.5 h-3.5" />
                  )}
                  <span>{L('Download Linux (.sh)', 'Download Linux (.sh)')}</span>
                </button>
                <button
                  type="button"
                  onClick={() => setNewlyCreatedProbe(null)}
                  className="text-theme-muted hover:text-theme-primary text-xs px-2 py-1.5"
                  title={L('Dismiss', 'Chiudi')}
                  aria-label={L('Dismiss', 'Chiudi')}
                >
                  ×
                </button>
              </div>
            </div>
          )}

          {/* List/Table of registered probes */}
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-bold uppercase tracking-wider text-theme-secondary">
                {L(`Enrolled Remote Probes (${agents.length})`, `Sonde Remote Registrate (${agents.length})`)}
              </h3>
              <button
                type="button"
                onClick={fetchAgents}
                disabled={isLoadingAgents}
                className="btn-secondary p-1 text-theme-secondary hover:text-theme-primary"
                title={L('Refresh Probes', 'Aggiorna Sonde')}
                aria-label={L('Refresh Probes', 'Aggiorna Sonde')}
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isLoadingAgents ? 'animate-spin' : ''}`} />
              </button>
            </div>

            {agentsError && <p role="alert" className="text-xs text-red-400">{agentsError}</p>}

            {agents.length === 0 && (agentsError || isLoadingAgents) ? null : agents.length === 0 ? (
              <div className="card-industrial p-8 text-center text-xs text-theme-muted font-mono space-y-2">
                <Radio className="w-8 h-8 mx-auto text-theme-muted/50" />
                <p>
                  {L(
                    'No remote probes registered yet.',
                    'Nessuna sonda remota registrata.'
                  )}
                </p>
              </div>
            ) : (
              <div className="card-industrial overflow-x-auto">
                <table className="w-full text-left border-collapse table-industrial text-xs">
                  <thead>
                    <tr>
                      <th className="p-2.5">{L('Status', 'Stato')}</th>
                      <th className="p-2.5">{L('Probe Name / Token', 'Nome Sonda / Token')}</th>
                      <th className="p-2.5">{L('Organization', 'Organizzazione')}</th>
                      <th className="p-2.5">{L('Host & Environment', 'Host & Ambiente')}</th>
                      <th className="p-2.5">{L('Detected Engines', 'Motori Rilevati')}</th>
                      <th className="p-2.5">{L('Last Seen', 'Ultima Connessione')}</th>
                      <th className="p-2.5 text-right">{L('Actions', 'Azioni')}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-theme-subtle">
                    {agents.map((agent) => {
                      const isOnline = agent.status === 'online';
                      const orgName = agent.org_name || organizations.find((o) => o.id === agent.org_id)?.name || `Org #${agent.org_id}`;
                      const eng = agent.engines || {};

                      return (
                        <tr key={agent.id} className="hover:bg-subtle/50 transition-colors">
                          <td className="p-2.5 whitespace-nowrap">
                            <span
                              className={`inline-flex items-center space-x-1.5 px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${
                                isOnline
                                  ? 'bg-emerald-950/40 border-emerald-500/60 text-emerald-400'
                                  : 'bg-subtle border-theme text-theme-muted'
                              }`}
                            >
                              <span
                                className={`w-1.5 h-1.5 rounded-full ${
                                  isOnline ? 'bg-emerald-400 animate-pulse' : 'bg-theme-muted'
                                }`}
                              />
                              <span>{isOnline ? L('ONLINE', 'ONLINE') : L('OFFLINE', 'OFFLINE')}</span>
                            </span>
                          </td>

                          <td className="p-2.5">
                            <div className="font-bold text-theme-primary">{agent.name}</div>
                            <div className="text-[10px] font-mono text-theme-muted mt-0.5">
                              {L('Key prefix:', 'Prefisso chiave:')} <span className="text-theme-secondary">{agent.token_prefix || '—'}...</span>
                              {agent.version && <span className="ml-2">v{agent.version}</span>}
                            </div>
                          </td>

                          <td className="p-2.5 whitespace-nowrap">
                            <span className="inline-flex items-center space-x-1 px-2 py-0.5 rounded bg-subtle border border-theme text-[11px] font-mono font-semibold text-theme-accent">
                              <Building2 className="w-3 h-3 shrink-0" />
                              <span>{orgName}</span>
                            </span>
                          </td>

                          <td className="p-2.5 font-mono text-[11px]">
                            <div className="text-theme-primary">
                              {agent.hostname || agent.ip_address || L('Unreported', 'Non comunicato')}
                            </div>
                            <div className="text-[10px] text-theme-muted truncate">
                              {agent.ip_address && agent.hostname ? `${agent.ip_address} • ` : ''}
                              {agent.os_info || L('Unknown OS', 'OS Sconosciuto')}
                            </div>
                          </td>

                          <td className="p-2.5 whitespace-nowrap">
                            <div className="flex items-center space-x-1 font-mono text-[10px]">
                              <span
                                className={`px-1.5 py-0.5 rounded border ${
                                  eng.nmap
                                    ? 'bg-emerald-950/30 border-emerald-500/40 text-emerald-400'
                                    : 'bg-subtle border-theme text-theme-muted line-through opacity-60'
                                }`}
                              >
                                Nmap
                              </span>
                              <span
                                className={`px-1.5 py-0.5 rounded border ${
                                  eng.nuclei
                                    ? 'bg-emerald-950/30 border-emerald-500/40 text-emerald-400'
                                    : 'bg-subtle border-theme text-theme-muted line-through opacity-60'
                                }`}
                              >
                                Nuclei
                              </span>
                              <span
                                className={`px-1.5 py-0.5 rounded border ${
                                  eng.zap
                                    ? 'bg-emerald-950/30 border-emerald-500/40 text-emerald-400'
                                    : 'bg-subtle border-theme text-theme-muted line-through opacity-60'
                                }`}
                              >
                                ZAP
                              </span>
                              <span
                                className={`px-1.5 py-0.5 rounded border ${
                                  eng.native !== false
                                    ? 'bg-emerald-950/30 border-emerald-500/40 text-emerald-400'
                                    : 'bg-subtle border-theme text-theme-muted line-through opacity-60'
                                }`}
                              >
                                Native
                              </span>
                            </div>
                          </td>

                          <td className="p-2.5 whitespace-nowrap font-mono text-[11px] text-theme-secondary">
                            {formatDateTime(agent.last_seen, locale, L('Never', 'Mai'))}
                          </td>

                          <td className="p-2.5 text-right whitespace-nowrap">
                            {isAdmin && <div className="inline-flex items-center space-x-1.5 relative">
                              <div className="relative">
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    const rect = e.currentTarget.getBoundingClientRect();
                                    const menuHeight = 76;
                                    const openUpwards = rect.bottom + menuHeight > window.innerHeight - 12;
                                    const top = openUpwards ? Math.max(8, rect.top - menuHeight - 4) : rect.bottom + 4;
                                    const right = Math.max(8, window.innerWidth - rect.right);
                                    setOpenInstallerMenu((cur) =>
                                      cur?.agentId === agent.id ? null : { agentId: agent.id, top, right }
                                    );
                                  }}
                                  disabled={downloadingInstallerKey !== null}
                                  className="btn-secondary px-2 py-1 text-[11px] font-semibold inline-flex items-center space-x-1"
                                  aria-haspopup="menu"
                                  aria-expanded={openInstallerMenu?.agentId === agent.id}
                                  title={L('Download self-contained installer (.msi / .sh)', 'Scarica installer autoconclusivo (.msi / .sh)')}
                                >
                                  {downloadingInstallerKey?.startsWith(`${agent.id}:`) ? (
                                    <Loader2 className="w-3 h-3 animate-spin" />
                                  ) : (
                                    <DownloadCloud className="w-3 h-3 text-theme-accent" />
                                  )}
                                  <span>{L('Download', 'Download')}</span>
                                  <ChevronDown className="w-3 h-3 text-theme-muted" />
                                </button>

                                {openInstallerMenu?.agentId === agent.id &&
                                  createPortal(
                                    <div
                                      role="menu"
                                      onClick={(e) => e.stopPropagation()}
                                      style={{ top: openInstallerMenu.top, right: openInstallerMenu.right }}
                                      className="fixed w-44 bg-panel border border-theme rounded shadow-2xl z-[9999] py-1 text-left"
                                    >
                                      <button
                                        type="button"
                                        role="menuitem"
                                        onClick={() => handlePrepareInstaller(String(agent.id), 'windows_msi')}
                                        autoFocus
                                        className="w-full px-3 py-1.5 text-xs text-theme-primary hover:bg-hover transition flex items-center justify-between cursor-pointer"
                                      >
                                        <span>Windows Installer</span>
                                        <span className="font-mono text-[10px] text-theme-accent">.msi</span>
                                      </button>
                                      <button
                                        type="button"
                                        role="menuitem"
                                        onClick={() => handlePrepareInstaller(String(agent.id), 'linux_sh')}
                                        className="w-full px-3 py-1.5 text-xs text-theme-primary hover:bg-hover transition flex items-center justify-between cursor-pointer"
                                      >
                                        <span>Linux Installer</span>
                                        <span className="font-mono text-[10px] text-theme-accent">.sh</span>
                                      </button>
                                    </div>,
                                    document.body
                                  )}
                              </div>

                              <button
                                type="button"
                                onClick={() => promptDeleteProbe(agent)}
                                className="btn-secondary p-1 text-red-400 hover:text-red-300"
                                title={L('Revoke Probe', 'Revoca Sonda')}
                                aria-label={L(`Revoke ${agent.name}`, `Revoca ${agent.name}`)}
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            </div>}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Probe Installer & Silent RMM Deployment Modal */}
      {installerPackage && (
        <div className="fixed inset-0 !mt-0 z-50 flex items-center justify-center p-4 bg-black/75">
          <div
            ref={installerDialogRef}
            role="dialog"
            aria-modal="true"
            aria-labelledby="installer-title"
            tabIndex={-1}
            className="card-industrial w-full max-w-2xl max-h-[90vh] overflow-y-auto p-4 sm:p-5 space-y-4 shadow-2xl border border-theme"
          >
            <div className="flex items-start justify-between gap-3 border-b border-theme-subtle pb-3">
              <div>
                <div className="text-[10px] font-mono font-bold uppercase tracking-wider text-theme-accent flex items-center space-x-1.5">
                  <Terminal className="w-3.5 h-3.5" />
                  <span>{L('Probe Installer & RMM Deployment', 'Installer Sonda & Deploy Silenzioso RMM')}</span>
                </div>
                <h3 id="installer-title" className="text-sm font-bold text-theme-primary mt-0.5 break-all">
                  {installerPackage.agent_name} — <span className="font-mono text-theme-accent">{installerPackage.filename}</span>
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setInstallerPackage(null)}
                aria-label={L('Close', 'Chiudi')}
                className="text-theme-muted hover:text-theme-primary text-sm px-2 py-0.5 rounded bg-subtle border border-theme"
              >
                ×
              </button>
            </div>

            {/* Platform Switcher + Download Action + TLS Option */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="inline-flex rounded border border-theme bg-subtle p-0.5">
                <button
                  type="button"
                  disabled={downloadingInstallerKey !== null}
                  aria-pressed={installerPackage.platform === 'windows_msi'}
                  onClick={() => handlePrepareInstaller(String(installerPackage.agent_id), 'windows_msi', installerInsecure)}
                  className={`px-3 py-1.5 text-xs font-semibold rounded transition cursor-pointer ${
                    installerPackage.platform === 'windows_msi'
                      ? 'bg-panel text-theme-accent shadow-sm'
                      : 'text-theme-secondary hover:text-theme-primary'
                  }`}
                >
                  Windows (.msi)
                </button>
                <button
                  type="button"
                  disabled={downloadingInstallerKey !== null}
                  aria-pressed={installerPackage.platform === 'linux_sh'}
                  onClick={() => handlePrepareInstaller(String(installerPackage.agent_id), 'linux_sh', installerInsecure)}
                  className={`px-3 py-1.5 text-xs font-semibold rounded transition cursor-pointer ${
                    installerPackage.platform === 'linux_sh'
                      ? 'bg-panel text-theme-accent shadow-sm'
                      : 'text-theme-secondary hover:text-theme-primary'
                  }`}
                >
                  Linux (.sh)
                </button>
              </div>

              <button
                type="button"
                onClick={() => triggerDirectInstallerDownload(installerPackage)}
                className="btn-primary px-4 py-2 text-xs font-semibold flex items-center space-x-2"
              >
                <DownloadCloud className="w-4 h-4" />
                <span>{L('Download', 'Scarica')} {installerPackage.filename}</span>
              </button>
            </div>

            <label className="flex items-center space-x-2 text-[11px] text-theme-secondary cursor-pointer select-none">
              <input
                type="checkbox"
                checked={installerInsecure}
                disabled={downloadingInstallerKey !== null}
                onChange={(e) => handlePrepareInstaller(String(installerPackage.agent_id), installerPackage.platform, e.target.checked)}
                className="rounded border-theme bg-panel accent-theme-accent"
              />
              <span>
                {L(
                  'Skip TLS certificate verification (for self-signed LAN certificates)',
                  'Ignora verifica certificato TLS (per certificati self-signed su rete locale)'
                )}
              </span>
            </label>

            {installerInsecure && (
              <p className="text-[11px] text-amber-400">
                {L(
                  'Without this check, anyone on the network path could read the probe key and the results. Prefer a valid certificate.',
                  'Senza questa verifica, chiunque si trovi sul percorso di rete potrebbe leggere la chiave della sonda e i risultati. Preferisci un certificato valido.'
                )}
              </p>
            )}

            {/* Direct Target Download URL */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-[11px] font-bold uppercase tracking-wide text-theme-secondary">
                <span className="flex items-center space-x-1.5">
                  <Link2 className="w-3.5 h-3.5 text-theme-accent" />
                  <span>{L('Direct Download URL (Target Machine)', 'URL Download Diretto (Macchina Target)')}</span>
                </span>
                <span className="font-mono text-[10px] text-theme-muted">{L('Valid for', 'Valido per')} {Math.round(installerPackage.expires_in_seconds / 3600)} h</span>
              </div>
              <div className="flex items-center space-x-2">
                <code className="flex-1 p-2 rounded bg-canvas border border-theme font-mono text-[11px] text-theme-primary break-all select-all">
                  {installerPackage.download_url}
                </code>
                <button
                  type="button"
                  onClick={async () => {
                    if (!(await copyText(installerPackage.download_url))) {
                      showToast(L('Copy failed: select the text by hand.', 'Copia non riuscita: seleziona il testo a mano.'), 'warning');
                      return;
                    }
                    setCopiedPkgField('url');
                    setTimeout(() => setCopiedPkgField(null), 2000);
                    showToast(L('Download URL copied.', 'URL di download copiato.'), 'info');
                  }}
                  className="btn-secondary px-2.5 py-2 text-xs flex items-center space-x-1 shrink-0"
                >
                  {copiedPkgField === 'url' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedPkgField === 'url' ? L('Copied!', 'Copiato!') : L('Copy URL', 'Copia URL')}</span>
                </button>
              </div>
            </div>

            {/* Silent Background RMM Command */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-[11px] font-bold uppercase tracking-wide text-theme-secondary">
                <span className="flex items-center space-x-1.5">
                  <Terminal className="w-3.5 h-3.5 text-emerald-400" />
                  <span>
                    {installerPackage.platform === 'windows_msi'
                      ? L('PowerShell Silent Background Command (Admin / RMM)', 'Comando PowerShell Installazione Silenziosa (Admin / RMM)')
                      : L('Bash Silent Background Command (Root / RMM)', 'Comando Bash Installazione Silenziosa (Root / RMM)')}
                  </span>
                </span>
              </div>
              <div className="flex items-start space-x-2">
                <pre className="flex-1 p-2.5 rounded bg-canvas border border-theme font-mono text-[11px] text-emerald-400 whitespace-pre-wrap break-all select-all">
                  {installerPackage.silent_command}
                </pre>
                <button
                  type="button"
                  onClick={async () => {
                    if (!(await copyText(installerPackage.silent_command))) {
                      showToast(L('Copy failed: select the text by hand.', 'Copia non riuscita: seleziona il testo a mano.'), 'warning');
                      return;
                    }
                    setCopiedPkgField('cmd');
                    setTimeout(() => setCopiedPkgField(null), 2000);
                    showToast(L('Command copied to clipboard.', 'Comando copiato negli appunti.'), 'info');
                  }}
                  className="btn-secondary px-2.5 py-2 text-xs flex items-center space-x-1 shrink-0"
                >
                  {copiedPkgField === 'cmd' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedPkgField === 'cmd' ? L('Copied!', 'Copiato!') : L('Copy', 'Copia')}</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Global Confirm Modal */}
      <ConfirmModal
        isOpen={confirmModal.isOpen}
        title={confirmModal.title}
        description={confirmModal.description}
        confirmText={confirmModal.confirmText}
        isDestructive={confirmModal.isDestructive}
        isLoading={isModalLoading}
        onCancel={() => setConfirmModal((prev) => ({ ...prev, isOpen: false }))}
        onConfirm={async () => {
          setIsModalLoading(true);
          try {
            await confirmModal.action();
            setConfirmModal((prev) => ({ ...prev, isOpen: false }));
          } catch (err: any) {
            showToast(err.message || L('Operation failed.', 'Operazione fallita.'), 'error');
          } finally {
            setIsModalLoading(false);
          }
        }}
      />
    </div>
  );
};
