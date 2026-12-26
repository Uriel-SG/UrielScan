import { 
  Organization, 
  ScannerProfile, 
  EngineStatus, 
  Scan, 
  Finding, 
  HostInfo, 
  NSEScript, 
  Schedule, 
  FindingStatus,
  LoginResponse,
  AuthUser,
  Setup2FAResponse,
  RemoteAgent,
  SavedReport,
  SavedAIReport,
  NatCheckResult,
  ProbeInstallerPackage,
  WordlistItem,
  CloudCatalog,
  CloudProfile,
  InternalADCatalog,
  NetworkInterfaceItem,
  ResponderSessionStatus,
  ManagedUser,
  AuditLogEntry,
  ScanDiff,
  ScannerProfileUpdate,
  UserRole,
} from '../types';
import { tr } from '../i18n/lang';

const API_BASE = '/api';

const TOKEN_KEY = 'uriel_token';

/** Fired when the backend ends the session (401) or demands a new password (403). */
export const AUTH_EXPIRED_EVENT = 'uriel:auth-expired';
export const PASSWORD_CHANGE_EVENT = 'uriel:password-change-required';

/** Fired by views that start or stop Responder, so the navbar badge updates at once. */
export const RESPONDER_CHANGED_EVENT = 'uriel:responder-changed';

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

// On these endpoints a 401 means "wrong secret", not "session ended".
const WRONG_SECRET_PATHS = ['/auth/login', '/auth/verify-2fa', '/auth/change-password', '/auth/2fa/disable'];

function errorDetail(body: any): string {
  const detail = body?.detail;
  if (typeof detail === 'string') return detail;
  // FastAPI validation errors: [{loc, msg, type}]
  if (Array.isArray(detail)) {
    return detail
      .map((d) => {
        const field = Array.isArray(d?.loc) ? d.loc.filter((x: unknown) => x !== 'body').join('.') : '';
        return field ? `${field}: ${d?.msg || ''}` : d?.msg || '';
      })
      .filter(Boolean)
      .join('; ');
  }
  return '';
}

/** Single entry point for every call: adds the token and turns any failure into an ApiError. */
async function request(
  path: string,
  fallbackMessage: string,
  init: { method?: string; json?: unknown; form?: FormData; signal?: AbortSignal } = {}
): Promise<Response> {
  const headers: Record<string, string> = {};
  const token = localStorage.getItem(TOKEN_KEY);
  if (token) headers['Authorization'] = `Bearer ${token}`;
  if (init.json !== undefined) headers['Content-Type'] = 'application/json';

  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      method: init.method || 'GET',
      headers,
      body: init.form ?? (init.json !== undefined ? JSON.stringify(init.json) : undefined),
      signal: init.signal,
    });
  } catch (e: any) {
    if (e?.name === 'AbortError') throw e;
    throw new ApiError(tr('Server not reachable. Check the connection and try again.', 'Server non raggiungibile. Controlla la connessione e riprova.'), 0);
  }
  if (res.ok) return res;

  const detail = errorDetail(await res.json().catch(() => null));
  if (res.status === 401 && !WRONG_SECRET_PATHS.includes(path)) {
    // Ignore late replies that belong to a token already replaced or removed.
    if (token && localStorage.getItem(TOKEN_KEY) === token) {
      localStorage.removeItem(TOKEN_KEY);
      window.dispatchEvent(new Event(AUTH_EXPIRED_EVENT));
    }
    throw new ApiError(tr('Session expired. Please sign in again.', 'Sessione scaduta. Accedi di nuovo.'), 401);
  }
  if (res.status === 403 && detail === 'password_change_required') {
    window.dispatchEvent(new Event(PASSWORD_CHANGE_EVENT));
    throw new ApiError(tr('You must change your password first.', 'Devi prima cambiare la password.'), 403);
  }
  if (!detail && res.status === 413) {
    throw new ApiError(tr('The file or request is too large.', 'File o richiesta troppo grande.'), 413);
  }
  throw new ApiError(detail || fallbackMessage, res.status);
}

async function requestJson<T = any>(...args: Parameters<typeof request>): Promise<T> {
  return (await request(...args)).json();
}

function storeToken(token?: string): void {
  if (token) localStorage.setItem(TOKEN_KEY, token);
}

function normalizeUser(raw: any): AuthUser {
  const totp = Boolean(raw?.totp_enabled ?? raw?.two_factor_enabled);
  const role: UserRole = raw?.role === 'admin' || raw?.role === 'analyst' ? raw.role : 'viewer';
  return {
    id: raw?.id || 0,
    username: raw?.username || '',
    role,
    must_change_password: Boolean(raw?.must_change_password),
    two_factor_enabled: totp,
    totp_enabled: totp,
  };
}

function normalizeOrg(raw: any): Organization {
  return {
    id: String(raw.id),
    name: raw.name || tr('Unnamed organization', 'Organizzazione senza nome'),
    contact_email: raw.contact_email || '',
    industry: raw.industry || '',
    logo_url: raw.logo_url || raw.logo_data || '',
    notes: raw.notes || raw.description || '',
    target_scope: raw.target_scope || '',
    created_at: raw.created_at || new Date().toISOString(),
    scans_count: raw.scans_count ?? raw.scan_count ?? 0,
    open_vulns_count: raw.open_vulns_count ?? raw.open_findings_count ?? 0,
  };
}

function normalizeProfile(raw: any): ScannerProfile {
  const s = raw.settings || raw;
  return {
    company_name: s.company_name || s.scanner_company_name || '',
    contact_email: s.contact_email || s.scanner_company_email || '',
    website: s.website || s.scanner_company_website || '',
    report_footer: s.report_footer || '',
    logo_url: s.logo_url || s.scanner_company_logo || '',
    ai_provider: (s.ai_provider || 'gemini') as ScannerProfile['ai_provider'],
    ai_api_key: '',
    ai_api_key_configured: Boolean(s.ai_api_key_configured),
    ai_api_key_masked: s.ai_api_key_masked || '',
    ai_model: s.ai_model || '',
    ai_base_url: s.ai_base_url || '',
    notify_webhook_configured: Boolean(s.notify_webhook_configured),
    notify_min_severity: s.notify_min_severity || 'high',
  };
}

function parseMaybeJson<T>(value: unknown, fallback: T): T {
  if (typeof value !== 'string' || !value.trim()) return fallback;
  try {
    return JSON.parse(value) as T;
  } catch {
    return fallback;
  }
}

function normalizeSeverity(sev: string): Finding['severity'] {
  const s = (sev || 'info').toLowerCase();
  if (s === 'critical') return 'Critical';
  if (s === 'high') return 'High';
  if (s === 'medium') return 'Medium';
  if (s === 'low') return 'Low';
  return 'Info';
}

function normalizeScan(raw: any): Scan {
  const summary = raw.summary && typeof raw.summary === 'object' ? raw.summary : {};
  const sum = { ...summary, ...(raw.findings_count || {}) };
  const cfg = raw.config || {};
  const ai = raw.ai_analysis && Object.keys(raw.ai_analysis).length > 0 ? {
    executive_summary: raw.ai_analysis.executive_summary || tr('Purple Team analysis available.', 'Analisi Purple Team disponibile.'),
    red_team_paths: raw.ai_analysis.red_team_paths || (raw.ai_analysis.attack_paths || []).map((ap: any) =>
      typeof ap === 'string' ? ap : `${ap.title || tr('Phase', 'Fase')}: ${ap.details || ''}`
    ),
    blue_team_priorities: raw.ai_analysis.blue_team_priorities || (raw.ai_analysis.remediation_plan || []).map((rp: any) =>
      typeof rp === 'string' ? rp : `[${rp.priority || 'P1'}] ${rp.action || ''}`
    ),
    risk_score_reduction: raw.ai_analysis.risk_score_reduction || (typeof sum.risk_score === 'number' ? `${tr('Risk index', 'Indice di rischio')}: ${sum.risk_score}/100${sum.risk_label ? ` (${sum.risk_label})` : ''}` : ''),
  } : undefined;

  return {
    id: String(raw.id),
    org_id: String(raw.org_id),
    agent_id: raw.agent_id ? String(raw.agent_id) : null,
    agent_name: raw.agent_name || null,
    name: raw.name || tr('Security scan', 'Scansione di sicurezza'),
    targets: raw.targets || '',
    scan_type: raw.scan_type || raw.scan_profile || 'Full Purple Assessment',
    engines: Array.isArray(raw.engines) ? raw.engines : parseMaybeJson<string[]>(raw.engines_json, []),
    nmap_args: raw.nmap_args || cfg.nmap_flags || '',
    nse_scripts: raw.nse_scripts || cfg.nse_scripts || [],
    nuclei_tags: raw.nuclei_tags || cfg.nuclei_tags || [],
    nuclei_severity: raw.nuclei_severity || cfg.nuclei_severities || [],
    web_checks: raw.web_checks || cfg.web_checks || [],
    zap_mode: raw.zap_mode || cfg.zap_mode || 'baseline',
    onion_mode: Boolean(cfg.onion_mode),
    proxy_url: cfg.proxy_url || undefined,
    routing: sum.routing || undefined,
    enable_subdomain_enum: Boolean(cfg.enable_subdomain_enum),
    enable_dir_enum: Boolean(cfg.enable_dir_enum),
    recon: sum.recon || undefined,
    cloud_posture: sum.cloud_posture || undefined,
    internal_ad: sum.internal_ad || undefined,
    status: (raw.status || 'pending') as Scan['status'],
    progress: typeof raw.progress === 'number' ? raw.progress : 0,
    current_task: raw.current_task || '',
    engine_status: sum.engine_status && typeof sum.engine_status === 'object' ? sum.engine_status : undefined,
    module_problems: Object.fromEntries(
      Object.entries((sum.module_status || {}) as Record<string, any>).filter(([, o]) => o?.status && o.status !== 'ok')
    ),
    incomplete: Boolean(sum.incomplete),
    risk_score: typeof sum.risk_score === 'number' ? sum.risk_score : undefined,
    risk_label: sum.risk_label || undefined,
    started_at: raw.started_at || '',
    completed_at: raw.completed_at || undefined,
    findings_count: {
      critical: sum.critical ?? 0,
      high: sum.high ?? 0,
      medium: sum.medium ?? 0,
      low: sum.low ?? 0,
      info: sum.info ?? 0,
    },
    hosts_count: raw.hosts_count ?? ((Array.isArray(raw.hosts) && raw.hosts.length) || sum.total_hosts || 0),
    hosts: Array.isArray(raw.hosts) ? raw.hosts.map(normalizeHost) : [],
    logs: (Array.isArray(raw.logs) ? raw.logs : parseMaybeJson<any[]>(raw.logs_json, [])).map((l: any) =>
      typeof l === 'string' ? l : `[${l.time || ''}] [${l.level || 'INFO'}] ${l.msg || ''}`
    ),
    ai_analysis: ai,
  };
}

function normalizeFinding(raw: any): Finding {
  let cveList: string[] = [];
  if (Array.isArray(raw.cve_ids)) {
    cveList = raw.cve_ids;
  } else if (typeof raw.cve_ids === 'string' && raw.cve_ids.trim()) {
    try {
      const parsed = JSON.parse(raw.cve_ids);
      cveList = Array.isArray(parsed) ? parsed : [raw.cve_ids];
    } catch {
      cveList = raw.cve_ids.split(',').map((c: string) => c.trim()).filter(Boolean);
    }
  }

  let insight = raw.ai_insight;
  if (typeof insight === 'string' && insight.trim()) {
    try {
      insight = JSON.parse(insight);
    } catch {
      insight = {
        red_team_scenario: insight,
        blue_team_fix: raw.remediation || '',
        mitre_attack_id: raw.mitre_technique || undefined,
      };
    }
  }

  return {
    id: String(raw.id),
    scan_id: String(raw.scan_id),
    org_id: String(raw.org_id),
    host: raw.host || '',
    port: raw.port ?? undefined,
    protocol: raw.protocol || 'tcp',
    service: raw.service || 'tcp',
    title: raw.title || 'Finding',
    severity: normalizeSeverity(raw.severity),
    cvss: typeof raw.cvss === 'number' ? raw.cvss : 0,
    cve_ids: cveList,
    cwe_id: raw.cwe_id || undefined,
    source_engine: (raw.source_engine || '') as Finding['source_engine'],
    description: raw.description || '',
    evidence: raw.evidence || undefined,
    remediation: raw.remediation || undefined,
    mitre_tactic: raw.mitre_tactic || undefined,
    mitre_technique: raw.mitre_technique || undefined,
    status: (raw.status || 'open') as FindingStatus,
    ai_insight: insight && typeof insight === 'object' ? insight : undefined,
    created_at: raw.created_at || '',
    first_seen_at: raw.first_seen_at || undefined,
  };
}

function normalizeAgent(raw: any): RemoteAgent {
  let engines = raw.engines;
  if (typeof engines === 'string') {
    try { engines = JSON.parse(engines); } catch { engines = {}; }
  }
  return {
    id: String(raw.id),
    org_id: String(raw.org_id),
    org_name: raw.org_name || undefined,
    name: raw.name || 'Remote Probe',
    token_prefix: raw.token_prefix || '',
    token: raw.token || undefined,
    status: (raw.status || 'offline') as 'online' | 'offline',
    last_seen: raw.last_seen || undefined,
    hostname: raw.hostname || undefined,
    ip_address: raw.ip_address || undefined,
    os_info: raw.os_info || undefined,
    engines: engines || undefined,
    version: raw.version || undefined,
    created_at: raw.created_at || new Date().toISOString(),
  };
}

function normalizeSchedule(raw: any): Schedule {
  const cfg: Record<string, any> = raw.scan_config && typeof raw.scan_config === 'object'
    ? raw.scan_config
    : parseMaybeJson<Record<string, any>>(raw.scan_config ?? raw.scan_config_json, {});
  const dayOfMonth = Number(raw.day_of_month ?? cfg.day_of_month);

  return {
    id: String(raw.id ?? raw.schedule_id),
    org_id: String(raw.org_id),
    name: raw.name || tr('Schedule', 'Pianificazione'),
    targets: raw.targets || '',
    profile: raw.profile || cfg.profile || '',
    frequency: (raw.frequency || 'weekly') as Schedule['frequency'],
    cron_expr: raw.cron_expr || undefined,
    time_of_day: raw.time_of_day || undefined,
    day_of_week: raw.day_of_week !== undefined && raw.day_of_week !== null ? String(raw.day_of_week).toUpperCase() : undefined,
    day_of_month: Number.isFinite(dayOfMonth) && dayOfMonth > 0 ? dayOfMonth : undefined,
    scan_config: cfg,
    enabled: Boolean(raw.enabled),
    // Empty when the backend has no value: the view decides the wording.
    last_run: raw.last_run || undefined,
    next_run: raw.next_run || undefined,
  };
}

function normalizeHost(h: any): HostInfo {
  return {
    ip: h.ip || '',
    hostname: h.hostname || h.ip || '',
    os: h.os || '',
    ports: (h.ports || []).map((p: any) => ({
      port: p.port,
      protocol: p.protocol || 'tcp',
      state: p.state || 'open',
      service: p.service || '',
      version: p.version || '',
      banner: p.banner || '',
    })),
    vulns_count: h.vulns_count || { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
  };
}

function normalizeLogin(data: any): LoginResponse {
  storeToken(data.token);
  return { ...data, user: data.user ? normalizeUser(data.user) : undefined };
}

type InstallResult = { success: boolean; message: string; version?: string; installed?: boolean };
type TorResult = {
  ok: boolean;
  ip?: string;
  is_tor?: boolean;
  proxy_url?: string;
  stopped?: boolean;
  message?: string;
  error?: string;
  tor?: EngineStatus['tor'];
};

const enc = (v: string | number) => encodeURIComponent(String(v));
const orgQuery = (orgId?: string) => (orgId && orgId !== 'ALL' ? `?org_id=${enc(orgId)}` : '');

function installEngine(slug: string, label: string): Promise<InstallResult> {
  return requestJson(`/system/install-${slug}`, tr(`${label} installation failed.`, `Installazione ${label} fallita.`), { method: 'POST' });
}

export const api = {
  // Authentication & 2FA
  async login(username: string, password: string): Promise<LoginResponse> {
    return normalizeLogin(await requestJson('/auth/login', tr('Invalid credentials.', 'Credenziali non valide.'), {
      method: 'POST', json: { username, password },
    }));
  },

  async verify2FA(temp_token: string, code: string): Promise<LoginResponse> {
    return normalizeLogin(await requestJson('/auth/verify-2fa', tr('Wrong 2FA code.', 'Codice 2FA errato.'), {
      method: 'POST', json: { temp_token, code },
    }));
  },

  async getAuthMe(): Promise<{ user: AuthUser }> {
    const data = await requestJson('/auth/me', tr('Not signed in.', 'Non autenticato.'));
    return { user: normalizeUser(data.user || data) };
  },

  /** True only on a local, never-configured install: the backend then allows the default-credentials hint. */
  async getSetupHint(): Promise<boolean> {
    const data = await requestJson('/system/status', '');
    return data?.setup_hint === true;
  },

  async setup2FA(): Promise<Setup2FAResponse> {
    return requestJson('/auth/2fa/setup', tr('2FA setup failed.', 'Impossibile configurare la 2FA.'), { method: 'POST' });
  },

  async enable2FA(code: string): Promise<{ success: boolean; message?: string }> {
    const data = await requestJson('/auth/2fa/enable', tr('Invalid 2FA code.', 'Codice 2FA non valido.'), { method: 'POST', json: { code } });
    storeToken(data.token);
    return data;
  },

  async disable2FA(password: string, code: string): Promise<{ success: boolean; message?: string }> {
    const data = await requestJson('/auth/2fa/disable', tr('Wrong password or 2FA code.', 'Password o codice 2FA errati.'), { method: 'POST', json: { password, code } });
    storeToken(data.token);
    return data;
  },

  async logout(): Promise<void> {
    const token = localStorage.getItem(TOKEN_KEY);
    localStorage.removeItem(TOKEN_KEY);
    if (!token) return;
    // Outside request(): an already expired session must not raise the "expired" notice while leaving.
    await fetch(`${API_BASE}/auth/logout`, { method: 'POST', headers: { Authorization: `Bearer ${token}` } }).catch(() => {});
  },

  async changePassword(current_password: string, new_password: string): Promise<{ success: boolean; message?: string }> {
    const data = await requestJson('/auth/change-password', tr('Password change failed.', 'Cambio password fallito.'), {
      method: 'POST', json: { current_password, new_password },
    });
    // All other sessions end: this one goes on with the new token.
    storeToken(data.token);
    return data;
  },

  // Users & audit log (admin)
  async getUsers(): Promise<ManagedUser[]> {
    const data = await requestJson('/users', tr('Could not load users.', 'Impossibile caricare gli utenti.'));
    return Array.isArray(data) ? data : [];
  },

  async createUser(payload: { username: string; password: string; role: UserRole }): Promise<void> {
    await request('/users', tr('Could not create the user.', "Impossibile creare l'utente."), { method: 'POST', json: payload });
  },

  async updateUser(id: number, updates: { role?: UserRole; disabled?: boolean; password?: string; reset_2fa?: boolean }): Promise<void> {
    await request(`/users/${id}`, tr('Could not update the user.', "Impossibile aggiornare l'utente."), { method: 'PATCH', json: updates });
  },

  async deleteUser(id: number): Promise<void> {
    await request(`/users/${id}`, tr('Could not delete the user.', "Impossibile eliminare l'utente."), { method: 'DELETE' });
  },

  async getAuditLog(limit = 200): Promise<AuditLogEntry[]> {
    const data = await requestJson(`/audit-log?limit=${limit}`, tr('Could not load the audit log.', "Impossibile caricare il registro attività."));
    return Array.isArray(data) ? data : [];
  },

  // Organizations
  async getOrganizations(): Promise<Organization[]> {
    const data = await requestJson('/organizations', tr('Could not load organizations.', 'Impossibile caricare le organizzazioni.'));
    return Array.isArray(data) ? data.map(normalizeOrg) : [];
  },

  async createOrganization(org: Omit<Organization, 'id' | 'created_at'>): Promise<Organization> {
    return normalizeOrg(await requestJson('/organizations', tr('Could not create the organization.', "Errore creazione organizzazione."), {
      method: 'POST', json: { ...org, logo_data: org.logo_url || '', description: org.notes || '' },
    }));
  },

  async updateOrganization(id: string, updates: Partial<Organization>): Promise<Organization> {
    return normalizeOrg(await requestJson(`/organizations/${enc(id)}`, tr('Could not update the organization.', 'Errore aggiornamento organizzazione.'), {
      method: 'PUT', json: { ...updates, logo_data: updates.logo_url, description: updates.notes },
    }));
  },

  async deleteOrganization(id: string): Promise<void> {
    await request(`/organizations/${enc(id)}`, tr('Could not delete the organization.', "Impossibile eliminare l'organizzazione."), { method: 'DELETE' });
  },

  // Scanner Profile & Branding
  async getScannerProfile(): Promise<ScannerProfile> {
    return normalizeProfile(await requestJson('/settings', tr('Could not load the settings.', 'Impossibile caricare le impostazioni.')));
  },

  async updateScannerProfile(profile: ScannerProfileUpdate): Promise<ScannerProfile> {
    return normalizeProfile(await requestJson('/settings', tr('Could not save the settings.', 'Errore nel salvataggio delle impostazioni.'), {
      method: 'PUT', json: profile,
    }));
  },

  async clearAiApiKey(): Promise<ScannerProfile> {
    return normalizeProfile(await requestJson('/settings/ai-api-key', tr('Could not remove the API key.', 'Errore durante la rimozione della chiave API.'), { method: 'DELETE' }));
  },

  async testWebhook(url?: string): Promise<{ success: boolean; message: string }> {
    return requestJson('/settings/test-webhook', tr('Webhook test failed.', 'Test del webhook fallito.'), { method: 'POST', json: url ? { url } : {} });
  },

  // Engine Status & Installers
  async getEngineStatus(): Promise<EngineStatus> {
    const raw = await requestJson('/system/status', tr('Could not read the engine status.', 'Impossibile leggere lo stato dei motori.'));
    if (!raw.engines) throw new ApiError(tr('Could not read the engine status.', 'Impossibile leggere lo stato dei motori.'), 200);
    return {
      nmap: {
        available: Boolean(raw.engines.nmap?.installed ?? raw.engines.nmap?.available ?? false),
        version: raw.engines.nmap?.version || undefined,
        scripts_count: raw.engines.nmap?.nse_count || raw.engines.nmap?.scripts_count || 0,
      },
      nuclei: {
        available: Boolean(raw.engines.nuclei?.installed ?? raw.engines.nuclei?.available ?? false),
        version: raw.engines.nuclei?.version || undefined,
      },
      zap: {
        available: Boolean(raw.engines.zap?.installed ?? raw.engines.zap?.available ?? false),
        version: raw.engines.zap?.version || undefined,
        mode: raw.engines.zap?.mode || undefined,
      },
      tor: {
        available: Boolean(raw.engines.tor?.installed ?? raw.engines.tor?.available ?? false),
        installed: Boolean(raw.engines.tor?.installed ?? false),
        version: raw.engines.tor?.version || undefined,
        running: Boolean(raw.engines.tor?.running ?? false),
        socks_port: raw.engines.tor?.socks_port,
        control_port: raw.engines.tor?.control_port,
        proxy_url: raw.engines.tor?.proxy_url || undefined,
      },
      subfinder: {
        available: Boolean(raw.engines.subfinder?.installed ?? raw.engines.subfinder?.available ?? false),
        installed: Boolean(raw.engines.subfinder?.installed ?? false),
        version: raw.engines.subfinder?.version || undefined,
      },
      httpx: {
        available: Boolean(raw.engines.httpx?.installed ?? raw.engines.httpx?.available ?? false),
        installed: Boolean(raw.engines.httpx?.installed ?? false),
        version: raw.engines.httpx?.version || undefined,
      },
      feroxbuster: {
        available: Boolean(raw.engines.feroxbuster?.installed ?? raw.engines.feroxbuster?.available ?? false),
        installed: Boolean(raw.engines.feroxbuster?.installed ?? false),
        version: raw.engines.feroxbuster?.version || undefined,
      },
      subzy: {
        available: Boolean(raw.engines.subzy?.installed ?? raw.engines.subzy?.available ?? false),
        installed: Boolean(raw.engines.subzy?.installed ?? false),
        version: raw.engines.subzy?.version || undefined,
        fingerprints_count: raw.engines.subzy?.fingerprints_count ?? 0,
      },
      native: {
        available: true,
      },
      ai: {
        configured: Boolean(raw.system?.ai_configured),
        provider: raw.system?.ai_provider || '',
        model: raw.system?.ai_model || '',
      },
      bootstrap: raw.bootstrap,
    };
  },

  installNmap: () => installEngine('nmap', 'Nmap'),
  installNuclei: () => installEngine('nuclei', 'Nuclei'),
  installZap: () => installEngine('zap', 'OWASP ZAP'),
  installSubfinder: () => installEngine('subfinder', 'Subfinder'),
  installHttpx: () => installEngine('httpx', 'ProjectDiscovery httpx'),
  installFeroxbuster: () => installEngine('feroxbuster', 'Feroxbuster'),
  installSubzy: () => installEngine('subzy', 'Subzy'),
  installTor: () => installEngine('tor', 'Tor'),
  installProwler: () => installEngine('prowler', 'Prowler'),

  async getWordlists(): Promise<{ dns: WordlistItem[]; web: WordlistItem[] }> {
    return requestJson('/wordlists', tr('Could not load wordlists.', 'Impossibile caricare le wordlist.'));
  },

  async uploadWordlist(category: 'dns' | 'web', file: File): Promise<{ success: boolean; wordlist: WordlistItem }> {
    const form = new FormData();
    form.append('category', category);
    form.append('file', file);
    return requestJson('/wordlists/upload', tr('Wordlist upload failed.', 'Upload wordlist fallito.'), { method: 'POST', form });
  },

  async deleteWordlist(category: 'dns' | 'web', filename: string): Promise<void> {
    await request(`/wordlists/${enc(category)}/${enc(filename)}`, tr('Could not delete the wordlist.', 'Impossibile eliminare la wordlist.'), { method: 'DELETE' });
  },

  async startTor(): Promise<TorResult> {
    return requestJson('/system/tor/start', tr('Tor start failed.', 'Avvio demone Tor fallito.'), { method: 'POST' });
  },

  async stopTor(): Promise<TorResult> {
    return requestJson('/system/tor/stop', tr('Tor stop failed.', 'Arresto demone Tor fallito.'), { method: 'POST' });
  },

  async newTorIdentity(): Promise<TorResult> {
    return requestJson('/system/tor/new-identity', tr('Tor circuit rotation failed.', 'Rotazione circuito Tor fallita.'), { method: 'POST' });
  },

  async testProxy(proxyUrl: string): Promise<TorResult> {
    return requestJson('/system/proxy/test', tr('Proxy test failed.', 'Test proxy fallito.'), { method: 'POST', json: { proxy_url: proxyUrl } });
  },

  async installAllEngines(): Promise<{ started: boolean; bootstrap?: EngineStatus['bootstrap'] }> {
    return requestJson('/system/install-all-engines', tr('Could not start the engine installation.', 'Avvio installazione motori fallito.'), { method: 'POST' });
  },

  async resetAllData(includeOrganizations = false): Promise<{ success: boolean; message: string }> {
    return requestJson(`/system/reset-data?include_organizations=${includeOrganizations}`, tr('Database reset failed.', 'Errore durante il reset del database.'), { method: 'POST' });
  },

  async seedDemoData(): Promise<{ success: boolean; message: string }> {
    return requestJson('/system/seed-demo', tr('Could not load the demo data.', 'Errore durante il ripristino dei dati demo.'), { method: 'POST' });
  },

  async testAIConnection(config: { provider: string; api_key?: string; model: string; base_url?: string }): Promise<{ success: boolean; message: string }> {
    return requestJson('/ai/test', tr('AI connection failed.', 'Connessione AI non riuscita.'), { method: 'POST', json: config });
  },

  // Scans
  /** `light` leaves out logs, hosts and AI analysis; `ids` returns only those scans, in full. */
  async getScans(opts: { orgId?: string; light?: boolean; ids?: string[]; signal?: AbortSignal } = {}): Promise<Scan[]> {
    const params = new URLSearchParams();
    if (opts.orgId) params.set('org_id', opts.orgId);
    if (opts.light) params.set('light', 'true');
    if (opts.ids) params.set('ids', opts.ids.slice(0, 50).join(','));
    const qs = params.toString();
    const data = await requestJson(`/scans${qs ? `?${qs}` : ''}`, tr('Could not load the scans.', 'Impossibile caricare le scansioni.'), { signal: opts.signal });
    return Array.isArray(data) ? data.map(normalizeScan) : [];
  },

  async getScan(id: string): Promise<Scan> {
    return normalizeScan(await requestJson(`/scans/${enc(id)}`, tr(`Scan #${id} not found.`, `Scansione #${id} non trovata.`)));
  },

  async getScanDiff(id: string, baseId?: string): Promise<ScanDiff> {
    const raw = await requestJson(`/scans/${enc(id)}/diff${baseId ? `?base=${enc(baseId)}` : ''}`, tr('Could not compare the scans.', 'Impossibile confrontare le scansioni.'));
    const list = (v: any) => (Array.isArray(v) ? v.map(normalizeFinding) : []);
    return {
      base_scan_id: raw.base_scan_id !== null && raw.base_scan_id !== undefined ? String(raw.base_scan_id) : null,
      base_scan_name: raw.base_scan?.name || undefined,
      base_scan_date: raw.base_scan?.completed_at || raw.base_scan?.started_at || undefined,
      new: list(raw.new),
      resolved: list(raw.resolved),
      persisting: list(raw.persisting),
    };
  },

  async createScan(scanData: {
    org_id: string;
    agent_id?: string | null;
    name: string;
    targets: string;
    scan_type: string;
    engines: string[];
    config?: Record<string, any>;
    nmap_args?: string;
    nse_scripts?: string[];
    nuclei_tags?: string[];
    nuclei_severity?: string[];
    web_checks?: string[];
    zap_mode?: 'baseline' | 'full';
    onion_mode?: boolean;
    proxy_url?: string;
    enable_subdomain_enum?: boolean;
    subdomain_wordlist?: string;
    subdomain_checks?: string[];
    cascade_subdomains?: boolean;
    cascade_limit?: number;
    enable_dir_enum?: boolean;
    dir_wordlist?: string;
    dir_extensions?: string;
    dir_recursion?: boolean;
    dir_max_depth?: number;
    dir_rate_limit?: number;
    dir_time_limit?: number;
    enable_tech_fingerprint?: boolean;
    enable_cve_intel?: boolean;
    enable_external_osint?: boolean;
    internal_ad_config?: Record<string, any>;
  }): Promise<Scan> {
    return normalizeScan(await requestJson('/scans', tr('Could not start the scan.', 'Impossibile avviare la scansione.'), { method: 'POST', json: scanData }));
  },

  async stopScan(id: string): Promise<void> {
    await request(`/scans/${enc(id)}/stop`, tr('Could not stop the scan.', 'Impossibile interrompere la scansione.'), { method: 'POST' });
  },

  async deleteScan(id: string): Promise<void> {
    await request(`/scans/${enc(id)}`, tr('Could not delete the scan.', 'Impossibile eliminare la scansione.'), { method: 'DELETE' });
  },

  // Remote Probes & Agents
  async getAgents(orgId?: string): Promise<RemoteAgent[]> {
    const data = await requestJson(`/agents${orgQuery(orgId)}`, tr('Could not load the remote probes.', 'Impossibile caricare le sonde remote.'));
    return Array.isArray(data) ? data.map(normalizeAgent) : [];
  },

  async createAgent(payload: { org_id: string; name: string }): Promise<RemoteAgent> {
    return normalizeAgent(await requestJson('/agents', tr('Could not create the remote probe.', 'Errore creazione sonda remota.'), { method: 'POST', json: payload }));
  },

  async deleteAgent(id: string): Promise<void> {
    await request(`/agents/${enc(id)}`, tr('Could not delete the remote probe.', 'Impossibile eliminare la sonda remota.'), { method: 'DELETE' });
  },

  async downloadProbeScript(): Promise<void> {
    await triggerBlobDownload(await request('/agents/probe-script', tr('Could not download urielscan_probe.py.', 'Impossibile scaricare urielscan_probe.py.')), 'urielscan_probe.py');
  },

  // Findings
  async getFindings(scanId?: string, orgId?: string): Promise<Finding[]> {
    const path = scanId ? `/scans/${enc(scanId)}/findings` : `/findings${orgQuery(orgId)}`;
    const data = await requestJson(path, tr('Could not load the findings.', 'Impossibile caricare i finding.'));
    return Array.isArray(data) ? data.map(normalizeFinding) : [];
  },

  async updateFindingStatus(id: string, status: FindingStatus): Promise<Finding> {
    return normalizeFinding(await requestJson(`/findings/${enc(id)}`, tr('Could not update the finding status.', 'Impossibile aggiornare lo stato della vulnerabilità.'), {
      method: 'PATCH', json: { status },
    }));
  },

  // NSE Catalog & Hosts
  async getNSEScripts(): Promise<NSEScript[]> {
    const raw = await requestJson('/nmap/scripts', tr('Could not load the NSE catalog.', 'Impossibile caricare il catalogo NSE.'));
    const list = Array.isArray(raw) ? raw : (raw.scripts || []);
    return list.map((s: any) => ({
      name: s.id || s.name,
      categories: Array.isArray(s.categories) ? s.categories : [s.category || 'safe'],
      description: s.name && s.id && s.name !== s.id ? `${s.name} — ${s.description || ''}` : (s.description || ''),
      author: s.author,
      arguments: s.arguments || (s.args ? [s.args] : []),
    }));
  },

  async getHosts(scanId?: string): Promise<(HostInfo & { org_id?: string; scan_id?: string })[]> {
    const raw = await requestJson(scanId ? `/scans/${enc(scanId)}/hosts` : '/hosts', tr('Could not load the hosts.', 'Impossibile caricare gli host.'));
    return Array.isArray(raw)
      ? raw.map((h: any) => ({
          ...normalizeHost(h),
          org_id: h.org_id !== undefined ? String(h.org_id) : undefined,
          scan_id: h.scan_id !== undefined ? String(h.scan_id) : undefined,
        }))
      : [];
  },

  // AI Purple Team Analyst
  async analyzeWithAI(payload: {
    scan_id?: string;
    /** Leave out to analyse every finding of the scan. */
    finding_ids?: string[];
    mode: 'purple' | 'red' | 'blue' | 'executive';
    extra_prompt?: string;
    lang?: 'en' | 'it';
  }): Promise<{
    executive_summary: string;
    red_team_paths: string[];
    blue_team_priorities: string[];
    mitre_techniques: { id: string; name: string; tactic: string; description: string }[];
    remediation_script?: string;
  }> {
    const raw = await requestJson('/ai/analyze', tr('AI analysis failed.', 'Analisi AI fallita.'), { method: 'POST', json: payload });
    return {
      executive_summary: raw.executive_summary || '',
      red_team_paths: raw.red_team_paths || [],
      blue_team_priorities: raw.blue_team_priorities || [],
      mitre_techniques: raw.mitre_techniques || [],
      remediation_script: raw.remediation_script || undefined,
    };
  },

  // Schedules
  async getSchedules(orgId?: string): Promise<Schedule[]> {
    const data = await requestJson(`/schedules${orgQuery(orgId)}`, tr('Could not load the schedules.', 'Impossibile caricare le pianificazioni.'));
    return Array.isArray(data) ? data.map(normalizeSchedule) : [];
  },

  async createSchedule(schedule: Omit<Schedule, 'id' | 'last_run' | 'next_run'>): Promise<Schedule> {
    return normalizeSchedule(await requestJson('/schedules', tr('Could not create the schedule.', 'Impossibile creare la pianificazione.'), { method: 'POST', json: schedule }));
  },

  async updateSchedule(id: string, updates: Partial<Schedule>): Promise<Schedule> {
    return normalizeSchedule(await requestJson(`/schedules/${enc(id)}`, tr('Could not update the schedule.', 'Errore aggiornamento pianificazione.'), { method: 'PUT', json: updates }));
  },

  async deleteSchedule(id: string): Promise<void> {
    await request(`/schedules/${enc(id)}`, tr('Could not delete the schedule.', 'Impossibile eliminare la pianificazione.'), { method: 'DELETE' });
  },

  async runScheduleNow(id: string): Promise<{ success: boolean; scan_id: string }> {
    const raw = await requestJson(`/schedules/${enc(id)}/run`, tr('Could not run the schedule.', 'Impossibile eseguire la pianificazione.'), { method: 'POST' });
    return { success: true, scan_id: String(raw.scan_id) };
  },

  async downloadScanExport(scanId: string, format: ScanExportFormat, lang: 'en' | 'it' = 'en'): Promise<void> {
    const res = await request(`/scans/${enc(scanId)}/export?format=${format}&lang=${lang}`, tr('Export failed.', 'Esportazione fallita.'));
    await triggerBlobDownload(res, `urielscan_${scanId === 'ALL' ? 'all_scans' : `scan_${scanId}`}.${format}`);
  },

  async downloadCustomReport(payload: {
    scan_id: string | number;
    format: 'pdf' | 'docx' | 'html';
    report_title: string;
    classification: string;
    executive_notes: string;
    include_ai: boolean;
    include_evidence: boolean;
    include_host_topology: boolean;
    lang?: 'en' | 'it';
  }): Promise<void> {
    const res = await request('/reports/export', tr('Report generation failed.', 'Generazione report fallita.'), { method: 'POST', json: payload });
    await triggerBlobDownload(res, `urielscan_report_scan_${payload.scan_id}.${payload.format}`);
  },

  // Saved Reports Management
  async getReports(orgId?: string): Promise<SavedReport[]> {
    const data = await requestJson(`/reports${orgQuery(orgId)}`, tr('Could not load the saved reports.', 'Impossibile caricare i report salvati.'));
    return Array.isArray(data) ? data : [];
  },

  async deleteReport(reportId: string): Promise<void> {
    await request(`/reports/${enc(reportId)}`, tr('Could not delete the report.', 'Impossibile eliminare il report.'), { method: 'DELETE' });
  },

  async downloadSavedReport(reportId: string): Promise<void> {
    const res = await request(`/reports/${enc(reportId)}/download`, tr('Could not download the report.', 'Impossibile scaricare il report.'));
    await triggerBlobDownload(res, `${reportId}.${reportExtension(res)}`);
  },

  /**
   * Content of a saved report for the in-app viewer. HTML is returned as text for a sandboxed frame:
   * a blob: page would run with this app's origin and could read the session token.
   * Returns null for formats a browser cannot show (DOCX): those are downloaded instead.
   */
  async viewSavedReport(reportId: string): Promise<{ kind: 'html'; html: string } | { kind: 'pdf'; blob: Blob } | null> {
    const res = await request(`/reports/${enc(reportId)}/view`, tr('Could not open the report.', 'Impossibile aprire il report.'));
    const ext = reportExtension(res);
    if (ext === 'html') return { kind: 'html', html: await res.text() };
    if (ext === 'pdf') return { kind: 'pdf', blob: new Blob([await res.arrayBuffer()], { type: 'application/pdf' }) };
    await triggerBlobDownload(res, `${reportId}.${ext}`);
    return null;
  },

  // Saved AI Purple Analyst Reports
  async getAiReports(orgId?: string): Promise<SavedAIReport[]> {
    const data = await requestJson(`/ai/reports${orgQuery(orgId)}`, tr('Could not load the AI reports.', 'Impossibile caricare i report AI.'));
    return Array.isArray(data) ? data : [];
  },

  async deleteAiReport(reportId: string): Promise<void> {
    await request(`/ai/reports/${enc(reportId)}`, tr('Could not delete the AI report.', 'Impossibile eliminare il report AI.'), { method: 'DELETE' });
  },

  // NAT Loopback Guard Check
  async checkNatLoopback(targets: string): Promise<NatCheckResult> {
    return requestJson(`/network/nat-check?targets=${enc(targets)}`, tr('NAT check failed.', 'Verifica NAT fallita.'));
  },

  // Remote Probe Self-Contained Installers (.msi / .sh)
  /** Replaces the probe key only with `rotate: true`; otherwise 409 for a probe that already has one. */
  async createProbeInstallerLink(
    agentId: string | number,
    payload: { platform: 'windows_msi' | 'linux_sh'; server_url?: string; token?: string; insecure?: boolean; rotate?: boolean }
  ): Promise<ProbeInstallerPackage> {
    return requestJson(`/agents/${enc(agentId)}/installer-link`, tr('Could not prepare the probe installer.', "Impossibile preparare l'installer della sonda."), { method: 'POST', json: payload });
  },

  async getCloudCatalog(): Promise<CloudCatalog> {
    return requestJson('/cloud/catalog', tr('Could not load the Cloud Security catalog.', 'Impossibile caricare il catalogo Cloud Security.'));
  },

  async getCloudProfiles(orgId?: string): Promise<CloudProfile[]> {
    const data = await requestJson(`/cloud/profiles${orgQuery(orgId)}`, tr('Could not load the cloud profiles.', 'Impossibile caricare i profili cloud.'));
    return Array.isArray(data) ? data : [];
  },

  async createCloudProfile(payload: {
    org_id: string | number;
    name: string;
    provider: string;
    credentials: Record<string, string>;
    region?: string;
  }): Promise<CloudProfile> {
    return requestJson('/cloud/profiles', tr('Could not save the cloud profile.', 'Errore salvataggio profilo cloud.'), { method: 'POST', json: payload });
  },

  async deleteCloudProfile(profileId: string): Promise<void> {
    await request(`/cloud/profiles/${enc(profileId)}`, tr('Could not delete the cloud profile.', 'Impossibile eliminare il profilo cloud.'), { method: 'DELETE' });
  },

  async launchCloudScan(payload: {
    org_id: string | number;
    name: string;
    provider: string;
    profile_id?: string;
    credentials?: Record<string, string>;
    region?: string;
    compliance?: string;
    services?: string[];
    severities?: string[];
  }): Promise<Scan> {
    return normalizeScan(await requestJson('/cloud/scans', tr('Could not start the Cloud Security audit.', "Impossibile avviare l'audit Cloud Security."), { method: 'POST', json: payload }));
  },

  async getInternalCatalog(): Promise<InternalADCatalog> {
    return requestJson('/internal/catalog', tr('Could not load the Internal & AD catalog.', 'Impossibile caricare il catalogo Internal & AD.'));
  },

  async getInternalInterfaces(): Promise<NetworkInterfaceItem[]> {
    const data = await requestJson('/internal/interfaces', tr('Could not load the network interfaces.', 'Impossibile caricare le interfacce di rete.'));
    return Array.isArray(data?.interfaces) ? data.interfaces : [];
  },

  async getResponderStatus(): Promise<ResponderSessionStatus> {
    return requestJson('/internal/responder/status', tr('Could not read the Responder status.', 'Impossibile leggere lo stato di Responder.'));
  },

  async startResponder(payload: {
    mode: 'passive' | 'active';
    active_authorized: boolean;
    interface: string;
    bind_ip: string;
    protocols?: Record<string, boolean>;
    options?: Record<string, boolean>;
  }): Promise<ResponderSessionStatus> {
    return requestJson('/internal/responder/start', tr('Could not start Responder.', 'Impossibile avviare Responder.'), { method: 'POST', json: payload });
  },

  async stopResponder(): Promise<ResponderSessionStatus> {
    return requestJson('/internal/responder/stop', tr('Could not stop Responder.', 'Impossibile fermare Responder.'), { method: 'POST' });
  },

  async installInternalTool(toolName: string): Promise<InstallResult> {
    return requestJson(`/internal/install/${enc(toolName)}`, tr(`${toolName} installation failed.`, `Installazione ${toolName} fallita.`), { method: 'POST' });
  },

  async launchInternalADScan(payload: {
    org_id: string | number;
    name: string;
    targets: string;
    domain?: string;
    username?: string;
    password?: string;
    enable_netexec: boolean;
    netexec_protocols: string[];
    netexec_checks: string[];
    enable_enum4linux: boolean;
    enable_bloodhound: boolean;
    enable_azurehound: boolean;
    azure_tenant_id?: string;
    azure_client_id?: string;
    azure_client_secret?: string;
    enable_responder: boolean;
    responder_mode: 'passive' | 'active';
    responder_active_authorized: boolean;
    responder_duration_sec: number;
    responder_interface?: string;
  }): Promise<Scan> {
    return normalizeScan(await requestJson('/internal/scans', tr('Could not start the Internal & AD audit.', "Impossibile avviare l'audit Internal & AD."), { method: 'POST', json: payload }));
  },

  async uploadIdentityArchive(form: FormData): Promise<Scan> {
    return normalizeScan(await requestJson('/internal/analyze-upload', tr('Could not analyse the BloodHound/AzureHound file.', 'Errore analisi file BloodHound/AzureHound.'), { method: 'POST', form }));
  },

  async downloadInternalExport(scanId: string): Promise<void> {
    const res = await request(`/internal/exports/${enc(scanId)}`, tr('BloodHound/AzureHound archive not available.', 'Archivio BloodHound/AzureHound non disponibile.'));
    await triggerBlobDownload(res, `urielscan_ad_scan_${scanId}.zip`);
  },
};

export type ScanExportFormat = 'csv' | 'txt' | 'pdf' | 'json' | 'sarif';

function reportExtension(res: Response): 'pdf' | 'docx' | 'html' {
  const type = res.headers.get('Content-Type') || '';
  if (type.includes('pdf')) return 'pdf';
  return type.includes('wordprocessingml') ? 'docx' : 'html';
}

async function triggerBlobDownload(res: Response, fallbackFilename: string): Promise<void> {
  const blob = await res.blob();
  const disposition = res.headers.get('Content-Disposition') || '';
  const match = disposition.match(/filename="?([^";]+)"?/i);
  downloadBlob(blob, match?.[1] || fallbackFilename);
}

export function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  // Some browsers start reading the blob after click() returns.
  setTimeout(() => URL.revokeObjectURL(url), 30000);
}
