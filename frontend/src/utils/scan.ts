import type { EngineOutcome, Finding, Scan, ScanStatus } from '../types';

type Translate = (en: string, it: string) => string;

export const isActiveScan = (s: Pick<Scan, 'status'>) =>
  s.status === 'running' || s.status === 'queued' || s.status === 'pending';

/** Resolved and false-positive findings do not count as exposure. */
export const isOpenFinding = (f: Pick<Finding, 'status'>) =>
  f.status !== 'resolved' && f.status !== 'false_positive';

export function scanStatusLabel(status: ScanStatus, L: Translate): string {
  switch (status) {
    case 'running': return L('RUNNING', 'IN CORSO');
    case 'queued': return L('QUEUED', 'IN CODA');
    case 'pending': return L('PENDING', 'IN ATTESA');
    case 'completed': return L('COMPLETED', 'COMPLETATA');
    case 'failed': return L('FAILED', 'FALLITA');
    case 'stopped': return L('STOPPED', 'INTERROTTA');
    default: return String(status).toUpperCase();
  }
}

export function scanStatusClass(scan: Pick<Scan, 'status' | 'incomplete'>): string {
  switch (scan.status) {
    case 'running': return 'bg-amber-950/30 border-amber-600 text-amber-400';
    case 'queued':
    case 'pending': return 'bg-cyan-950/40 border-cyan-800 text-cyan-300';
    case 'failed': return 'bg-red-950/40 border-red-600/70 text-red-400';
    case 'stopped': return 'bg-amber-950/30 border-amber-600 text-amber-400';
    case 'completed':
      return scan.incomplete
        ? 'bg-amber-950/30 border-amber-600 text-amber-400'
        : 'bg-emerald-950/30 border-emerald-600 text-emerald-400';
    default: return 'bg-subtle border-theme text-theme-secondary';
  }
}

export function engineOutcomeLabel(status: EngineOutcome['status'], L: Translate): string {
  switch (status) {
    case 'ok': return L('OK', 'OK');
    case 'partial': return L('PARTIAL', 'PARZIALE');
    case 'failed': return L('FAILED', 'FALLITO');
    default: return L('SKIPPED', 'NON ESEGUITO');
  }
}

export function engineOutcomeClass(status: EngineOutcome['status']): string {
  switch (status) {
    case 'ok': return 'bg-emerald-950/30 border-emerald-600 text-emerald-400';
    case 'failed': return 'bg-red-950/40 border-red-600/70 text-red-400';
    default: return 'bg-amber-950/30 border-amber-600 text-amber-400';
  }
}

export const ENGINE_LABELS: Record<string, string> = {
  web_discovery: 'Web Discovery',
  nmap: 'Nmap NSE',
  nuclei: 'Nuclei',
  zap: 'OWASP ZAP',
  native: 'Native',
  native_web: 'Native Web',
  native_net: 'Native Net',
  native_ssl: 'Native SSL',
  subraptor: 'SubRaptor',
  subfinder: 'Subfinder',
  httpx: 'PD httpx',
  subzy: 'Subzy Takeover',
  dns_zone: 'DNS Zone AXFR',
  feroxbuster: 'Feroxbuster',
  dir_enum: 'Directory Enum',
  subdomain_enum: 'Subdomain Enum',
  tech_fingerprint: 'Tech Fingerprint',
  cve_intel: 'CVE Intel',
  external_osint: 'External OSINT',
  prowler: 'Prowler',
  netexec: 'NetExec',
  enum4linux_ng: 'enum4linux-ng',
  bloodhound: 'BloodHound',
  azurehound: 'AzureHound',
  responder: 'Responder',
  internal_ad: 'Internal & AD',
};

export const engineLabel = (id: string) => ENGINE_LABELS[id] || id;

export function formatDateTime(iso: string | null | undefined, locale: string, fallback: string): string {
  if (!iso) return fallback;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.toLocaleDateString(locale)} • ${d.toLocaleTimeString(locale, { hour: '2-digit', minute: '2-digit' })}`;
}
