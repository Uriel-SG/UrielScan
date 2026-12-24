/** Quick profiles shared by the scan studio and the scheduler. */
/** Checks of the native web engine that only read; the injection probes send payloads. */
export const PASSIVE_WEB_CHECKS = ['headers', 'cors', 'cookies', 'sensitive_files', 'ssl'];
const INJECTION_WEB_CHECKS = ['sqli_probe', 'xss_probe'];
const ALL_WEB_CHECKS = [...PASSIVE_WEB_CHECKS, ...INJECTION_WEB_CHECKS];

export interface ProfileTemplate {
  id: string;
  name: string;
  description: string;
  engines: string[];
  ports: string;
  nmapFlags: { [flag: string]: boolean };
  nseScripts: string[];
  nucleiSeverity: string[];
  nucleiTags: string[];
  webChecks: string[];
}

export const getProfiles = (L: (en: string, it: string) => string): ProfileTemplate[] => [
  {
    id: 'full-purple',
    name: L('Full Purple Assessment (Network + Web)', 'Full Purple Assessment (Rete + Web)'),
    description: L('Complete offensive/defensive assessment: Nmap NSE, Nuclei OWASP templates, OWASP ZAP, and Native Engine across network and web.', 'Valutazione completa offensiva/difensiva: Nmap NSE, Nuclei, OWASP ZAP e Native Engine su rete e web.'),
    engines: ['nmap', 'native_web', 'native_net', 'nuclei', 'zap'],
    ports: 'top-1000',
    nmapFlags: { '-sV': true, '-sC': true, '-O': true, '-Pn': true, '-T4': true, '-sS': true },
    nseScripts: ['ssl-enum-ciphers', 'http-headers', 'ssl-cert', 'http-title', 'ssh2-enum-algos', 'banner'],
    nucleiSeverity: ['critical', 'high', 'medium'],
    nucleiTags: ['cve', 'owasp', 'misconfig', 'exposure'],
    webChecks: ALL_WEB_CHECKS
  },
  {
    id: 'quick-discovery',
    name: L('Quick Network Discovery', 'Quick Network Discovery'),
    description: L('Rapid reconnaissance scan: host discovery, top open ports, and service banners in seconds.', 'Scansione rapida di ricognizione: host discovery, top porte aperte e banner dei servizi in pochi secondi.'),
    engines: ['nmap', 'native_net'],
    ports: 'top-100',
    nmapFlags: { '-sV': true, '-sC': false, '-O': false, '-Pn': true, '-T4': true, '-sS': true },
    nseScripts: ['banner'],
    nucleiSeverity: ['critical', 'high'],
    nucleiTags: ['cve'],
    webChecks: PASSIVE_WEB_CHECKS
  },
  {
    id: 'nse-sweep',
    name: L('NSE Vulnerability Sweep', 'NSE Vulnerability Sweep'),
    description: L('Massive sweep with Nmap NSE scripts for known vulnerabilities (EternalBlue, Path Traversal, weak SSL).', 'Sweep massivo con script Nmap NSE per vulnerabilità note (EternalBlue, Path Traversal, SSL deboli).'),
    engines: ['nmap'],
    ports: 'top-1000',
    nmapFlags: { '-sV': true, '-sC': true, '-O': true, '-Pn': true, '-T4': true, '-sS': true },
    nseScripts: ['vuln', 'ssl-enum-ciphers', 'smb-vuln-ms17-010'],
    nucleiSeverity: [],
    nucleiTags: [],
    webChecks: PASSIVE_WEB_CHECKS
  },
  {
    id: 'web-owasp',
    name: L('Web Application & OWASP Audit', 'Web Application & OWASP Audit'),
    description: L('Audit focused on HTTP/HTTPS applications, security headers, sensitive files, OWASP ZAP, and Nuclei templates.', 'Audit incentrato su applicazioni HTTP/HTTPS, security headers, file sensibili, OWASP ZAP e Nuclei templates.'),
    engines: ['native_web', 'nuclei', 'zap'],
    ports: '80,443,8080,8443',
    nmapFlags: { '-sV': true, '-sC': false, '-O': false, '-Pn': true, '-T4': true, '-sS': false },
    nseScripts: ['http-headers', 'http-title', 'http-enum'],
    nucleiSeverity: ['critical', 'high', 'medium', 'low', 'info'],
    nucleiTags: ['owasp', 'cve', 'exposure', 'misconfig'],
    webChecks: ALL_WEB_CHECKS
  },
  {
    id: 'ssl-crypto',
    name: L('SSL/TLS & Crypto Check', 'SSL/TLS & Crypto Check'),
    description: L('In-depth cryptographic inspection of X.509 certificates, weak cipher suites, TLS 1.0/1.1, and HSTS.', 'Ispezione crittografica approfondita dei certificati X.509, cipher suite deboli, TLS 1.0/1.1 e HSTS.'),
    engines: ['nmap', 'native_web', 'native_net'],
    ports: '443,8443',
    nmapFlags: { '-sV': true, '-sC': false, '-O': false, '-Pn': true, '-T4': true, '-sS': false },
    nseScripts: ['ssl-enum-ciphers', 'ssl-cert'],
    nucleiSeverity: ['medium', 'low', 'info'],
    nucleiTags: ['ssl', 'tls'],
    webChecks: ['headers', 'ssl']
  },
  {
    id: 'internal-ad',
    name: L('Internal & AD Security', 'Internal & AD Security'),
    description: L(
      'Internal LAN, Active Directory & Entra ID audit: Responder listener, NetExec modular flags, Enum4linux-ng, BloodHound & AzureHound.',
      'Audit rete interna LAN, Active Directory & Entra ID: listener Responder, flag modulari NetExec, Enum4linux-ng, BloodHound & AzureHound.'
    ),
    engines: ['internal_ad'],
    ports: '88,135,139,389,445,636,3389,5985',
    nmapFlags: { '-sV': true, '-sC': true, '-O': false, '-Pn': true, '-T4': true, '-sS': true },
    nseScripts: ['smb-os-discovery', 'smb2-security-mode', 'ldap-rootdse'],
    nucleiSeverity: ['critical', 'high', 'medium'],
    nucleiTags: ['network', 'smb'],
    webChecks: PASSIVE_WEB_CHECKS
  }
];

/** The TLS audit is an engine of its own for the server: it follows the TLS check of Native Web. */
export const withTlsEngine = (engines: string[], webChecks: string[]): string[] =>
  engines.includes('native_web') && webChecks.includes('ssl') ? [...engines, 'native_ssl'] : engines;

/** The settings a profile stands for, in the form the scan engines read. */
export const profileScanConfig = (p: ProfileTemplate): Record<string, unknown> => ({
  profile: p.name,
  engines: withTlsEngine(p.engines, p.webChecks),
  ports: p.ports,
  nmap_flags: Object.keys(p.nmapFlags).filter((f) => p.nmapFlags[f]).join(' '),
  nse_scripts: p.nseScripts,
  nuclei_tags: p.nucleiTags,
  nuclei_severities: p.nucleiSeverity,
  // Nobody watches a scheduled run: no injection probes, ZAP without attacks
  web_checks: p.webChecks.filter((c) => PASSIVE_WEB_CHECKS.includes(c)),
  zap_mode: 'baseline',
});
