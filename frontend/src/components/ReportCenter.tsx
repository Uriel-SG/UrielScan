import React, { useState, useEffect, useRef } from 'react';
import {
  FileText,
  Printer,
  Download,
  Eye,
  X,
  Loader2,
  FileEdit,
  ChevronDown,
  Clock,
  Trash2,
  List,
  ArrowLeft,
  Search
} from 'lucide-react';
import { Scan, Finding, Organization, ScannerProfile, SavedReport } from '../types';
import { api } from '../services/api';
import { useToast, ConfirmModal } from './UIFeedback';
import { useI18n } from '../i18n/LanguageContext';
import { usePermissions } from '../utils/permissions';
import { clickable, useDialog } from '../utils/ui';
import { engineLabel as engineName, engineOutcomeLabel, scanStatusLabel } from '../utils/scan';

interface ReportCenterProps {
  scans: Scan[];
  findings: Finding[];
  organizations: Organization[];
  scannerProfile: ScannerProfile;
  selectedScanId: string | null;
  selectedOrgId: string;
}

const SEVERITY_ORDER: Record<string, number> = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
  Info: 4,
};

const DEFAULT_TITLES = {
  en: 'Purple Team Security Assessment & Remediation Report',
  it: 'Report di Valutazione di Sicurezza Purple Team & Remediation',
};

const DEFAULT_NOTES = {
  en: 'This document contains the results of the security assessment conducted on the agreed scope. Critical and High level vulnerabilities require prompt corrective action according to the attached Blue Team roadmap.',
  it: 'Il presente documento contiene i risultati della valutazione di sicurezza condotta sul perimetro concordato. Le vulnerabilità di livello Critico e Alto richiedono azione correttiva tempestiva secondo la roadmap Blue Team allegata.',
};

export const ReportCenter: React.FC<ReportCenterProps> = ({
  scans,
  findings,
  organizations,
  scannerProfile,
  selectedScanId,
  selectedOrgId,
}) => {
  const { lang, locale, L } = useI18n();
  const { showToast } = useToast();
  const { canOperate } = usePermissions();
  const [chosenScanId, setScanId] = useState<string>(selectedScanId || '');
  // 'ALL' or a scan of another tenant is not a valid source: fall back to the first one listed
  const scanId = scans.some((s) => s.id === chosenScanId) ? chosenScanId : scans[0]?.id || '';
  const [scanDetails, setScanDetails] = useState<Scan | null>(null);
  const [detailsError, setDetailsError] = useState<string | null>(null);
  const [viewer, setViewer] = useState<{ title: string; html?: string; pdfUrl?: string } | null>(null);
  const [isOpeningReport, setIsOpeningReport] = useState<boolean>(false);
  const [hasCustomTitle, setHasCustomTitle] = useState<boolean>(false);
  const [hasCustomNotes, setHasCustomNotes] = useState<boolean>(false);
  const [reportTitle, setReportTitle] = useState<string>(() => (lang === 'it' ? DEFAULT_TITLES.it : DEFAULT_TITLES.en));
  const [classification, setClassification] = useState<'CONFIDENTIAL' | 'STRICTLY CONFIDENTIAL' | 'INTERNAL' | 'RESTRICTED'>('CONFIDENTIAL');
  const [includeAI, setIncludeAI] = useState<boolean>(true);
  const [includeEvidence, setIncludeEvidence] = useState<boolean>(true);
  const [includeHostTopology, setIncludeHostTopology] = useState<boolean>(true);
  const [executiveNotes, setExecutiveNotes] = useState<string>(() => (lang === 'it' ? DEFAULT_NOTES.it : DEFAULT_NOTES.en));

  useEffect(() => {
    if (!hasCustomTitle) {
      setReportTitle(lang === 'it' ? DEFAULT_TITLES.it : DEFAULT_TITLES.en);
    }
    if (!hasCustomNotes) {
      setExecutiveNotes(lang === 'it' ? DEFAULT_NOTES.it : DEFAULT_NOTES.en);
    }
  }, [lang, hasCustomTitle, hasCustomNotes]);

  const [isPreviewOpen, setIsPreviewOpen] = useState<boolean>(false);
  const [exportingFormat, setExportingFormat] = useState<'docx' | 'pdf' | 'html' | null>(null);
  const [urielLogoDataUri, setUrielLogoDataUri] = useState<string>('');
  const [savedReports, setSavedReports] = useState<SavedReport[]>([]);
  const [selectedReportId, setSelectedReportId] = useState<string | null>(null);
  const [isReportDropdownOpen, setIsReportDropdownOpen] = useState<boolean>(false);
  const [showAllReports, setShowAllReports] = useState<boolean>(false);
  const [reportSearch, setReportSearch] = useState<string>('');
  const [reportToDelete, setReportToDelete] = useState<SavedReport | null>(null);
  const [isDeletingReport, setIsDeletingReport] = useState<boolean>(false);
  const reportDropdownRef = useRef<HTMLDivElement>(null);
  const activeSavedReport = savedReports.find((r) => r.id === selectedReportId) || savedReports[0] || null;

  const loadSavedReports = async () => {
    try {
      setSavedReports(await api.getReports(selectedOrgId));
    } catch (err: any) {
      showToast(err.message, 'error');
    }
  };

  useEffect(() => {
    loadSavedReports();
  }, [selectedOrgId]);

  // Hosts and AI analysis are only in the full scan, not in the list
  useEffect(() => {
    setScanDetails(null);
    setDetailsError(null);
    if (!scanId) return;
    let cancelled = false;
    api.getScan(scanId)
      .then((d) => !cancelled && setScanDetails(d))
      .catch((e) => !cancelled && setDetailsError(e.message));
    return () => {
      cancelled = true;
    };
  }, [scanId]);

  const closeViewer = () => {
    if (viewer?.pdfUrl) URL.revokeObjectURL(viewer.pdfUrl);
    setViewer(null);
  };

  const openReport = async (r: SavedReport) => {
    setSelectedReportId(r.id);
    setIsOpeningReport(true);
    try {
      const content = await api.viewSavedReport(r.id);
      if (!content) {
        showToast(L('This format cannot be shown in the browser: the file was downloaded.', 'Formato non visualizzabile nel browser: il file è stato scaricato.'), 'info');
      } else if (content.kind === 'html') {
        setViewer({ title: r.title, html: content.html });
      } else {
        setViewer({ title: r.title, pdfUrl: URL.createObjectURL(content.blob) });
      }
    } catch (err: any) {
      showToast(err.message, 'error');
    } finally {
      setIsOpeningReport(false);
    }
  };

  const downloadReport = (r: SavedReport) => {
    setSelectedReportId(r.id);
    api.downloadSavedReport(r.id).catch((err) => showToast(err.message, 'error'));
  };

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (reportDropdownRef.current && !reportDropdownRef.current.contains(e.target as Node)) {
        setIsReportDropdownOpen(false);
      }
    };
    const onEscape = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setIsReportDropdownOpen(false);
    };
    document.addEventListener('mousedown', onDocClick);
    document.addEventListener('keydown', onEscape);
    return () => {
      document.removeEventListener('mousedown', onDocClick);
      document.removeEventListener('keydown', onEscape);
    };
  }, []);

  const formatReportDate = (iso?: string) => {
    if (!iso) return L('N/A', 'N/D');
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return L('N/A', 'N/D');
    return `${d.toLocaleDateString(locale)} • ${d.toLocaleTimeString(locale, { hour: '2-digit', minute: '2-digit' })}`;
  };

  const getReportFormat = (r: SavedReport): string => {
    const fmt = r.summary?.format;
    if (fmt) return fmt.toUpperCase();
    const fp = (r.file_path || '').toLowerCase();
    if (fp.endsWith('.pdf')) return 'PDF';
    if (fp.endsWith('.docx')) return 'DOCX';
    return 'HTML';
  };

  useEffect(() => {
    let active = true;
    fetch('/urielscan-header-uriel-ops.png')
      .then((res) => (res.ok ? res.blob() : null))
      .then((blob) => {
        if (!blob || !active) return;
        const reader = new FileReader();
        reader.onloadend = () => {
          if (active && typeof reader.result === 'string') {
            setUrielLogoDataUri(reader.result);
          }
        };
        reader.readAsDataURL(blob);
      })
      .catch(() => {});
    return () => { active = false; };
  }, []);

  const currentScan = scans.find((s) => s.id === scanId);
  const clientOrg = organizations.find((o) => o.id === currentScan?.org_id);
  const allScanFindings = findings.filter((f) => f.scan_id === currentScan?.id);
  // Same rule as the exported documents: false positives are left out, the rest is listed
  const closedCount = allScanFindings.filter((f) => f.status === 'false_positive').length;
  const scanFindings = allScanFindings.filter((f) => f.status !== 'false_positive').sort(
    (a, b) =>
      (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9) ||
      (b.cvss || 0) - (a.cvss || 0)
  );

  const criticalCount = scanFindings.filter((f) => f.severity === 'Critical').length;
  const highCount = scanFindings.filter((f) => f.severity === 'High').length;
  const mediumCount = scanFindings.filter((f) => f.severity === 'Medium').length;
  const lowCount = scanFindings.filter((f) => f.severity === 'Low').length;
  const infoCount = scanFindings.filter((f) => f.severity === 'Info').length;

  const escHtml = (val: unknown): string =>
    String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');

  const safeDataImg = (url?: string): string => {
    if (!url) return '';
    const trimmed = url.trim();
    if (/^data:image\/svg\+xml;base64,/i.test(trimmed)) {
      try {
        const decoded = atob(trimmed.split('base64,')[1] || '');
        if (decoded.includes('shieldGrad') || decoded.includes('PURPLE TEAM MSSP')) {
          return '';
        }
      } catch {
        return '';
      }
      return escHtml(trimmed);
    }
    if (/^data:image\/(png|jpeg|jpg|webp|gif);base64,/i.test(trimmed)) {
      return escHtml(trimmed);
    }
    return '';
  };

  const generateStandaloneHTML = () => {
    const clientFallback = L('Client', 'Cliente');
    const msspReportFallback = L('MSSP Report', 'MSSP Report');
    const safeTitle = escHtml(reportTitle);
    const safeClassification = escHtml(classification);
    const safeOrgName = escHtml(clientOrg?.name || clientFallback);
    const safeOrgIndustry = escHtml(clientOrg?.industry || 'N/A');
    const safeTargets = escHtml(currentScan?.targets || 'N/A');
    const safeMsspName = escHtml(scannerProfile.company_name);
    const safeMsspLogo = safeDataImg(scannerProfile.logo_url);
    const safeClientLogo = safeDataImg(clientOrg?.logo_url);
    const resolvedHeaderLogo = safeClientLogo || urielLogoDataUri;
    const clientLogoAlt = L('Client Logo', 'Logo Cliente');
    const resolvedHeaderLogoAlt = safeClientLogo ? clientLogoAlt : 'UrielScan';
    const safeExecNotes = escHtml(executiveNotes);
    const safeFooter = escHtml(scannerProfile.report_footer);
    const formattedDate = new Date().toLocaleDateString(locale);
    const msspLogoAlt = L('MSSP Logo', 'Logo MSSP');
    const targetOrgLabel = L('Target Organization', 'Organizzazione Destinataria');
    const scanTargetsLabel = L('Scan Targets', 'Target di Scansione');
    const execSummaryTitle = L('1. Executive Summary & Risk Posture', '1. Sintesi Esecutiva & Postura di Rischio');
    const critLabel = L('Critical', 'Critiche');
    const highLabel = L('High', 'Alte');
    const medLabel = L('Medium', 'Medie');
    const lowLabel = L('Low', 'Basse');
    const remediationTitle = L('Remediation Plan & Recommendations (Standard Template)', 'Piano di Remediation & Raccomandazioni (Template Standard)');
    const thPriority = L('Priority', 'Priorità');
    const thAction = L('Recommended Action', 'Azione Consigliata');
    const thSLA = L('SLA / Timeline', 'SLA / Tempistica');
    const thStatus = L('Status / Notes', 'Stato / Note');
    const p1Label = L('P1 - Immediate', 'P1 - Immediata');
    const p1Action = L(`Mitigation of ${criticalCount + highCount} high-impact findings (Critical/High).`, `Mitigazione di ${criticalCount + highCount} criticità ad alto impatto (Critical/High).`);
    const p1SLA = L('24 - 72 hours', '24 - 72 ore');
    const p1Status = L('[To be planned]', '[Da pianificare]');
    const p2Label = L('P2 - Medium Term', 'P2 - Medio Termine');
    const p2Action = L(`Configuration hardening and remediation of ${mediumCount} Medium findings.`, `Hardening configurazioni e remediation di ${mediumCount} finding Medi.`);
    const p2SLA = L('14 - 30 days', '14 - 30 giorni');
    const p3Label = L('P3 - Improvement', 'P3 - Miglioramento');
    const p3Action = L(`Periodic verification for ${lowCount + infoCount} Low/Informational findings.`, `Verifica periodica per ${lowCount + infoCount} finding Bassi/Informativi.`);
    const p3SLA = L('Next cycle', 'Prossimo ciclo');
    const findingsInventoryTitle = L('2. Vulnerability Findings Inventory', '2. Inventario Risultati di Vulnerabilità');
    const hostLabel = L('Host', 'Host');
    const portLabel = L('Port', 'Porta');
    const engineLabel = L('Engine', 'Motore');
    const blueTeamFixLabel = L('Blue Team Fix:', 'Fix Blue Team:');

    const outcomes = Object.entries(currentScan?.engine_status || {});
    const isPartial = Boolean(currentScan && (currentScan.status !== 'completed' || currentScan.incomplete));
    const coverageHtml = isPartial
      ? `<div style="font-size: 12px; background: #fffbeb; border-left: 3px solid #f59e0b; padding: 8px; margin: 12px 0;">
          <strong>${L('Incomplete coverage', 'Copertura incompleta')}</strong> — ${L('Scan status', 'Stato scansione')}: ${escHtml(scanStatusLabel(currentScan!.status, L))}.
          ${L('Missing findings do not mean the target is safe.', "L'assenza di finding non significa che il target sia sicuro.")}
          ${outcomes.filter(([, o]) => o.status !== 'ok').length ? `<ul style="margin: 4px 0 0 16px; padding: 0;">${outcomes.filter(([, o]) => o.status !== 'ok').map(([id, o]) => `<li>${escHtml(engineName(id))}: ${escHtml(engineOutcomeLabel(o.status, L))}${o.reason ? ` — ${escHtml(o.reason)}` : ''}</li>`).join('')}</ul>` : ''}
        </div>`
      : '';
    const ai = includeAI ? scanDetails?.ai_analysis : undefined;
    const listHtml = (items: string[]) => `<ul style="font-size: 12px; padding-left: 18px;">${items.map((i) => `<li>${escHtml(i)}</li>`).join('')}</ul>`;
    const aiHtml = ai
      ? `<h2>${L('AI Purple Team Analysis', 'Analisi Purple Team AI')}</h2>
         <p style="font-size: 13px; white-space: pre-line;">${escHtml(ai.executive_summary)}</p>
         ${ai.red_team_paths.length ? `<strong style="font-size: 12px;">Red Team</strong>${listHtml(ai.red_team_paths)}` : ''}
         ${ai.blue_team_priorities.length ? `<strong style="font-size: 12px;">Blue Team</strong>${listHtml(ai.blue_team_priorities)}` : ''}`
      : '';
    const hosts = includeHostTopology ? scanDetails?.hosts || [] : [];
    const hostsHtml = hosts.length
      ? `<h2>${L('Host & Port Topology', 'Topologia Host & Porte')}</h2>
         <table style="width: 100%; border-collapse: collapse; font-size: 12px;">
           ${hosts.map((h) => `<tr>
             <td style="padding: 6px; border: 1px solid #d1d5db; font-family: monospace;">${escHtml(h.ip)}${h.hostname && h.hostname !== h.ip ? `<br>${escHtml(h.hostname)}` : ''}</td>
             <td style="padding: 6px; border: 1px solid #d1d5db;">${escHtml(h.os || '')}</td>
             <td style="padding: 6px; border: 1px solid #d1d5db; font-family: monospace;">${h.ports.map((p) => escHtml(`${p.port}/${p.protocol} ${p.service || ''} ${p.version || ''}`.trim())).join('<br>') || '-'}</td>
           </tr>`).join('')}
         </table>`
      : '';
    const closedNote = closedCount
      ? `<p style="font-size: 12px; color: #4b5563;">${L(`${closedCount} finding(s) marked as false positive are not listed.`, `${closedCount} finding contrassegnati come falsi positivi non sono elencati.`)}</p>`
      : '';

    return `<!DOCTYPE html>
<html lang="${lang}">
<head>
  <meta charset="UTF-8">
  <title>${safeTitle} - ${escHtml(clientOrg?.name || msspReportFallback)}</title>
  <style>
    @page { size: A4; margin: 15mm; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #111315; line-height: 1.5; margin: 0; padding: 24px; background: #fff; }
    .header-bar { display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid #111315; padding-bottom: 15px; margin-bottom: 25px; }
    .badge { display: inline-block; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 11px; text-transform: uppercase; }
    .badge-confidential { background: #fee2e2; color: #991b1b; }
    .badge-crit, .badge-critical { background: #ef4444; color: #fff; }
    .badge-high { background: #ea580c; color: #fff; }
    .badge-med { background: #f59e0b; color: #fff; }
    .badge-medium { background: #f59e0b; color: #fff; }
    .badge-low { background: #0284c7; color: #fff; }
    .badge-info { background: #64748b; color: #fff; }
    h1 { font-size: 20px; color: #111315; margin: 0 0 5px 0; }
    h2 { font-size: 15px; color: #111315; border-bottom: 1px solid #e5e7eb; padding-bottom: 5px; margin-top: 25px; }
    .grid-kpi { display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin: 15px 0; }
    .kpi-card { background: #f9fafb; border: 1px solid #e5e7eb; padding: 10px; border-radius: 4px; text-align: center; }
    .kpi-num { font-size: 20px; font-weight: bold; }
    .kpi-num.crit { color: #ef4444; }
    .kpi-num.high { color: #ea580c; }
    .finding-card { border: 1px solid #d1d5db; border-radius: 4px; padding: 12px; margin-bottom: 12px; page-break-inside: avoid; }
    .evidence-box { background: #0f172a; color: #34d399; font-family: monospace; font-size: 11px; padding: 10px; border-radius: 4px; overflow-x: auto; margin-top: 8px; white-space: pre-wrap; }
    .footer { margin-top: 40px; padding-top: 15px; border-top: 1px solid #e5e7eb; font-size: 11px; color: #6b7280; text-align: center; }
  </style>
</head>
<body>
  <div class="header-bar">
    <div style="display: flex; align-items: center; gap: 12px;">
      ${safeMsspLogo ? `<img src="${safeMsspLogo}" alt="${msspLogoAlt}" style="max-height: 40px; max-width: 120px; object-fit: contain;" />` : ''}
      <div>
        <div style="font-weight: 800; font-size: 16px; letter-spacing: 0.4px;">${safeMsspName}</div>
        <div style="margin-top: 4px;">
          <span class="badge badge-confidential">${safeClassification}</span>
          <span style="font-size: 11px; color: #6b7280; margin-left: 8px;">${L('Date', 'Data')}: ${formattedDate}</span>
        </div>
      </div>
    </div>
    <div style="display: flex; align-items: center; justify-content: flex-end; text-align: right;">
      ${resolvedHeaderLogo ? `<img src="${escHtml(resolvedHeaderLogo)}" alt="${escHtml(resolvedHeaderLogoAlt)}" style="max-height: 36px; width: auto; object-fit: contain;" />` : '<div style="font-weight: 800; font-size: 18px; letter-spacing: 0.5px; color: #1e3a5f;">URIELSCAN</div>'}
    </div>
  </div>

  <div style="margin-bottom: 18px;">
    <h1>${safeTitle}</h1>
    <div style="font-size: 13px; color: #4b5563;">
      ${targetOrgLabel}: <strong>${safeOrgName}</strong> ${clientOrg?.industry ? `(${safeOrgIndustry})` : ''}<br>
      ${scanTargetsLabel}: <code>${safeTargets}</code>
    </div>
  </div>

  <h2>${execSummaryTitle}</h2>
  <p style="font-size: 13px; white-space: pre-line;">${safeExecNotes}</p>
  ${coverageHtml}

  <div class="grid-kpi">
    <div class="kpi-card"><div class="kpi-num crit">${criticalCount}</div><div style="font-size:11px;">${critLabel}</div></div>
    <div class="kpi-card"><div class="kpi-num high">${highCount}</div><div style="font-size:11px;">${highLabel}</div></div>
    <div class="kpi-card"><div class="kpi-num">${mediumCount}</div><div style="font-size:11px;">${medLabel}</div></div>
    <div class="kpi-card"><div class="kpi-num">${lowCount}</div><div style="font-size:11px;">${lowLabel}</div></div>
    <div class="kpi-card"><div class="kpi-num" style="color:#64748b;">${infoCount}</div><div style="font-size:11px;">Info</div></div>
  </div>

  <h2>${remediationTitle}</h2>
  <table style="width: 100%; border-collapse: collapse; font-size: 12px; margin-bottom: 20px;">
    <thead>
      <tr style="background: #f3f4f6; text-align: left;">
        <th style="padding: 8px; border: 1px solid #d1d5db;">${thPriority}</th>
        <th style="padding: 8px; border: 1px solid #d1d5db;">${thAction}</th>
        <th style="padding: 8px; border: 1px solid #d1d5db;">${thSLA}</th>
        <th style="padding: 8px; border: 1px solid #d1d5db;">${thStatus}</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td style="padding: 8px; border: 1px solid #d1d5db; font-weight: bold; color: #dc2626;">${p1Label}</td>
        <td style="padding: 8px; border: 1px solid #d1d5db;">${p1Action}</td>
        <td style="padding: 8px; border: 1px solid #d1d5db;">${p1SLA}</td>
        <td style="padding: 8px; border: 1px solid #d1d5db;">${p1Status}</td>
      </tr>
      <tr>
        <td style="padding: 8px; border: 1px solid #d1d5db; font-weight: bold; color: #d97706;">${p2Label}</td>
        <td style="padding: 8px; border: 1px solid #d1d5db;">${p2Action}</td>
        <td style="padding: 8px; border: 1px solid #d1d5db;">${p2SLA}</td>
        <td style="padding: 8px; border: 1px solid #d1d5db;">${p1Status}</td>
      </tr>
      <tr>
        <td style="padding: 8px; border: 1px solid #d1d5db; font-weight: bold; color: #2563eb;">${p3Label}</td>
        <td style="padding: 8px; border: 1px solid #d1d5db;">${p3Action}</td>
        <td style="padding: 8px; border: 1px solid #d1d5db;">${p3SLA}</td>
        <td style="padding: 8px; border: 1px solid #d1d5db;">${p1Status}</td>
      </tr>
    </tbody>
  </table>

  ${aiHtml}

  <h2>${findingsInventoryTitle}</h2>
  ${closedNote}
  ${scanFindings.map((f, i) => `
    <div class="finding-card">
      <div style="display: flex; justify-content: space-between;">
        <strong>#${i + 1} ${escHtml(f.title)}${f.status === 'resolved' ? ` (${L('resolved', 'risolto')})` : ''}</strong>
        <span class="badge badge-${escHtml(f.severity.toLowerCase())}">${escHtml(f.severity)} (CVSS ${f.cvss.toFixed(1)})</span>
      </div>
      <div style="font-size: 11px; color: #4b5563; font-family: monospace; margin: 4px 0;">${hostLabel}: ${escHtml(f.host)} | ${portLabel}: ${escHtml(f.port || 'N/A')} | ${engineLabel}: ${escHtml(f.source_engine.toUpperCase())}</div>
      <p style="font-size: 12px; margin: 6px 0;">${escHtml(f.description)}</p>
      ${f.remediation ? `<div style="font-size: 12px; background: #ecfdf5; border-left: 3px solid #10b981; padding: 6px; margin-top: 6px;"><strong>${blueTeamFixLabel}</strong> ${escHtml(f.remediation)}</div>` : ''}
      ${includeEvidence && f.evidence ? `<pre class="evidence-box">${escHtml(f.evidence)}</pre>` : ''}
    </div>
  `).join('')}

  ${hostsHtml}

  <div class="footer">
    ${safeFooter}
  </div>
</body>
</html>`;
  };

  // The report runs in a sandboxed frame without scripts; printing is started from here, because the
  // CSP blocks inline handlers inside the document.
  const printFrameRef = useRef<HTMLIFrameElement>(null);
  // `id` remounts the frame, so that printing the same document twice works
  const [printJob, setPrintJob] = useState<{ id: number; html: string } | null>(null);
  const handlePrintPDF = () => setPrintJob({ id: Date.now(), html: generateStandaloneHTML() });
  const handlePrintFrameLoaded = () => {
    const win = printFrameRef.current?.contentWindow;
    if (!win) return;
    win.focus();
    win.print();
  };

  const previewRef = useDialog(isPreviewOpen, () => setIsPreviewOpen(false));
  const viewerRef = useDialog(viewer !== null, closeViewer);
  const detailsPending = Boolean(currentScan) && !scanDetails && !detailsError;

  const viewerModal = viewer && (
    <div className="fixed inset-0 !mt-0 z-50 flex items-center justify-center p-2 sm:p-4 bg-black/70">
      <div ref={viewerRef} role="dialog" aria-modal="true" aria-label={viewer.title} tabIndex={-1} className="card-industrial w-full max-w-5xl h-[90vh] flex flex-col overflow-hidden shadow-2xl">
        <div className="flex items-center justify-between gap-2 p-3 border-b border-theme bg-subtle">
          <span className="text-xs font-bold text-theme-primary truncate">{viewer.title}</span>
          <button onClick={closeViewer} aria-label={L('Close', 'Chiudi')} className="btn-secondary p-1">
            <X className="w-4 h-4" />
          </button>
        </div>
        {viewer.html !== undefined ? (
          <iframe title={viewer.title} sandbox="" srcDoc={viewer.html} className="flex-1 w-full bg-white border-0" />
        ) : (
          <iframe title={viewer.title} src={viewer.pdfUrl} className="flex-1 w-full bg-white border-0" />
        )}
      </div>
    </div>
  );

  const handleDownloadBackendReport = async (format: 'docx' | 'pdf' | 'html') => {
    if (!currentScan) {
      showToast(L('Please select a valid scan first.', 'Seleziona prima una scansione valida.'), 'error');
      return;
    }
    setExportingFormat(format);
    try {
      await api.downloadCustomReport({
        scan_id: currentScan.id,
        format,
        report_title: reportTitle,
        classification,
        executive_notes: executiveNotes,
        include_ai: includeAI,
        include_evidence: includeEvidence,
        include_host_topology: includeHostTopology,
        lang,
      });
      await loadSavedReports();
      showToast(
        format === 'docx'
          ? L('Editable DOCX report saved & downloaded.', 'Report DOCX modificabile salvato e scaricato.')
          : L(`${format.toUpperCase()} report saved & downloaded.`, `Report ${format.toUpperCase()} salvato e scaricato.`),
        'success'
      );
    } catch (err: any) {
      showToast(err?.message || L(`Error generating ${format.toUpperCase()} report`, `Errore generazione report ${format.toUpperCase()}`), 'error');
    } finally {
      setExportingFormat(null);
    }
  };

  if (showAllReports) {
    const filteredSaved = savedReports.filter((r) => {
      if (!reportSearch.trim()) return true;
      const q = reportSearch.toLowerCase();
      return (
        r.title.toLowerCase().includes(q) ||
        (r.org_name || '').toLowerCase().includes(q) ||
        getReportFormat(r).toLowerCase().includes(q)
      );
    });

    return (
      <div className="space-y-4">
        <div className="card-industrial p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <div className="flex items-center space-x-2 text-[10px] font-mono uppercase font-bold tracking-wider text-theme-accent">
              <FileText className="w-3.5 h-3.5" />
              <span>{L('Report Archive & Management', 'Archivio & Gestione Report')}</span>
            </div>
            <h1 className="text-base font-bold text-theme-primary tracking-tight mt-0.5">
              {L('All Saved Reports', 'Tutti i Report Salvati')} ({savedReports.length})
            </h1>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-theme-muted absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={reportSearch}
                onChange={(e) => setReportSearch(e.target.value)}
                placeholder={L('Filter by title, org, format...', 'Filtra per titolo, org, formato...')}
                className="input-industrial pl-8 pr-3 py-1.5 text-xs w-56"
              />
            </div>
            <button
              type="button"
              onClick={() => setShowAllReports(false)}
              className="btn-secondary px-3 py-1.5 text-xs font-semibold flex items-center space-x-1.5"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>{L('Back to Generator', 'Torna al Generatore')}</span>
            </button>
          </div>
        </div>

        <div className="card-industrial overflow-hidden">
          {filteredSaved.length === 0 ? (
            <div className="p-8 text-center text-xs text-theme-muted">
              {L('No saved reports found.', 'Nessun report salvato trovato.')}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-theme bg-subtle text-[10px] font-mono uppercase text-theme-secondary">
                    <th className="py-2.5 px-3">{L('Format', 'Formato')}</th>
                    <th className="py-2.5 px-3">{L('Report Title', 'Titolo Report')}</th>
                    <th className="py-2.5 px-3">{L('Organization', 'Organizzazione')}</th>
                    <th className="py-2.5 px-3">{L('Generated At', 'Data & Ora')}</th>
                    <th className="py-2.5 px-3 text-right">{L('Actions', 'Azioni')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-theme-subtle text-xs">
                  {filteredSaved.map((r) => {
                    const fmt = getReportFormat(r);
                    const isSelected = activeSavedReport?.id === r.id;
                    return (
                      <tr
                        key={r.id}
                        {...clickable(() => setSelectedReportId(r.id))}
                        className={`cursor-pointer hover:bg-subtle/60 transition ${isSelected ? 'row-selected-theme' : ''}`}
                      >
                        <td className="py-2.5 px-3">
                          <span className="text-[10px] font-mono font-bold px-1.5 py-0.5 rounded border border-theme bg-panel text-theme-accent">
                            {fmt}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 max-w-md" title={r.title}>
                          <div className="flex items-center gap-2 min-w-0">
                            <span className={`truncate ${isSelected ? 'text-theme-accent font-semibold' : 'text-theme-primary font-medium'}`}>
                              {r.title}
                            </span>
                            {isSelected && (
                              <span className="bg-theme-accent text-[9px] font-mono font-bold px-1.5 py-0.5 rounded uppercase shrink-0">
                                {L('SELECTED', 'ATTIVO')}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="py-2.5 px-3 text-theme-secondary">{r.org_name || `Org #${r.org_id}`}</td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-theme-muted">
                          {formatReportDate(r.created_at)}
                        </td>
                        <td className="py-2.5 px-3 text-right space-x-1.5 whitespace-nowrap">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              openReport(r);
                            }}
                            disabled={isOpeningReport}
                            className="btn-secondary px-2 py-1 text-[11px] inline-flex items-center space-x-1 disabled:opacity-50"
                            title={L('View / Open Report', 'Visualizza / Apri Report')}
                          >
                            <Eye className="w-3 h-3" />
                            <span>{L('View', 'Vedi')}</span>
                          </button>
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              downloadReport(r);
                            }}
                            className="btn-secondary px-2 py-1 text-[11px] inline-flex items-center space-x-1"
                            title={L('Download File', 'Scarica File')}
                            aria-label={L('Download File', 'Scarica File')}
                          >
                            <Download className="w-3 h-3" />
                          </button>
                          {canOperate && <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              setReportToDelete(r);
                            }}
                            className="btn-secondary px-2 py-1 text-[11px] text-red-400 hover:border-red-500/60 inline-flex items-center"
                            title={L('Delete Report', 'Elimina Report')}
                            aria-label={L('Delete Report', 'Elimina Report')}
                          >
                            <Trash2 className="w-3 h-3" />
                          </button>}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <ConfirmModal
          isOpen={Boolean(reportToDelete)}
          title={L('Delete Saved Report', 'Elimina Report Salvato')}
          description={L(
            `Are you sure you want to permanently delete "${reportToDelete?.title || ''}"?`,
            `Sei sicuro di voler eliminare definitivamente "${reportToDelete?.title || ''}"?`
          )}
          confirmText={L('Delete Report', 'Elimina Report')}
          isDestructive={true}
          isLoading={isDeletingReport}
          onCancel={() => setReportToDelete(null)}
          onConfirm={async () => {
            if (!reportToDelete) return;
            setIsDeletingReport(true);
            try {
              await api.deleteReport(reportToDelete.id);
              setSavedReports((prev) => prev.filter((item) => item.id !== reportToDelete.id));
              showToast(L('Report deleted successfully.', 'Report eliminato con successo.'), 'success');
              setReportToDelete(null);
            } catch (err: any) {
              showToast(err.message, 'error');
            } finally {
              setIsDeletingReport(false);
            }
          }}
        />
        {viewerModal}
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="card-industrial p-4 space-y-3">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <div className="flex items-center space-x-2 text-[11px] uppercase font-bold tracking-wider text-theme-accent">
              <FileText className="w-3.5 h-3.5" />
              <span>Report Center White-Label MSP</span>
            </div>
            <h1 className="text-base font-bold text-theme-primary mt-0.5 tracking-tight">
              {L('Security & Compliance Report Generator', 'Generatore Report di Sicurezza & Conformità')}
            </h1>
            <p className="text-xs text-theme-secondary mt-0.5">
              {L(
                'Export technical assessments and executive summaries ready for CISO sign-off and PDF printing.',
                'Esporta valutazioni tecniche ed executive summary pronti per la firma del CISO e la stampa PDF.'
              )}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => setIsPreviewOpen(true)}
              disabled={!currentScan || detailsPending}
              className="disabled:opacity-50 btn-secondary flex items-center space-x-1.5 px-3 py-1.5 text-xs font-semibold"
            >
              <Eye className="w-3.5 h-3.5 text-theme-accent" />
              <span>{L('Preview', 'Anteprima')}</span>
            </button>
            {canOperate && <>
            <button
              onClick={() => handleDownloadBackendReport('docx')}
              disabled={!currentScan || exportingFormat !== null}
              className="btn-primary flex items-center space-x-1.5 px-3 py-1.5 text-xs font-semibold disabled:opacity-50"
              title={L('Download editable template in Word / LibreOffice Writer (.docx)', 'Scarica template modificabile in Word / LibreOffice Writer (.docx)')}
            >
              {exportingFormat === 'docx' ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <FileEdit className="w-3.5 h-3.5" />}
              <span>{L('Download DOCX (Editable)', 'Scarica DOCX (Modificabile)')}</span>
            </button>
            <button
              onClick={() => handleDownloadBackendReport('pdf')}
              disabled={!currentScan || exportingFormat !== null}
              className="btn-secondary flex items-center space-x-1.5 px-3 py-1.5 text-xs font-semibold disabled:opacity-50"
              title={L('Download formatted PDF document', 'Scarica documento PDF impaginato')}
            >
              {exportingFormat === 'pdf' ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Download className="w-3.5 h-3.5" />}
              <span>{L('Download PDF', 'Scarica PDF')}</span>
            </button>
            <button
              onClick={() => handleDownloadBackendReport('html')}
              disabled={!currentScan || exportingFormat !== null}
              className="btn-secondary flex items-center space-x-1.5 px-3 py-1.5 text-xs font-semibold disabled:opacity-50"
            >
              {exportingFormat === 'html' ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Download className="w-3.5 h-3.5" />}
              <span>HTML</span>
            </button>
            </>}
            <button
              onClick={handlePrintPDF}
              disabled={!currentScan || detailsPending}
              className="disabled:opacity-50 btn-secondary flex items-center space-x-1.5 px-3 py-1.5 text-xs font-semibold"
            >
              <Printer className="w-3.5 h-3.5" />
              <span>{L('Print', 'Stampa')}</span>
            </button>
          </div>
        </div>

        {/* Saved Reports Quick Switcher & "View all" */}
        <div className="pt-3 border-t border-theme-subtle flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[10px] font-mono uppercase font-bold tracking-wider text-theme-muted flex items-center space-x-1">
              <Clock className="w-3 h-3 text-theme-accent" />
              <span>{L('Saved Reports', 'Report Salvati')}</span>
            </span>

            <div className="relative" ref={reportDropdownRef}>
              <button
                type="button"
                onClick={() => setIsReportDropdownOpen((prev) => !prev)}
                aria-expanded={isReportDropdownOpen}
                className="input-industrial px-2.5 py-1 text-left flex items-center justify-between gap-3 w-[430px] max-w-[calc(100vw-3.5rem)]"
              >
                <div className="min-w-0">
                  {activeSavedReport ? (
                    <>
                      <div className="text-xs font-semibold text-theme-primary truncate">
                        [{getReportFormat(activeSavedReport)}] {activeSavedReport.title}
                      </div>
                      <div className="text-[10px] font-mono text-theme-muted truncate">
                        {formatReportDate(activeSavedReport.created_at)} — {activeSavedReport.org_name || `Org #${activeSavedReport.org_id}`}
                      </div>
                    </>
                  ) : (
                    <div className="text-xs text-theme-muted py-0.5">
                      {L('No exported reports yet', 'Nessun report esportato finora')}
                    </div>
                  )}
                </div>
                <ChevronDown className={`w-3.5 h-3.5 text-theme-muted shrink-0 transition-transform ${isReportDropdownOpen ? 'rotate-180' : ''}`} />
              </button>

              {isReportDropdownOpen && savedReports.length > 0 && (
                <div className="absolute left-0 top-full mt-1 w-96 max-w-[calc(100vw-3.5rem)] bg-panel border border-theme rounded shadow-xl z-50 max-h-72 overflow-y-auto py-1">
                  {savedReports.map((r) => {
                    const isSelected = activeSavedReport?.id === r.id;
                    return (
                      <button
                        key={r.id}
                        type="button"
                        onClick={() => {
                          setIsReportDropdownOpen(false);
                          openReport(r);
                        }}
                        className={`w-full px-3 py-2 text-left hover:bg-hover transition border-b border-theme-subtle last:border-b-0 cursor-pointer ${isSelected ? 'row-selected-theme' : ''}`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className={`text-xs truncate ${isSelected ? 'text-theme-accent font-bold' : 'text-theme-primary font-semibold'}`}>
                            {r.title}
                          </span>
                          <div className="flex items-center gap-1.5 shrink-0">
                            {isSelected && (
                              <span className="bg-theme-accent text-[9px] font-mono font-bold px-1.5 py-0.5 rounded uppercase shrink-0">
                                {L('SELECTED', 'ATTIVO')}
                              </span>
                            )}
                            <span className="text-[9px] font-mono font-bold px-1.5 py-0.5 rounded bg-subtle border border-theme text-theme-accent shrink-0">
                              {getReportFormat(r)}
                            </span>
                          </div>
                        </div>
                        <div className="text-[10px] font-mono text-theme-muted mt-0.5 truncate">
                          {formatReportDate(r.created_at)} • {r.org_name || `Org #${r.org_id}`}
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          </div>

          <button
            type="button"
            onClick={() => setShowAllReports(true)}
            className="btn-secondary px-2.5 py-1.5 text-xs font-semibold flex items-center space-x-1.5"
          >
            <List className="w-3.5 h-3.5 text-theme-accent" />
            <span>{L('View all', 'Vedi tutti')} ({savedReports.length})</span>
          </button>
        </div>
      </div>

      {/* Main Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Left: Options */}
        <div className="lg:col-span-2 space-y-4">
          <div className="card-industrial p-4 space-y-3">
            <h2 className="text-xs font-bold uppercase tracking-wider text-theme-secondary">
              {L('Document Parameters', 'Parametri del Documento')}
            </h2>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label htmlFor="report-scan" className="block text-xs font-medium text-theme-secondary mb-1">
                  {L('Source Scan', 'Scansione di Origine')}
                </label>
                <select
                  id="report-scan"
                  value={scanId}
                  onChange={(e) => setScanId(e.target.value)}
                  className="input-industrial w-full px-2.5 py-1.5 text-xs"
                >
                  {scans.map((s) => (
                    <option key={s.id} value={s.id} className="bg-panel text-theme-primary">
                      {s.name} ({scanStatusLabel(s.status, L)}{s.incomplete ? ` · ${L('incomplete', 'incompleta')}` : ''})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label htmlFor="report-class" className="block text-xs font-medium text-theme-secondary mb-1">
                  {L('Confidentiality Classification', 'Classificazione Riservatezza')}
                </label>
                <select
                  id="report-class"
                  value={classification}
                  onChange={(e) => setClassification(e.target.value as any)}
                  className="input-industrial w-full px-2.5 py-1.5 text-xs font-mono"
                >
                  <option value="CONFIDENTIAL">CONFIDENTIAL</option>
                  <option value="STRICTLY CONFIDENTIAL">STRICTLY CONFIDENTIAL</option>
                  <option value="INTERNAL">INTERNAL</option>
                  <option value="RESTRICTED">RESTRICTED</option>
                </select>
              </div>

              <div className="md:col-span-2">
                <label htmlFor="report-title" className="block text-xs font-medium text-theme-secondary mb-1">
                  {L('Main Report Title', 'Titolo Principale del Report')}
                </label>
                <input
                  id="report-title"
                  type="text"
                  value={reportTitle}
                  onChange={(e) => {
                    setReportTitle(e.target.value);
                    setHasCustomTitle(true);
                  }}
                  className="input-industrial w-full px-2.5 py-1.5 text-xs"
                />
              </div>

              <div className="md:col-span-2">
                <label htmlFor="report-notes" className="block text-xs font-medium text-theme-secondary mb-1">
                  {L('Executive Summary Notes for Management', 'Note di Sintesi Esecutiva per il Management')}
                </label>
                <textarea
                  id="report-notes"
                  rows={3}
                  value={executiveNotes}
                  onChange={(e) => {
                    setExecutiveNotes(e.target.value);
                    setHasCustomNotes(true);
                  }}
                  className="input-industrial w-full px-2.5 py-1.5 text-xs"
                />
              </div>
            </div>

            <div className="pt-2 border-t border-theme-subtle space-y-2">
              <div className="text-xs font-semibold text-theme-secondary">
                {L('Sections to Include', 'Sezioni da Includere')}
              </div>
              {detailsError && <p role="alert" className="text-xs text-red-400">{L('Hosts and AI analysis not loaded for the preview:', "Host e analisi AI non caricati per l'anteprima:")} {detailsError}</p>}
              {scanDetails && includeAI && !scanDetails.ai_analysis && (
                <p className="text-[11px] text-theme-muted">{L('This scan has no AI analysis yet: run one in AI Purple Analyst to include it.', 'Questa scansione non ha ancora un\'analisi AI: eseguila in AI Purple Analyst per includerla.')}</p>
              )}
              <div className="flex flex-wrap gap-4 text-xs text-theme-primary">
                <label className="flex items-center space-x-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={includeAI}
                    onChange={(e) => setIncludeAI(e.target.checked)}
                    className="rounded"
                  />
                  <span>{L('AI Purple Team Analysis', 'Analisi Purple Team AI')}</span>
                </label>
                <label className="flex items-center space-x-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={includeEvidence}
                    onChange={(e) => setIncludeEvidence(e.target.checked)}
                    className="rounded"
                  />
                  <span>{L('Technical Engine Evidence', 'Evidenze Tecniche dei Motori')}</span>
                </label>
                <label className="flex items-center space-x-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={includeHostTopology}
                    onChange={(e) => setIncludeHostTopology(e.target.checked)}
                    className="rounded"
                  />
                  <span>{L('Host & Port Topology', 'Topologia Host & Porte')}</span>
                </label>
              </div>
            </div>
          </div>
        </div>

        {/* Right: Summary Card */}
        <div className="space-y-4">
          <div className="card-industrial p-4 space-y-3">
            <h2 className="text-xs font-bold uppercase tracking-wider text-theme-secondary">
              {L('Recipient Information', 'Dati del Destinatario')}
            </h2>
            <div className="space-y-2 text-xs">
              <div className="p-2.5 rounded bg-subtle border border-theme">
                <div className="font-bold text-theme-primary">{clientOrg?.name || L('Client', 'Cliente')}</div>
                <div className="text-[11px] text-theme-secondary font-mono">{clientOrg?.industry}</div>
                <div className="text-[11px] text-theme-muted font-mono mt-1">Scope: {currentScan?.targets}</div>
              </div>
              <div className="p-2.5 rounded bg-subtle border border-theme font-mono text-[11px] space-y-1">
                <div>{L('Findings in the report:', 'Finding nel report:')} <strong>{scanFindings.length}</strong></div>
                <div className="text-red-400">{L('Critical:', 'Critiche:')} {criticalCount}</div>
                <div className="text-orange-400">{L('High:', 'Alte:')} {highCount}</div>
                <div className="text-amber-400">{L('Medium:', 'Medie:')} {mediumCount}</div>
                {closedCount > 0 && <div className="text-theme-muted">{L('False positives left out:', 'Falsi positivi esclusi:')} {closedCount}</div>}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Preview Modal */}
      {isPreviewOpen && (
        <div className="fixed inset-0 !mt-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-sm animate-in fade-in">
          <div ref={previewRef} role="dialog" aria-modal="true" aria-label={L('Report Preview', 'Anteprima Report')} tabIndex={-1} className="card-industrial w-full max-w-4xl max-h-[90vh] flex flex-col overflow-hidden shadow-2xl">
            <div className="flex items-center justify-between p-3 border-b border-theme bg-subtle">
              <span className="text-xs font-bold text-theme-primary">{L('Assessment Document Preview', 'Anteprima Documento di Valutazione')}</span>
              <button
                onClick={() => setIsPreviewOpen(false)}
                aria-label={L('Close', 'Chiudi')}
                className="btn-secondary p-1 text-theme-muted hover:text-theme-primary"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="flex-1 overflow-hidden bg-white">
              <iframe
                title={L('Report Preview', 'Anteprima Report')}
                sandbox=""
                srcDoc={generateStandaloneHTML()}
                className="w-full h-[75vh] border-0"
              />
            </div>
          </div>
        </div>
      )}

      {viewerModal}

      {printJob && (
        <iframe
          key={printJob.id}
          ref={printFrameRef}
          title={L('Report to print', 'Report da stampare')}
          sandbox="allow-same-origin allow-modals"
          srcDoc={printJob.html}
          onLoad={handlePrintFrameLoaded}
          aria-hidden="true"
          tabIndex={-1}
          className="fixed -left-[9999px] top-0 w-[210mm] h-[297mm] border-0"
        />
      )}
    </div>
  );
};
