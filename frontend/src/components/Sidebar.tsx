import React, { useEffect, useState } from 'react';
import {
  LayoutDashboard,
  Crosshair,
  Cloud,
  Radar,
  Sparkles,
  FileText,
  Clock,
  Settings,
  PanelLeftClose,
  PanelLeftOpen,
} from 'lucide-react';
import { useI18n } from '../i18n/LanguageContext';
import { usePermissions } from '../utils/permissions';

export type ViewType = 
  | 'dashboard' 
  | 'new-scan' 
  | 'cloud-security'
  | 'scans' 
  | 'ai-hub' 
  | 'reports' 
  | 'scheduler' 
  | 'settings';

interface SidebarProps {
  currentView: ViewType;
  onNavigate: (view: ViewType) => void;
  runningScansCount: number;
  /** Below lg the sidebar is a drawer opened from the navbar. */
  isDrawerOpen: boolean;
  onCloseDrawer: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({
  currentView,
  onNavigate,
  runningScansCount,
  isDrawerOpen,
  onCloseDrawer,
}) => {
  const { L } = useI18n();
  const { canOperate } = usePermissions();
  const [collapsedPref, setCollapsed] = useState<boolean>(() => {
    try {
      return localStorage.getItem('uriel_sidebar_collapsed') === '1';
    } catch {
      return false;
    }
  });

  // The drawer always shows full labels; the collapsed preference is for the fixed sidebar.
  const collapsed = collapsedPref && !isDrawerOpen;

  useEffect(() => {
    if (!isDrawerOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onCloseDrawer();
    };
    // Widening the window makes the drawer a normal sidebar again.
    const wide = window.matchMedia('(min-width: 1024px)');
    const onWide = () => wide.matches && onCloseDrawer();
    document.addEventListener('keydown', onKeyDown);
    wide.addEventListener('change', onWide);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      wide.removeEventListener('change', onWide);
    };
  }, [isDrawerOpen, onCloseDrawer]);

  const toggleCollapsed = () => {
    setCollapsed((prev) => {
      const next = !prev;
      try {
        localStorage.setItem('uriel_sidebar_collapsed', next ? '1' : '0');
      } catch {
        // ignore storage restrictions
      }
      return next;
    });
  };

  const navItems = [
    {
      id: 'dashboard' as ViewType,
      label: L('Command Center', 'Command Center'),
      sublabel: L('Dashboard & Posture', 'Dashboard & Postura'),
      icon: LayoutDashboard,
      badge: null,
    },
    {
      id: 'new-scan' as ViewType,
      label: L('New Scan', 'Nuova Scansione'),
      sublabel: L('ZenMap++ NSE Studio', 'ZenMap++ NSE Studio'),
      icon: Crosshair,
      badge: 'Studio',
    },
    {
      id: 'cloud-security' as ViewType,
      label: L('Cloud Security', 'Cloud Security'),
      sublabel: L('Prowler CSPM & Compliance', 'Prowler CSPM & Compliance'),
      icon: Cloud,
      badge: 'Prowler',
    },
    {
      id: 'scans' as ViewType,
      label: L('Scans & Results', 'Scansioni & Risultati'),
      sublabel: L('Hosts, Ports & Findings', 'Host, Porte & Findings'),
      icon: Radar,
      badge: runningScansCount > 0 ? `${runningScansCount} Live` : null,
      badgeColor: 'border-amber-600 bg-amber-950/30 text-amber-400 animate-pulse',
    },
    {
      id: 'ai-hub' as ViewType,
      label: L('AI Purple Analyst', 'AI Purple Analyst'),
      sublabel: L('Red Attack + Blue Fix', 'Red Attack + Blue Fix'),
      icon: Sparkles,
      badge: 'AI',
    },
    {
      id: 'reports' as ViewType,
      label: L('Report Center', 'Report Center'),
      sublabel: L('White-Label MSP / PDF', 'White-Label MSP / PDF'),
      icon: FileText,
      badge: null,
    },
    {
      id: 'scheduler' as ViewType,
      label: L('Scheduler', 'Pianificazione'),
      sublabel: L('Cron & Background Scans', 'Scansioni Cron & Background'),
      icon: Clock,
      badge: null,
    },
    {
      id: 'settings' as ViewType,
      label: L('Setup & Security', 'Setup & Sicurezza'),
      sublabel: L('Tenants, 2FA & Engines', 'Tenant, 2FA & Motori'),
      icon: Settings,
      badge: null,
    },
  ].filter((item) => item.id !== 'new-scan' || canOperate);

  return (
    <>
    {isDrawerOpen && <div className="lg:hidden fixed inset-0 top-14 z-30 bg-black/60" onClick={onCloseDrawer} aria-hidden="true" />}
    <aside
      id="main-navigation"
      className={`${
        collapsed ? 'w-60 p-3 lg:w-16 lg:px-2' : 'w-60 p-3'
      } ${
        isDrawerOpen ? 'fixed top-14 bottom-0 left-0 z-40 h-auto shadow-2xl flex' : 'hidden lg:flex h-full'
      } shrink-0 bg-panel border-r border-theme overflow-hidden flex-col justify-between py-3 select-none transition-all duration-200`}
    >
      {/* Navigation list */}
      <nav aria-label={L('Main navigation', 'Navigazione principale')} className="space-y-1 flex-1 min-h-0 overflow-y-auto">
        {!collapsed && (
          <div className="px-2.5 py-1.5 text-[10px] font-mono font-bold tracking-wider uppercase text-theme-muted">
            {L('Operational Navigation', 'Navigazione Operativa')}
          </div>
        )}
        {navItems.map((item) => {
          const Icon = item.icon;
          const isActive = currentView === item.id;
          return (
            <button
              key={item.id}
              onClick={() => onNavigate(item.id)}
              aria-current={isActive ? 'page' : undefined}
              aria-label={collapsed ? item.label : undefined}
              title={collapsed ? `${item.label} — ${item.sublabel}` : undefined}
              className={`relative w-full flex items-center ${
                collapsed ? 'justify-center px-0 py-2' : 'justify-between px-2.5 py-2 text-left'
              } rounded transition cursor-pointer ${
                isActive
                  ? collapsed
                    ? 'bg-subtle border border-theme-accent text-theme-primary'
                    : 'bg-subtle border-l-2 border-theme-accent text-theme-primary'
                  : 'text-theme-secondary hover:text-theme-primary hover:bg-subtle'
              }`}
            >
              <div className={`flex items-center ${collapsed ? '' : 'space-x-2.5 truncate'}`}>
                <div
                  className={`p-1 rounded shrink-0 transition ${
                    isActive ? 'text-theme-accent' : 'text-theme-muted'
                  }`}
                >
                  <Icon className="w-4 h-4" />
                </div>
                {!collapsed && (
                  <div className="truncate">
                    <div className={`text-xs font-semibold ${isActive ? 'text-theme-primary font-bold' : 'text-theme-secondary'}`}>
                      {item.label}
                    </div>
                    <div className="text-[10px] text-theme-muted truncate">
                      {item.sublabel}
                    </div>
                  </div>
                )}
              </div>

              {collapsed && item.id === 'scans' && runningScansCount > 0 && (
                <span className="absolute top-1.5 right-1.5 w-1.5 h-1.5 rounded-full bg-amber-400 animate-pulse" />
              )}

              {!collapsed && item.badge && (
                <span
                  className={`text-[9px] font-mono font-bold px-1 py-px rounded border uppercase tracking-wider ${
                    item.badgeColor || 'border-theme-subtle bg-subtle text-theme-muted'
                  }`}
                >
                  {item.badge}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      {/* Collapse / Expand Sidebar Toggle */}
      <button
        type="button"
        onClick={toggleCollapsed}
        title={collapsed ? L('Expand Sidebar', 'Espandi Barra') : L('Collapse Sidebar', 'Comprimi Barra')}
        aria-label={collapsed ? L('Expand Sidebar', 'Espandi Barra') : L('Collapse Sidebar', 'Comprimi Barra')}
        className={`shrink-0 mt-2 w-full hidden lg:flex items-center ${
          collapsed ? 'justify-center px-0 py-2' : 'justify-between px-2.5 py-2'
        } rounded border border-theme bg-subtle hover:bg-hover text-theme-secondary hover:text-theme-primary transition cursor-pointer`}
      >
        <div className={`flex items-center ${collapsed ? '' : 'space-x-2'}`}>
          {collapsed ? (
            <PanelLeftOpen className="w-4 h-4 text-theme-accent shrink-0" />
          ) : (
            <PanelLeftClose className="w-4 h-4 text-theme-accent shrink-0" />
          )}
          {!collapsed && (
            <span className="text-xs font-semibold">
              {L('Collapse Sidebar', 'Comprimi Barra')}
            </span>
          )}
        </div>
      </button>
    </aside>
    </>
  );
};
