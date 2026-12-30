import React, { useState } from 'react';
import {
  Cpu,
  FileText,
  Globe,
  History,
  KeyRound,
  LayoutGrid,
  Lock,
  LogOut,
  Menu,
  Puzzle,
  Radar,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { NavSection, type AuthUser, type BackendHealthResponse } from '../types/promptlab';
import { ChangePasswordModal } from './AuthGate';

interface LayoutShellProps {
  activeSection: NavSection;
  onNavigate: (section: NavSection) => void;
  apiBaseUrl: string;
  health: BackendHealthResponse | null;
  authUser?: AuthUser | null;
  authMode?: 'local' | 'preview';
  envPasswordActive?: boolean;
  onLogout?: () => void;
  children: React.ReactNode;
}

interface NavItemConfig {
  id: NavSection;
  label: string;
  breadcrumb: string;
  icon: React.ComponentType<{ className?: string }>;
  group: 'assessment' | 'ai' | 'operations';
}

export const NAV_ITEMS: NavItemConfig[] = [
  {
    id: 'dashboard',
    label: 'Overview',
    breadcrumb: 'Overview',
    icon: LayoutGrid,
    group: 'assessment',
  },
  {
    id: 'website-scanner',
    label: 'Website Assessment',
    breadcrumb: 'Website Assessment',
    icon: Globe,
    group: 'assessment',
  },
  {
    id: 'web-security-modules',
    label: 'Web Security Modules',
    breadcrumb: 'Web Security Modules',
    icon: Radar,
    group: 'assessment',
  },
  {
    id: 'http-headers',
    label: 'HTTP Headers',
    breadcrumb: 'HTTP Headers',
    icon: SlidersHorizontal,
    group: 'assessment',
  },
  {
    id: 'tls-assessment',
    label: 'TLS Assessment',
    breadcrumb: 'TLS Assessment',
    icon: Lock,
    group: 'assessment',
  },
  {
    id: 'ai-security-testing',
    label: 'AI Security Testing',
    breadcrumb: 'AI Security Testing',
    icon: Shield,
    group: 'ai',
  },
  {
    id: 'prompt-injection',
    label: 'Prompt Injection',
    breadcrumb: 'Prompt Injection',
    icon: ShieldAlert,
    group: 'ai',
  },
  {
    id: 'jailbreak-resistance',
    label: 'Jailbreak Resistance',
    breadcrumb: 'Jailbreak Resistance',
    icon: ShieldCheck,
    group: 'ai',
  },
  {
    id: 'local-models',
    label: 'Local AI Models',
    breadcrumb: 'Local AI Models',
    icon: Cpu,
    group: 'ai',
  },
  {
    id: 'test-history',
    label: 'Test History',
    breadcrumb: 'Test History',
    icon: History,
    group: 'operations',
  },
  {
    id: 'security-reports',
    label: 'Security Reports',
    breadcrumb: 'Security Reports',
    icon: FileText,
    group: 'operations',
  },
  {
    id: 'plugins',
    label: 'Plugins & Extensions',
    breadcrumb: 'Plugins & Extensions',
    icon: Puzzle,
    group: 'operations',
  },
  {
    id: 'settings',
    label: 'Settings',
    breadcrumb: 'Settings',
    icon: Settings,
    group: 'operations',
  },
];

function SecretLabMark() {
  return (
    <svg
      width="20"
      height="20"
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className="shrink-0 text-[#22A86E]"
    >
      <path
        d="M12 2.5L20 6.5V12.5C20 17.2 16.6 20.6 12 22C7.4 20.6 4 17.2 4 12.5V6.5L12 2.5Z"
        stroke="currentColor"
        strokeWidth="1.75"
        strokeLinejoin="round"
      />
      <path
        d="M9 12L11 14L15.5 9.5"
        stroke="currentColor"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function LayoutShell({
  activeSection,
  onNavigate,
  apiBaseUrl,
  health,
  authUser,
  authMode,
  envPasswordActive,
  onLogout,
  children,
}: LayoutShellProps) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [passwordModalOpen, setPasswordModalOpen] = useState(false);

  const currentNav =
    NAV_ITEMS.find((item) => item.id === activeSection) ??
    (activeSection === 'model-comparison'
      ? {
          id: 'ai-security-testing' as NavSection,
          label: 'Model Comparison',
          breadcrumb: 'AI Security Testing / Model Comparison',
          icon: Shield,
          group: 'ai' as const,
        }
      : NAV_ITEMS[0]);

  const handleSelect = (section: NavSection) => {
    onNavigate(section);
    setMobileMenuOpen(false);
  };

  const connectionSummary = !health
    ? { label: 'CHECKING', tone: 'text-[#8B95A5]' }
    : !health.connected
      ? { label: 'DISCONNECTED', tone: 'text-[#E06C75]' }
      : health.ollama?.connected
        ? { label: `OLLAMA ONLINE (${health.ollama.modelCount})`, tone: 'text-[#3CC28A]' }
        : { label: 'OLLAMA NOT RUNNING', tone: 'text-[#D9A441]' };

  const renderGroup = (title: string, group: NavItemConfig['group']) => {
    const items = NAV_ITEMS.filter((i) => i.group === group);
    return (
      <div className="space-y-0.5">
        <p className="px-3 pb-1.5 text-[11px] font-medium text-[#6B7685]">{title}</p>
        {items.map((item) => {
          const Icon = item.icon;
          const isActive =
            activeSection === item.id ||
            (item.id === 'ai-security-testing' && activeSection === 'model-comparison');
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => handleSelect(item.id)}
              aria-current={isActive ? 'page' : undefined}
              className={`w-full flex items-center gap-2.5 px-3 py-2 rounded text-[13px] transition-colors duration-150 text-left focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[#22A86E] ${
                isActive
                  ? 'bg-[#191F26] text-[#E6EAEF] font-medium'
                  : 'text-[#9AA4B2] hover:text-[#E6EAEF] hover:bg-[#13171C]'
              }`}
            >
              <Icon
                className={`w-3.5 h-3.5 shrink-0 ${
                  isActive ? 'text-[#22A86E]' : 'text-[#6B7685]'
                }`}
              />
              <span className="truncate whitespace-nowrap">{item.label}</span>
            </button>
          );
        })}
      </div>
    );
  };

  const sidebarContent = (
    <div className="flex flex-col h-full bg-[#0F1216] border-r border-[#232931]">
      <div className="h-12 px-4 flex items-center justify-between border-b border-[#232931] shrink-0">
        <button
          type="button"
          onClick={() => handleSelect('dashboard')}
          className="flex items-center gap-2 text-left focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[#22A86E] rounded"
        >
          <SecretLabMark />
          <span className="font-display text-[15px] font-semibold text-[#E6EAEF] tracking-tight whitespace-nowrap">
            Secret Lab
          </span>
        </button>
        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          aria-label="Close navigation menu"
          className="lg:hidden p-1.5 text-[#9AA4B2] hover:text-[#E6EAEF] rounded"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <nav
        aria-label="Primary Navigation"
        className="flex-1 overflow-y-auto px-2.5 py-4 space-y-5"
      >
        {renderGroup('Web & Overview', 'assessment')}
        {renderGroup('AI Security', 'ai')}
        {renderGroup('Records & System', 'operations')}
      </nav>

      <div className="px-4 py-3 border-t border-[#232931] space-y-1.5">
        <div className="flex items-center justify-between text-[11px]">
          <span className="text-[#6B7685]">Ollama</span>
          <span className={`font-mono font-medium ${connectionSummary.tone}`}>
            {connectionSummary.label}
          </span>
        </div>
        <div className="flex items-center justify-between text-[11px]">
          <span className="text-[#6B7685]">SQLite</span>
          <span className="font-mono text-[#9AA4B2] tabular-nums">
            {!health?.connected
              ? apiBaseUrl
              : health.database?.ready
                ? `${health.database.websiteScanCount ?? 0} web · ${health.database.runCount} AI`
                : 'Unavailable'}
          </span>
        </div>
        {authMode === 'local' && authUser && (
          <div className="pt-2 mt-2 border-t border-[#232931] flex items-center justify-between gap-2 text-[11px]">
            <span className="text-[#C8D0DA] font-mono truncate" title={`Signed in as ${authUser.username}`}>
              {authUser.username}
            </span>
            <div className="flex items-center gap-1 shrink-0">
              <button
                type="button"
                onClick={() => setPasswordModalOpen(true)}
                title="Change password"
                aria-label="Change password"
                className="p-1 text-[#6B7685] hover:text-[#E6EAEF] rounded hover:bg-[#191F26]"
              >
                <KeyRound className="w-3.5 h-3.5" />
              </button>
              {onLogout && (
                <button
                  type="button"
                  onClick={onLogout}
                  title="Sign out"
                  aria-label="Sign out"
                  className="p-1 text-[#6B7685] hover:text-[#F2A6A8] rounded hover:bg-[#191F26]"
                >
                  <LogOut className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#0B0D10] text-[#E6EAEF] flex">
      <aside className="hidden lg:block w-60 shrink-0 fixed inset-y-0 left-0 z-30 no-print">
        {sidebarContent}
      </aside>

      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex no-print">
          <div
            className="fixed inset-0 bg-black/70"
            onClick={() => setMobileMenuOpen(false)}
            aria-hidden="true"
          />
          <div className="relative w-64 max-w-[85vw] h-full z-10">{sidebarContent}</div>
        </div>
      )}

      <div className="flex-1 lg:pl-60 flex flex-col min-w-0">
        <header className="h-12 sticky top-0 z-20 bg-[#0B0D10]/95 border-b border-[#232931] px-4 sm:px-6 flex items-center justify-between gap-4 no-print">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-1.5 -ml-1.5 text-[#9AA4B2] hover:text-[#E6EAEF] rounded focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[#22A86E]"
            >
              <Menu className="w-4 h-4" />
            </button>

            <div className="flex items-center gap-2 text-xs min-w-0">
              <button
                type="button"
                onClick={() => onNavigate('dashboard')}
                className="text-[#6B7685] hover:text-[#C8D0DA] transition-colors whitespace-nowrap shrink-0"
              >
                Secret Lab
              </button>
              <span className="text-[#3C4552]" aria-hidden="true">
                /
              </span>
              <span className="font-medium text-[#E6EAEF] truncate">
                {currentNav.breadcrumb}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-4 shrink-0">
            <button
              type="button"
              onClick={() => onNavigate('local-models')}
              className={`hidden sm:inline-flex items-center text-[11px] font-mono font-medium whitespace-nowrap shrink-0 hover:underline ${connectionSummary.tone}`}
              title={health?.message || 'Checking backend status'}
            >
              {connectionSummary.label}
            </button>

            {activeSection !== 'website-scanner' ? (
              <button
                type="button"
                onClick={() => onNavigate('website-scanner')}
                className="px-3 py-1.5 text-xs font-semibold bg-[#22A86E] hover:bg-[#2ABD7E] text-[#07110C] rounded transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22A86E]"
              >
                New Assessment
              </button>
            ) : (
              <button
                type="button"
                onClick={() => onNavigate('test-history')}
                className="px-3 py-1.5 text-xs font-medium bg-[#13171C] hover:bg-[#191F26] text-[#C8D0DA] border border-[#232931] rounded transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[#22A86E]"
              >
                Scan History
              </button>
            )}
          </div>
        </header>

        <main className="flex-1 px-4 sm:px-6 py-6 max-w-[1440px] w-full mx-auto">
          {children}
        </main>
      </div>
      {passwordModalOpen && authUser && (
        <ChangePasswordModal
          apiBaseUrl={apiBaseUrl}
          username={authUser.username}
          envPasswordActive={envPasswordActive}
          onClose={() => setPasswordModalOpen(false)}
        />
      )}
    </div>
  );
}
