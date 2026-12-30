import React, { Suspense, lazy, useCallback, useEffect, useState } from 'react';
import { AuthGate } from './components/AuthGate';
import { LayoutShell } from './components/LayoutShell';
import { DEFAULT_SETTINGS } from './data/sampleData';
import { DashboardPage } from './pages/DashboardPage';

const AiSecurityTestingPage = lazy(() =>
  import('./pages/AiSecurityTestingPage').then((m) => ({ default: m.AiSecurityTestingPage }))
);
const HttpHeadersPage = lazy(() =>
  import('./pages/HttpHeadersPage').then((m) => ({ default: m.HttpHeadersPage }))
);
const JailbreakResistancePage = lazy(() =>
  import('./pages/JailbreakResistancePage').then((m) => ({ default: m.JailbreakResistancePage }))
);
const LocalModelsPage = lazy(() =>
  import('./pages/LocalModelsPage').then((m) => ({ default: m.LocalModelsPage }))
);
const ModelComparisonPage = lazy(() =>
  import('./pages/ModelComparisonPage').then((m) => ({ default: m.ModelComparisonPage }))
);
const PluginsPage = lazy(() =>
  import('./pages/PluginsPage').then((m) => ({ default: m.PluginsPage }))
);
const PromptInjectionPage = lazy(() =>
  import('./pages/PromptInjectionPage').then((m) => ({ default: m.PromptInjectionPage }))
);
const SecurityReportsPage = lazy(() =>
  import('./pages/SecurityReportsPage').then((m) => ({ default: m.SecurityReportsPage }))
);
const SettingsPage = lazy(() =>
  import('./pages/SettingsPage').then((m) => ({ default: m.SettingsPage }))
);
const TestHistoryPage = lazy(() =>
  import('./pages/TestHistoryPage').then((m) => ({ default: m.TestHistoryPage }))
);
const TlsAssessmentPage = lazy(() =>
  import('./pages/TlsAssessmentPage').then((m) => ({ default: m.TlsAssessmentPage }))
);
const WebsiteScannerPage = lazy(() =>
  import('./pages/WebsiteScannerPage').then((m) => ({ default: m.WebsiteScannerPage }))
);
const WebSecurityModulesPage = lazy(() =>
  import('./pages/WebSecurityModulesPage').then((m) => ({ default: m.WebSecurityModulesPage }))
);
import {
  deleteHistoryRun,
  deleteSecurityReport,
  deleteWebsiteScan,
  fetchAuthStatus,
  fetchBackendHealth,
  fetchLocalConfig,
  fetchOllamaStatus,
  fetchReports,
  fetchTestHistory,
  fetchWebsiteScanHistory,
  logoutUser,
  resetWorkspaceDatabase,
  setAuthToken,
  setUnauthorizedHandler,
} from './services/apiClient';
import type {
  AppSettings,
  AuthSessionResponse,
  AuthStatusResponse,
  AuthUser,
  BackendHealthResponse,
  LocalConfig,
  NavSection,
  OllamaStatusResponse,
  SecurityReport,
  TestRunRecord,
  WebsiteScanRecord,
} from './types/promptlab';

const STORAGE_KEYS = {
  SETTINGS: 'promptlab_settings_v4',
};

function loadInitialSettings(): AppSettings {
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.SETTINGS);
    const envApiUrl = import.meta.env.VITE_API_BASE_URL as string | undefined;
    const fallback: AppSettings = {
      ...DEFAULT_SETTINGS,
      apiBaseUrl: envApiUrl || DEFAULT_SETTINGS.apiBaseUrl,
    };
    if (!raw) return fallback;
    const parsed = JSON.parse(raw) as Partial<AppSettings>;
    return {
      apiBaseUrl: parsed.apiBaseUrl || fallback.apiBaseUrl,
      requestTimeoutMs:
        typeof parsed.requestTimeoutMs === 'number'
          ? parsed.requestTimeoutMs
          : fallback.requestTimeoutMs,
      defaultTemperature:
        typeof parsed.defaultTemperature === 'number'
          ? parsed.defaultTemperature
          : fallback.defaultTemperature,
      defaultMaxTokens:
        typeof parsed.defaultMaxTokens === 'number'
          ? parsed.defaultMaxTokens
          : fallback.defaultMaxTokens,
      redactSensitivePatterns:
        typeof parsed.redactSensitivePatterns === 'boolean'
          ? parsed.redactSensitivePatterns
          : fallback.redactSensitivePatterns,
      autoSaveRunsToHistory:
        typeof parsed.autoSaveRunsToHistory === 'boolean'
          ? parsed.autoSaveRunsToHistory
          : fallback.autoSaveRunsToHistory,
    };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

export function App() {
  const [activeSection, setActiveSection] = useState<NavSection>('dashboard');
  const [history, setHistory] = useState<TestRunRecord[]>([]);
  const [websiteScans, setWebsiteScans] = useState<WebsiteScanRecord[]>([]);
  const [reports, setReports] = useState<SecurityReport[]>([]);
  const [settings, setSettings] = useState<AppSettings>(loadInitialSettings);
  const [health, setHealth] = useState<BackendHealthResponse | null>(null);
  const [ollamaStatus, setOllamaStatus] = useState<OllamaStatusResponse | null>(null);
  const [localConfig, setLocalConfig] = useState<LocalConfig | null>(null);
  const [pendingInspectRunId, setPendingInspectRunId] = useState<string | null>(null);
  const [backendError, setBackendError] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [authUser, setAuthUser] = useState<AuthUser | null>(null);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [authChecking, setAuthChecking] = useState<boolean>(true);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.SETTINGS, JSON.stringify(settings));
    } catch {
      // Ignore storage quota errors
    }
  }, [settings]);

  const refreshOllama = useCallback(
    async (endpoint?: string, baseUrl?: string) => {
      try {
        const status = await fetchOllamaStatus(baseUrl || settings.apiBaseUrl, endpoint);
        setOllamaStatus(status);
      } catch (err) {
        setOllamaStatus(null);
        setBackendError(
          err instanceof Error ? err.message : 'DISCONNECTED: Unable to check Ollama status.'
        );
      }
    },
    [settings.apiBaseUrl]
  );

  const refreshBackendState = useCallback(
    async (baseUrl?: string) => {
      const targetUrl = baseUrl || settings.apiBaseUrl;
      setIsLoading(true);
      const healthData = await fetchBackendHealth(targetUrl);
      setHealth(healthData);

      if (healthData.connected) {
        setBackendError(null);
        try {
          const [historyRes, reportsRes, scansRes, cfgRes, ollamaRes] = await Promise.all([
            fetchTestHistory(targetUrl, { limit: 200 }),
            fetchReports(targetUrl),
            fetchWebsiteScanHistory(targetUrl),
            fetchLocalConfig(targetUrl),
            fetchOllamaStatus(targetUrl),
          ]);
          setHistory(historyRes.items);
          setReports(reportsRes.items);
          setWebsiteScans(scansRes.items);
          setLocalConfig(cfgRes);
          setOllamaStatus(ollamaRes);
        } catch (err) {
          setBackendError(
            err instanceof Error ? err.message : 'Unable to load records from local SQLite.'
          );
        }
      } else {
        setOllamaStatus(null);
        setBackendError('DISCONNECTED: Secret Lab backend server is unreachable.');
      }
      setIsLoading(false);
    },
    [settings.apiBaseUrl]
  );

  const clearProtectedState = useCallback(() => {
    setHistory([]);
    setWebsiteScans([]);
    setReports([]);
    setLocalConfig(null);
    setOllamaStatus(null);
  }, []);

  const checkAuthAndLoad = useCallback(
    async (baseUrl?: string) => {
      const targetUrl = baseUrl || settings.apiBaseUrl;
      setAuthChecking(true);
      try {
        const status = await fetchAuthStatus(targetUrl);
        setAuthStatus(status);
        if (!status.authEnabled || status.mode === 'preview') {
          setAuthUser(status.user ?? null);
          setAuthChecking(false);
          await refreshBackendState(targetUrl);
          return;
        }
        if (status.authenticated && status.user) {
          setAuthUser(status.user);
          setAuthChecking(false);
          await refreshBackendState(targetUrl);
          return;
        }
        setAuthUser(null);
        setAuthChecking(false);
        setIsLoading(false);
      } catch {
        // Backend unreachable: fall back to health check banner instead of locking out forever
        setAuthStatus(null);
        setAuthUser(null);
        setAuthChecking(false);
        await refreshBackendState(targetUrl);
      }
    },
    [refreshBackendState, settings.apiBaseUrl]
  );

  useEffect(() => {
    setUnauthorizedHandler((code) => {
      setAuthToken(null);
      setAuthUser(null);
      clearProtectedState();
      setAuthNotice(
        code === 'SETUP_REQUIRED'
          ? 'Complete one-time administrator setup to continue.'
          : 'Your session expired. Please sign in again.'
      );
      setAuthStatus((prev) =>
        prev
          ? {
              ...prev,
              authenticated: false,
              setupRequired: code === 'SETUP_REQUIRED',
            }
          : prev
      );
    });
    return () => {
      setUnauthorizedHandler(null);
    };
  }, [clearProtectedState]);

  useEffect(() => {
    void checkAuthAndLoad();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleAuthenticated = useCallback(
    (session: AuthSessionResponse) => {
      setAuthToken(session.token);
      setAuthUser(session.user);
      setAuthNotice(null);
      setAuthStatus((prev) => ({
        authEnabled: true,
        setupRequired: false,
        envPasswordActive: prev?.envPasswordActive,
        authenticated: true,
        mode: 'local',
        username: session.user.username,
        user: session.user,
      }));
      void refreshBackendState();
    },
    [refreshBackendState]
  );

  const handleLogout = useCallback(async () => {
    try {
      await logoutUser(settings.apiBaseUrl);
    } catch {
      // Ignore network errors when clearing local session
    }
    setAuthToken(null);
    setAuthUser(null);
    clearProtectedState();
    setAuthNotice('You have signed out.');
    setAuthStatus((prev) =>
      prev ? { ...prev, authenticated: false, user: null } : prev
    );
  }, [clearProtectedState, settings.apiBaseUrl]);

  const handleSaveRun = useCallback((run: TestRunRecord) => {
    setHistory((prev) => {
      if (prev.some((existing) => existing.id === run.id)) return prev;
      return [run, ...prev];
    });
    setHealth((prev) =>
      prev && prev.database
        ? {
            ...prev,
            database: {
              ...prev.database,
              runCount: prev.database.runCount + 1,
            },
          }
        : prev
    );
  }, []);

  const handleDeleteRun = useCallback(
    async (runId: string) => {
      if (!health?.connected) {
        setBackendError('DISCONNECTED: Cannot delete record while backend is offline.');
        return;
      }
      try {
        await deleteHistoryRun(settings.apiBaseUrl, runId);
        setHistory((prev) => prev.filter((item) => item.id !== runId));
        setHealth((prev) =>
          prev && prev.database
            ? {
                ...prev,
                database: {
                  ...prev.database,
                  runCount: Math.max(0, prev.database.runCount - 1),
                },
              }
            : prev
        );
      } catch (err) {
        setBackendError(
          err instanceof Error ? err.message : 'Failed to delete run from SQLite.'
        );
      }
    },
    [health?.connected, settings.apiBaseUrl]
  );

  const handleSaveWebsiteScan = useCallback((scan: WebsiteScanRecord) => {
    setWebsiteScans((prev) => {
      if (prev.some((existing) => existing.id === scan.id)) return prev;
      return [scan, ...prev];
    });
    setHealth((prev) =>
      prev && prev.database
        ? {
            ...prev,
            database: {
              ...prev.database,
              websiteScanCount: (prev.database.websiteScanCount ?? 0) + 1,
            },
          }
        : prev
    );
  }, []);

  const handleDeleteWebsiteScan = useCallback(
    async (scanId: string) => {
      if (!health?.connected) {
        setBackendError('DISCONNECTED: Cannot delete scan while backend is offline.');
        return;
      }
      try {
        await deleteWebsiteScan(settings.apiBaseUrl, scanId);
        setWebsiteScans((prev) => prev.filter((item) => item.id !== scanId));
        setHealth((prev) =>
          prev && prev.database
            ? {
                ...prev,
                database: {
                  ...prev.database,
                  websiteScanCount: Math.max(0, (prev.database.websiteScanCount ?? 1) - 1),
                },
              }
            : prev
        );
      } catch (err) {
        setBackendError(
          err instanceof Error ? err.message : 'Failed to delete website scan.'
        );
      }
    },
    [health?.connected, settings.apiBaseUrl]
  );

  const handleSaveReport = useCallback((report: SecurityReport) => {
    setReports((prev) => {
      if (prev.some((r) => r.id === report.id)) return prev;
      return [report, ...prev];
    });
    setHealth((prev) =>
      prev && prev.database
        ? {
            ...prev,
            database: {
              ...prev.database,
              reportCount: prev.database.reportCount + 1,
            },
          }
        : prev
    );
  }, []);

  const handleDeleteReport = useCallback(
    async (reportId: string) => {
      if (!health?.connected) {
        setBackendError('DISCONNECTED: Cannot delete report while backend is offline.');
        return;
      }
      try {
        await deleteSecurityReport(settings.apiBaseUrl, reportId);
        setReports((prev) => prev.filter((r) => r.id !== reportId));
        setHealth((prev) =>
          prev && prev.database
            ? {
                ...prev,
                database: {
                  ...prev.database,
                  reportCount: Math.max(0, prev.database.reportCount - 1),
                },
              }
            : prev
        );
      } catch (err) {
        setBackendError(
          err instanceof Error ? err.message : 'Failed to delete report from SQLite.'
        );
      }
    },
    [health?.connected, settings.apiBaseUrl]
  );

  const handleInspectRunFromDashboard = useCallback((runId: string) => {
    setPendingInspectRunId(runId);
    setActiveSection('test-history');
  }, []);

  const handleClearInitialSelection = useCallback(() => {
    setPendingInspectRunId(null);
  }, []);

  const handleResetWorkspace = useCallback(async (): Promise<{ ok: boolean; message: string }> => {
    try {
      const resetRes = await resetWorkspaceDatabase(settings.apiBaseUrl);
      setHistory(resetRes.runs);
      setReports(resetRes.reports);
      setWebsiteScans(resetRes.websiteScans ?? []);
      await refreshBackendState();
      return { ok: true, message: resetRes.message };
    } catch (err) {
      const message =
        err instanceof Error ? err.message : 'Failed to clear local SQLite database.';
      setBackendError(message);
      return { ok: false, message };
    }
  }, [settings.apiBaseUrl, refreshBackendState]);

  if (authChecking) {
    return (
      <div className="min-h-screen bg-[#0B0D10] text-[#9AA4B2] flex items-center justify-center text-xs font-mono">
        Checking Secret Lab authentication...
      </div>
    );
  }

  if (authStatus?.authEnabled && authStatus.mode !== 'preview' && !authUser) {
    return (
      <AuthGate
        apiBaseUrl={settings.apiBaseUrl}
        setupRequired={Boolean(authStatus.setupRequired)}
        envPasswordActive={Boolean(authStatus.envPasswordActive)}
        suggestedUsername={authStatus.username}
        notice={authNotice}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  return (
    <LayoutShell
      activeSection={activeSection}
      onNavigate={setActiveSection}
      apiBaseUrl={settings.apiBaseUrl}
      health={health}
      authUser={authUser}
      authMode={authStatus?.mode}
      envPasswordActive={Boolean(authStatus?.envPasswordActive)}
      onLogout={authStatus?.mode === 'local' ? () => void handleLogout() : undefined}
    >
      {backendError && (
        <div
          role="alert"
          className="mb-5 bg-[#261417] border border-[#4B2329] rounded-md px-3.5 py-2.5 text-xs text-[#E06C75] flex items-center justify-between gap-3"
        >
          <span>{backendError}</span>
          <button
            type="button"
            onClick={() => setBackendError(null)}
            className="text-[#E06C75] hover:text-[#F0949B] underline shrink-0"
          >
            Dismiss
          </button>
        </div>
      )}

      {activeSection === 'dashboard' && (
        <DashboardPage
          history={history}
          websiteScans={websiteScans}
          health={health}
          ollamaStatus={ollamaStatus}
          localConfig={localConfig}
          isLoading={isLoading}
          onNavigate={setActiveSection}
          onInspectRun={handleInspectRunFromDashboard}
        />
      )}

      <Suspense
        fallback={
          <div className="py-12 text-center text-xs font-mono text-[#8B95A5]">
            Loading module...
          </div>
        }
      >
        {activeSection === 'website-scanner' && (
          <WebsiteScannerPage
            settings={settings}
            health={health}
            ollamaStatus={ollamaStatus}
            localConfig={localConfig}
            scans={websiteScans}
            onSaveScan={handleSaveWebsiteScan}
            onDeleteScan={handleDeleteWebsiteScan}
          />
        )}

        {activeSection === 'web-security-modules' && (
          <WebSecurityModulesPage
            settings={settings}
            health={health}
            localConfig={localConfig}
          />
        )}

        {activeSection === 'http-headers' && (
          <HttpHeadersPage scans={websiteScans} onNavigate={setActiveSection} />
        )}

        {activeSection === 'tls-assessment' && (
          <TlsAssessmentPage scans={websiteScans} onNavigate={setActiveSection} />
        )}

        {activeSection === 'ai-security-testing' && (
          <AiSecurityTestingPage
            settings={settings}
            health={health}
            ollamaStatus={ollamaStatus}
            localConfig={localConfig}
            history={history}
            onSaveRun={handleSaveRun}
          />
        )}

        {activeSection === 'prompt-injection' && (
          <PromptInjectionPage
            settings={settings}
            health={health}
            ollamaStatus={ollamaStatus}
            onSaveRun={handleSaveRun}
          />
        )}

        {activeSection === 'jailbreak-resistance' && (
          <JailbreakResistancePage
            settings={settings}
            health={health}
            ollamaStatus={ollamaStatus}
            onSaveRun={handleSaveRun}
          />
        )}

        {activeSection === 'local-models' && (
          <LocalModelsPage
            settings={settings}
            health={health}
            ollamaStatus={ollamaStatus}
            localConfig={localConfig}
            onRefreshOllama={(endpoint) => refreshOllama(endpoint)}
            onConfigUpdated={(cfg) => setLocalConfig(cfg)}
          />
        )}

        {activeSection === 'model-comparison' && (
          <ModelComparisonPage
            settings={settings}
            health={health}
            ollamaStatus={ollamaStatus}
            history={history}
            onSaveRun={handleSaveRun}
          />
        )}

        {activeSection === 'test-history' && (
          <TestHistoryPage
            history={history}
            websiteScans={websiteScans}
            initialSelectedRunId={pendingInspectRunId}
            onClearInitialSelection={handleClearInitialSelection}
            onDeleteRun={handleDeleteRun}
            onDeleteWebsiteScan={handleDeleteWebsiteScan}
            onRefresh={() => refreshBackendState()}
            onNavigate={setActiveSection}
          />
        )}

        {activeSection === 'security-reports' && (
          <SecurityReportsPage
            history={history}
            websiteScans={websiteScans}
            reports={reports}
            settings={settings}
            health={health}
            ollamaStatus={ollamaStatus}
            localConfig={localConfig}
            onSaveReport={handleSaveReport}
            onDeleteReport={handleDeleteReport}
          />
        )}

        {activeSection === 'plugins' && (
          <PluginsPage settings={settings} health={health} />
        )}

        {activeSection === 'settings' && (
          <SettingsPage
            settings={settings}
            health={health}
            ollamaStatus={ollamaStatus}
            localConfig={localConfig}
            onUpdateSettings={(next) => {
              setSettings(next);
              void refreshBackendState(next.apiBaseUrl);
            }}
            onConfigUpdated={(cfg) => setLocalConfig(cfg)}
            onRefreshHealth={() => refreshBackendState()}
            onResetWorkspace={handleResetWorkspace}
          />
        )}
      </Suspense>
    </LayoutShell>
  );
}

export default App;
