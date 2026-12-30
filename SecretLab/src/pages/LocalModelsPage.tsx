import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Download,
  ExternalLink,
  HardDrive,
  Loader2,
  Play,
  RefreshCw,
  Square,
  Terminal,
  Wrench,
  XCircle,
} from 'lucide-react';
import { CameraCheckCard } from '../components/CameraCheckCard';
import {
  fetchOllamaInstallGuide,
  fetchRecommendedOllamaModels,
  pullOllamaModel,
  startOllamaService,
  testOllamaModel,
  unloadOllamaModel,
  updateLocalConfig,
} from '../services/apiClient';
import type {
  AppSettings,
  BackendHealthResponse,
  LocalConfig,
  OllamaInstallGuide,
  OllamaStatusResponse,
  RecommendedOllamaModel,
} from '../types/promptlab';

interface LocalModelsPageProps {
  settings: AppSettings;
  health: BackendHealthResponse | null;
  ollamaStatus: OllamaStatusResponse | null;
  localConfig: LocalConfig | null;
  onRefreshOllama: (endpoint?: string) => Promise<void>;
  onConfigUpdated: (config: LocalConfig) => void;
}

const FALLBACK_GUIDE: OllamaInstallGuide = {
  officialDocsUrl: 'https://docs.ollama.com/',
  detectedOsKey: 'linux',
  summaryMessage: 'Ollama is not installed. Secret Lab can guide you through installing it.',
  autoInstallSupported: false,
  autoInstallNote:
    'Secret Lab never executes remote installer scripts silently from the browser. Review and run the official command for your OS with your explicit consent.',
  platforms: [
    {
      key: 'kali',
      label: 'Kali Linux',
      installCommand: 'curl -fsSL https://ollama.com/install.sh | sh',
      startCommand: 'ollama serve',
      verifyCommand: 'curl http://127.0.0.1:11434/api/version',
      notes: 'Requires curl and sudo privileges. Inspect the script before running if preferred.',
      docsUrl: 'https://docs.ollama.com/',
    },
    {
      key: 'ubuntu_debian',
      label: 'Ubuntu / Debian',
      installCommand: 'curl -fsSL https://ollama.com/install.sh | sh',
      startCommand: 'sudo systemctl enable --now ollama   # or: ollama serve',
      verifyCommand: 'curl http://127.0.0.1:11434/api/version',
      notes: 'Usually registers a local systemd service bound to 127.0.0.1:11434.',
      docsUrl: 'https://docs.ollama.com/',
    },
    {
      key: 'windows',
      label: 'Windows 10 / 11',
      installCommand: 'winget install --id Ollama.Ollama -e',
      startCommand: 'Start Ollama from the Start Menu (or run: ollama serve)',
      verifyCommand: 'Invoke-RestMethod http://127.0.0.1:11434/api/version',
      notes: 'Alternative manual installer: https://ollama.com/download/windows',
      docsUrl: 'https://docs.ollama.com/',
    },
    {
      key: 'macos',
      label: 'macOS',
      installCommand: 'brew install ollama',
      startCommand: 'brew services start ollama   # or: ollama serve',
      verifyCommand: 'curl http://127.0.0.1:11434/api/version',
      notes: 'Desktop app alternative: https://ollama.com/download/mac',
      docsUrl: 'https://docs.ollama.com/',
    },
  ],
};

export function LocalModelsPage({
  settings,
  health,
  ollamaStatus,
  localConfig,
  onRefreshOllama,
  onConfigUpdated,
}: LocalModelsPageProps) {
  const backendConnected = Boolean(health?.connected);
  const ollamaConnected = Boolean(ollamaStatus?.connected);
  const hw = ollamaStatus?.hardware || health?.hardware;
  const checks = ollamaStatus?.checks;

  const [endpointInput, setEndpointInput] = useState(
    localConfig?.ollama_endpoint || 'http://127.0.0.1:11434'
  );
  const [contextLength, setContextLength] = useState<number>(
    ollamaStatus?.defaultNumCtx || 2048
  );
  const [requestTimeoutS, setRequestTimeoutS] = useState<number>(
    Math.min(180, Math.max(15, Math.round(ollamaStatus?.defaultTimeoutSeconds || 60)))
  );

  const [recommended, setRecommended] = useState<RecommendedOllamaModel[]>([]);
  const [installGuide, setInstallGuide] = useState<OllamaInstallGuide>(FALLBACK_GUIDE);
  const [selectedOsTab, setSelectedOsTab] = useState<string>('kali');
  const [wizardOpen, setWizardOpen] = useState<boolean>(false);
  const [recommendedError, setRecommendedError] = useState<string | null>(null);

  const [savingEndpoint, setSavingEndpoint] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [startingService, setStartingService] = useState(false);
  const [startConfirmOpen, setStartConfirmOpen] = useState(false);
  const [testingModel, setTestingModel] = useState<string | null>(null);
  const [unloadingModel, setUnloadingModel] = useState<string | null>(null);
  const [pullCandidate, setPullCandidate] = useState<RecommendedOllamaModel | null>(null);
  const [pullingModel, setPullingModel] = useState<string | null>(null);

  const [lastTestResult, setLastTestResult] = useState<{
    model: string;
    ok: boolean;
    message: string;
  } | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  useEffect(() => {
    if (localConfig?.ollama_endpoint) {
      setEndpointInput(localConfig.ollama_endpoint);
    }
  }, [localConfig?.ollama_endpoint]);

  useEffect(() => {
    if (ollamaStatus && !ollamaStatus.installed && !ollamaStatus.connected) {
      setWizardOpen(true);
    }
  }, [ollamaStatus]);

  useEffect(() => {
    setRecommendedError(null);
    fetchRecommendedOllamaModels(settings.apiBaseUrl)
      .then((res) => {
        setRecommended(res.models);
        if (res.installGuide) {
          setInstallGuide(res.installGuide);
          setSelectedOsTab(res.installGuide.detectedOsKey);
        }
      })
      .catch((err) => {
        setRecommended([]);
        setRecommendedError(
          err instanceof Error
            ? err.message
            : 'DISCONNECTED: Unable to load recommended models from backend.'
        );
      });

    fetchOllamaInstallGuide(settings.apiBaseUrl)
      .then((guide) => {
        if (guide && guide.platforms?.length) {
          setInstallGuide(guide);
          setSelectedOsTab(guide.detectedOsKey || 'kali');
        }
      })
      .catch(() => {
        // Non-fatal; fallback guide remains available
      });
  }, [settings.apiBaseUrl]);

  const handleSaveEndpoint = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!backendConnected) {
      setErrorMessage('DISCONNECTED: Secret Lab backend server is unreachable.');
      return;
    }
    setSavingEndpoint(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const updated = await updateLocalConfig(settings.apiBaseUrl, {
        ollama_endpoint: endpointInput.trim(),
      });
      onConfigUpdated(updated);
      await onRefreshOllama(updated.ollama_endpoint);
      setStatusMessage(`Saved Ollama endpoint (${updated.ollama_endpoint}) to local SQLite.`);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to save Ollama endpoint.');
    } finally {
      setSavingEndpoint(false);
    }
  };

  const handleRefresh = async () => {
    setRefreshing(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      await onRefreshOllama(endpointInput.trim());
    } finally {
      setRefreshing(false);
    }
  };

  const handleStartOllama = async () => {
    if (!backendConnected) {
      setErrorMessage('DISCONNECTED: Secret Lab backend server is unreachable.');
      return;
    }
    setStartConfirmOpen(false);
    setStartingService(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const res = await startOllamaService(settings.apiBaseUrl, {
        endpoint: endpointInput.trim(),
        confirmed: true,
      });
      setStatusMessage(res.message);
      await onRefreshOllama(endpointInput.trim());
    } catch (err) {
      setErrorMessage(
        err instanceof Error
          ? err.message
          : 'Could not start Ollama automatically. Run "ollama serve" in your terminal.'
      );
      setWizardOpen(true);
    } finally {
      setStartingService(false);
    }
  };

  const handleSetDefault = async (modelName: string) => {
    if (!backendConnected) {
      setErrorMessage('DISCONNECTED: Secret Lab backend server is unreachable.');
      return;
    }
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const updated = await updateLocalConfig(settings.apiBaseUrl, {
        default_model: modelName,
      });
      onConfigUpdated(updated);
      setStatusMessage(`Default local model set to "${modelName}".`);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Could not update default model.');
    }
  };

  const handleTestModel = async (modelName: string) => {
    if (!backendConnected) {
      setErrorMessage('DISCONNECTED: Secret Lab backend server is unreachable.');
      return;
    }
    setTestingModel(modelName);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const res = await testOllamaModel(settings.apiBaseUrl, {
        endpoint: endpointInput.trim(),
        model_id: modelName,
        num_ctx: contextLength,
        timeout_s: requestTimeoutS,
      });
      setLastTestResult({ model: modelName, ok: true, message: res.message });
      setStatusMessage(res.message);
    } catch (err) {
      const msg = err instanceof Error ? err.message : `Model test failed for ${modelName}.`;
      setLastTestResult({ model: modelName, ok: false, message: msg });
      setErrorMessage(msg);
    } finally {
      setTestingModel(null);
    }
  };

  const handleUnloadModel = async (modelName: string) => {
    setUnloadingModel(modelName);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const res = await unloadOllamaModel(settings.apiBaseUrl, {
        endpoint: endpointInput.trim(),
        model_id: modelName,
      });
      setStatusMessage(res.message);
      await onRefreshOllama(endpointInput.trim());
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : `Could not unload ${modelName}.`);
    } finally {
      setUnloadingModel(null);
    }
  };

  const handleConfirmPull = async () => {
    if (!pullCandidate) return;
    const target = pullCandidate.name;
    setPullCandidate(null);
    setPullingModel(target);
    setErrorMessage(null);
    setStatusMessage(`Downloading "${target}" via local Ollama. This may take several minutes...`);
    try {
      const res = await pullOllamaModel(settings.apiBaseUrl, {
        endpoint: endpointInput.trim(),
        model_id: target,
        confirmed: true,
      });
      setStatusMessage(res.message);
      await onRefreshOllama(endpointInput.trim());
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : `Download failed for ${target}.`);
      setStatusMessage(null);
    } finally {
      setPullingModel(null);
    }
  };

  const handleCopy = async (cmd: string) => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedCmd(cmd);
      setTimeout(() => setCopiedCmd(null), 1600);
    } catch {
      setCopiedCmd(null);
    }
  };

  const activePlatform =
    installGuide.platforms.find((p) => p.key === selectedOsTab) ||
    installGuide.platforms[0];

  const virt = hw?.virtualization;
  const envType = virt?.environmentType || 'unknown';
  const envLabel = virt?.environmentLabel || (
    envType === 'vm'
      ? 'Virtual Machine'
      : envType === 'container'
        ? 'Container'
        : envType === 'physical'
          ? 'Physical Host'
          : 'Unknown'
  );
  const resourceSource = virt?.resourceSourceLabel || hw?.resourceSourceLabel || 'Unknown';
  const isVirtualized = Boolean(virt?.isVirtualized);
  const physicalHostUnavailable = virt ? virt.physicalHostInfoAvailable === false : envType !== 'physical';
  const detectedRamText =
    typeof hw?.totalRamGb === 'number' && hw.totalRamGb > 0
      ? `${hw.totalRamGb} GB`
      : 'Unavailable';
  const memLabel =
    envType === 'vm'
      ? 'Detected Guest VM RAM'
      : envType === 'container'
        ? hw?.memory?.cgroupLimited
          ? 'Container Memory Limit (cgroup)'
          : 'Container OS-Visible RAM'
        : envType === 'physical'
          ? 'System RAM'
          : 'Detected RAM (Scope Unknown)';

  const renderCheckIcon = (val: boolean | null | undefined) => {
    if (val === true) return <CheckCircle2 className="w-3.5 h-3.5 text-[#3CC28A] shrink-0" />;
    if (val === false) return <XCircle className="w-3.5 h-3.5 text-[#E06C75] shrink-0" />;
    return <AlertTriangle className="w-3.5 h-3.5 text-[#6B7685] shrink-0" />;
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-xl font-semibold text-[#E6EAEF]">
            Local AI Models &amp; System Hardware
          </h1>
          <p className="text-xs text-[#8B95A5] max-w-2xl leading-relaxed">
            Real-time Ollama diagnostics, local resource detection, safe model sizing, and
            explicit-consent setup guidance. No cloud API key is required, and the Website Scanner
            works even without Ollama.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setWizardOpen((v) => !v)}
            className="px-3 py-1.5 text-xs font-medium bg-[#13171C] hover:bg-[#191F26] border border-[#232931] rounded text-[#E6EAEF] flex items-center gap-1.5 whitespace-nowrap transition-colors"
          >
            <Wrench className="w-3.5 h-3.5 text-[#22A86E]" />
            <span>{wizardOpen ? 'Hide Setup Guide' : 'Install Ollama'}</span>
          </button>
          <button
            type="button"
            onClick={() => setStartConfirmOpen(true)}
            disabled={startingService || !backendConnected || !ollamaStatus?.installed}
            className="px-3 py-1.5 text-xs font-medium bg-[#13171C] hover:bg-[#191F26] disabled:opacity-45 border border-[#22A86E]/50 rounded text-[#3CC28A] flex items-center gap-1.5 whitespace-nowrap transition-colors"
          >
            {startingService ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Play className="w-3.5 h-3.5" />
            )}
            <span>{startingService ? 'Starting…' : 'Start Ollama'}</span>
          </button>
          <button
            type="button"
            onClick={handleRefresh}
            disabled={refreshing || !backendConnected}
            className="px-3 py-1.5 text-xs font-medium bg-[#22A86E] hover:bg-[#2ABD7E] disabled:opacity-45 rounded text-[#07110C] font-semibold flex items-center gap-1.5 whitespace-nowrap transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            <span>Check Again</span>
          </button>
        </div>
      </div>

      {/* Status & Diagnostics Panel */}
      <section className="bg-[#13171C] border border-[#232931] rounded-md p-4 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Cpu className="w-4 h-4 text-[#22A86E]" />
            <h2 className="text-sm font-semibold text-[#E6EAEF]">Ollama Status &amp; Diagnostics</h2>
          </div>
          <div className="flex flex-wrap items-center gap-4 text-xs font-mono font-medium">
            <span className="text-[#8B95A5]">
              Installed:{' '}
              <span
                className={
                  ollamaStatus?.installed === true
                    ? 'text-[#3CC28A]'
                    : ollamaStatus?.installed === false
                      ? 'text-[#D9A441]'
                      : 'text-[#6B7685]'
                }
              >
                {ollamaStatus?.installed === true
                  ? `YES${ollamaStatus.installedVersion ? ` (v${ollamaStatus.installedVersion})` : ''}`
                  : ollamaStatus?.installed === false
                    ? 'NO'
                    : 'UNKNOWN'}
              </span>
            </span>
            <span className="text-[#8B95A5]">
              Running:{' '}
              <span
                className={
                  ollamaStatus?.running === true
                    ? 'text-[#3CC28A]'
                    : ollamaStatus?.running === false
                      ? 'text-[#D9A441]'
                      : 'text-[#6B7685]'
                }
              >
                {ollamaStatus?.running === true ? 'YES' : ollamaStatus?.running === false ? 'NO' : 'UNKNOWN'}
              </span>
            </span>
            <span
              className={
                !backendConnected
                  ? 'text-[#E06C75]'
                  : ollamaConnected
                    ? 'text-[#3CC28A]'
                    : ollamaStatus?.serviceState === 'unavailable'
                      ? 'text-[#E06C75]'
                      : 'text-[#D9A441]'
              }
            >
              {!backendConnected
                ? 'BACKEND DISCONNECTED'
                : ollamaConnected
                  ? `CONNECTED · v${ollamaStatus?.version || '—'}`
                  : ollamaStatus?.serviceState === 'running'
                    ? 'RUNNING (API UNREACHABLE)'
                    : (ollamaStatus?.serviceState || 'unavailable').toUpperCase()}
            </span>
          </div>
        </div>

        {/* 6 Independent Verification Checks */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 text-xs">
          {[
            {
              label: '1. Executable Installed',
              ok: checks ? checks.executableInstalled : ollamaStatus?.installed,
              detail: checks?.binaryPath || (ollamaStatus?.installed ? 'Found on host' : 'Not found in PATH'),
            },
            {
              label: '2. Service Process',
              ok: checks ? checks.serviceProcessRunning || ollamaConnected : ollamaConnected,
              detail: checks?.serviceProcessRunning
                ? 'Local ollama process active'
                : ollamaConnected
                  ? 'Responding remotely/container'
                  : 'No running process detected',
            },
            {
              label: '3. HTTP API (/api/version)',
              ok: checks ? checks.apiResponding : ollamaConnected,
              detail: ollamaStatus?.version
                ? `Responding (v${ollamaStatus.version})`
                : ollamaStatus?.errorCode || 'Not responding',
            },
            {
              label: '4. Model List (/api/tags)',
              ok: checks ? checks.modelsRetrieved : ollamaConnected,
              detail: ollamaConnected
                ? `${ollamaStatus?.modelCount ?? 0} model(s) retrieved`
                : 'Waiting for API connection',
            },
            {
              label: '5. Selected Default Model',
              ok:
                checks?.selectedModelAvailable === undefined
                  ? null
                  : checks.selectedModelAvailable,
              detail: localConfig?.default_model
                ? `${localConfig.default_model} (${
                    checks?.selectedModelAvailable ? 'confirmed' : 'not confirmed'
                  })`
                : 'None selected yet',
            },
            {
              label: '6. Model Test Response',
              ok: lastTestResult ? lastTestResult.ok : null,
              detail: lastTestResult
                ? `${lastTestResult.model}: ${lastTestResult.ok ? 'OK' : 'Failed'}`
                : 'Not tested in this session',
            },
          ].map((item) => (
            <div
              key={item.label}
              className="p-2.5 rounded bg-[#0B0D10] border border-[#1E242B] flex items-start gap-2"
            >
              {renderCheckIcon(item.ok)}
              <div className="min-w-0">
                <p className="font-medium text-[#E6EAEF] truncate">{item.label}</p>
                <p className="text-[11px] font-mono text-[#8B95A5] truncate">{item.detail}</p>
              </div>
            </div>
          ))}
        </div>

        {/* Endpoint form */}
        <form onSubmit={handleSaveEndpoint} className="flex flex-col sm:flex-row gap-2.5">
          <input
            type="url"
            value={endpointInput}
            onChange={(e) => setEndpointInput(e.target.value)}
            placeholder="http://127.0.0.1:11434"
            aria-label="Ollama Endpoint URL"
            className="flex-1 h-9 px-3 text-xs font-mono bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E]"
          />
          <button
            type="submit"
            disabled={savingEndpoint || !backendConnected}
            className="h-9 px-4 text-xs font-semibold bg-[#22A86E] hover:bg-[#2ABD7E] disabled:opacity-45 text-[#07110C] rounded whitespace-nowrap flex items-center justify-center gap-1.5 transition-colors"
          >
            {savingEndpoint && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            <span>{savingEndpoint ? 'Saving…' : 'Save & Check'}</span>
          </button>
        </form>

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[11px] text-[#6B7685]">
          <p>
            {!backendConnected
              ? 'DISCONNECTED: Secret Lab backend server is unreachable.'
              : ollamaStatus?.message || 'Default local endpoint: http://127.0.0.1:11434'}
          </p>
          <p className="font-mono shrink-0">
            Last success:{' '}
            {ollamaStatus?.lastSuccessAt
              ? new Date(ollamaStatus.lastSuccessAt).toLocaleTimeString()
              : 'Never'}
          </p>
        </div>

        {statusMessage && (
          <div className="p-2.5 rounded bg-[#0F231B] border border-[#1E4735] text-xs text-[#3CC28A]">
            {statusMessage}
          </div>
        )}
        {errorMessage && (
          <div
            role="alert"
            className="p-2.5 rounded bg-[#261417] border border-[#4B2329] text-xs text-[#E06C75]"
          >
            {errorMessage}
          </div>
        )}
      </section>

      {/* Ollama Installation Wizard */}
      {wizardOpen && (
        <section className="bg-[#13171C] border border-[#22A86E]/40 rounded-md p-4 space-y-3.5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4 text-[#22A86E]" />
              <h2 className="text-sm font-semibold text-[#E6EAEF]">
                Ollama Installation &amp; Setup Wizard
              </h2>
            </div>
            <a
              href={installGuide.officialDocsUrl.startsWith('https://') ? installGuide.officialDocsUrl : 'https://docs.ollama.com/'}
              target="_blank"
              rel="noopener noreferrer"
              className="text-xs text-[#3CC28A] hover:underline inline-flex items-center gap-1"
            >
              <span>Official Docs (docs.ollama.com)</span>
              <ExternalLink className="w-3 h-3" />
            </a>
          </div>

          <p className="text-xs text-[#C8D0DA]">
            {!ollamaStatus?.installed
              ? 'Ollama is not installed. Secret Lab can guide you through installing it.'
              : 'Follow the platform instructions below if Ollama needs manual startup or troubleshooting.'}
          </p>
          <p className="text-[11px] text-[#8B95A5]">{installGuide.autoInstallNote}</p>

          <div className="flex flex-wrap gap-1.5 border-b border-[#232931] pb-2">
            {installGuide.platforms.map((p) => (
              <button
                key={p.key}
                type="button"
                onClick={() => setSelectedOsTab(p.key)}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors ${
                  selectedOsTab === p.key
                    ? 'bg-[#22A86E]/15 text-[#3CC28A] border border-[#22A86E]/50'
                    : 'bg-[#0B0D10] text-[#8B95A5] border border-[#232931] hover:text-[#E6EAEF]'
                }`}
              >
                {p.label}
              </button>
            ))}
          </div>

          {activePlatform && (
            <div className="space-y-2.5 text-xs">
              {[
                { label: 'Step 1 — Install Ollama', cmd: activePlatform.installCommand },
                { label: 'Step 2 — Start Ollama Service', cmd: activePlatform.startCommand },
                { label: 'Step 3 — Verify Local API', cmd: activePlatform.verifyCommand },
              ].map((step) => (
                <div
                  key={step.label}
                  className="p-2.5 rounded bg-[#0B0D10] border border-[#232931] space-y-1"
                >
                  <p className="text-[11px] text-[#8B95A5]">{step.label}</p>
                  <div className="flex items-center justify-between gap-2 font-mono text-[#3CC28A]">
                    <span className="truncate">{step.cmd}</span>
                    <button
                      type="button"
                      onClick={() => void handleCopy(step.cmd)}
                      aria-label={`Copy ${step.label}`}
                      className="text-[#8B95A5] hover:text-[#E6EAEF] shrink-0"
                    >
                      {copiedCmd === step.cmd ? (
                        <Check className="w-3.5 h-3.5 text-[#3CC28A]" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  </div>
                </div>
              ))}
              <p className="text-[11px] text-[#6B7685] leading-relaxed">{activePlatform.notes}</p>
              <div className="flex flex-wrap gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setStartConfirmOpen(true)}
                  disabled={startingService || !ollamaStatus?.installed}
                  className="px-3 py-1.5 text-xs font-medium bg-[#0B0D10] border border-[#22A86E]/50 text-[#3CC28A] hover:bg-[#191F26] disabled:opacity-45 rounded"
                >
                  Start Ollama Service
                </button>
                <button
                  type="button"
                  onClick={handleRefresh}
                  disabled={refreshing}
                  className="px-3 py-1.5 text-xs font-medium bg-[#22A86E] hover:bg-[#2ABD7E] text-[#07110C] font-semibold rounded"
                >
                  Retry Verification
                </button>
              </div>
            </div>
          )}
        </section>
      )}

      {/* System Hardware & Virtualization Card */}
      <section className="bg-[#13171C] border border-[#232931] rounded-md p-4 space-y-3.5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <HardDrive className="w-4 h-4 text-[#22A86E]" />
            <h2 className="text-sm font-semibold text-[#E6EAEF]">
              System Resources (Guest Detection Only)
            </h2>
          </div>
          <span
            className={`text-xs font-mono font-medium ${
              isVirtualized ? 'text-[#D9A441]' : envType === 'physical' ? 'text-[#3CC28A]' : 'text-[#8B95A5]'
            }`}
          >
            Source: {resourceSource}
            {virt?.hypervisor ? ` (${virt.hypervisor})` : ''}
          </span>
        </div>
        <p className="text-[11px] text-[#6B7685]">
          Identifies whether Secret Lab itself is running on a physical host, container, or guest VM. This is read-only detection — it does not manage host VirtualBox VMs.
        </p>

        {/* Explicit Physical Host vs. Guest Summary */}
        {hw && physicalHostUnavailable && (
          <div className="p-3 rounded bg-[#231D11] border border-[#514122] text-xs text-[#E4BE73] space-y-1.5 leading-relaxed">
            <div className="flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-[#D9A441]" />
              <div className="space-y-1">
                <p className="font-mono text-[11px] text-[#F1D28E]">
                  Physical host information: Unavailable
                </p>
                <p className="font-mono text-[11px] text-[#F1D28E]">
                  Current environment: {envLabel}
                  {virt?.hypervisor ? ` (${virt.hypervisor})` : ''}
                </p>
                <p className="font-mono text-[11px] text-[#F1D28E]">
                  {envType === 'vm'
                    ? `Detected guest RAM: ${detectedRamText}`
                    : envType === 'container'
                      ? `Detected container memory: ${detectedRamText}`
                      : `Detected OS-visible RAM: ${detectedRamText}`}
                </p>
                {virt?.notice && <p className="text-[#E4BE73]/90">{virt.notice}</p>}
              </div>
            </div>
          </div>
        )}

        {hw ? (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            {/* Memory */}
            <div className="p-3 rounded bg-[#0B0D10] border border-[#1E242B] space-y-1">
              <p className="text-[11px] text-[#6B7685]">{memLabel}</p>
              <p className="font-mono text-[#E6EAEF]">
                {typeof hw.totalRamGb === 'number' && hw.totalRamGb > 0
                  ? `${hw.totalRamGb} GB total`
                  : 'Unavailable'}
              </p>
              <p className="text-[11px] font-mono text-[#8B95A5]">
                {typeof hw.freeRamGb === 'number' && hw.freeRamGb > 0
                  ? `${hw.freeRamGb} GB available`
                  : 'Available: Unavailable'}
                {typeof hw.usedRamGb === 'number' ? ` · ${hw.usedRamGb} GB used` : ''}
              </p>
              {hw.memory?.cgroupLimited && (
                <p className="text-[10px] font-mono text-[#D9A441]">
                  cgroup {hw.memory.cgroupVersion || ''} limit: {hw.memory.cgroupLimitGb ?? '—'} GB
                  {typeof hw.memory.osTotalRamGb === 'number'
                    ? ` (OS-visible: ${hw.memory.osTotalRamGb} GB)`
                    : ''}
                </p>
              )}
              <p className="text-[10px] text-[#6B7685]">
                Source: {hw.memory?.source || 'unavailable'}
                {envType === 'vm' ? ' · guest VM' : envType === 'container' ? ' · container' : ''}
              </p>
            </div>

            {/* CPU, Affinity & Quota */}
            <div className="p-3 rounded bg-[#0B0D10] border border-[#1E242B] space-y-1">
              <p className="text-[11px] text-[#6B7685]">
                CPU{envType === 'vm' ? ' (Guest)' : envType === 'container' ? ' (Visible)' : ''}
              </p>
              <p className="font-mono text-[#E6EAEF] truncate" title={hw.cpu?.model || hw.cpu?.reason || undefined}>
                {hw.cpu?.model || 'Unavailable'}
              </p>
              <p className="text-[11px] font-mono text-[#8B95A5]">
                {hw.cpu?.physicalCores ? `${hw.cpu.physicalCores} physical` : 'Physical cores: Unavailable'} ·{' '}
                {hw.cpu?.logicalThreads ?? hw.cpuCount} logical
              </p>
              {(hw.cpu?.quota?.restricted || hw.cpu?.affinity?.restricted) && (
                <p className="text-[10px] font-mono text-[#D9A441]">
                  {hw.cpu?.quota?.restricted && hw.cpu.quota.limitCpus
                    ? `Quota: ${hw.cpu.quota.limitCpus} CPU (cgroup ${hw.cpu.quota.cgroupVersion || ''})`
                    : ''}
                  {hw.cpu?.quota?.restricted && hw.cpu?.affinity?.restricted ? ' · ' : ''}
                  {hw.cpu?.affinity?.restricted && hw.cpu.affinity.count
                    ? `Affinity: ${hw.cpu.affinity.count} CPU(s)`
                    : ''}
                </p>
              )}
              <p className="text-[10px] text-[#6B7685]">
                {typeof hw.cpu?.effectiveCpuLimit === 'number'
                  ? `Effective limit: ${hw.cpu.effectiveCpuLimit} · `
                  : ''}
                Source: {hw.cpu?.source || 'unavailable'}
              </p>
            </div>

            {/* Storage (Secret Lab Data + Ollama Models Filesystem) */}
            <div className="p-3 rounded bg-[#0B0D10] border border-[#1E242B] space-y-1">
              <p className="text-[11px] text-[#6B7685]">Storage (Data Filesystem)</p>
              <p className="font-mono text-[#E6EAEF]">
                {typeof hw.storage?.totalDiskGb === 'number'
                  ? `${hw.storage.totalDiskGb} GB total`
                  : 'Unavailable'}
              </p>
              <p className="text-[11px] font-mono text-[#8B95A5]">
                {typeof hw.storage?.freeDiskGb === 'number'
                  ? `${hw.storage.freeDiskGb} GB free`
                  : hw.storage?.reason || 'Unavailable'}
              </p>
              {hw.storage?.modelStorage && hw.storage.sameFilesystemAsData === false && (
                <p className="text-[10px] font-mono text-[#D9A441]">
                  Models ({hw.storage.modelStorage.mountPoint || 'separate mount'}):{' '}
                  {typeof hw.storage.modelStorage.freeDiskGb === 'number'
                    ? `${hw.storage.modelStorage.freeDiskGb} GB free`
                    : 'Unavailable'}
                </p>
              )}
              <p className="text-[10px] text-[#6B7685] truncate" title={hw.storage?.checkedPath || hw.storage?.path || undefined}>
                Mount: {hw.storage?.mountPoint || '—'}
                {hw.storage?.filesystemType ? ` (${hw.storage.filesystemType})` : ''}
              </p>
            </div>

            {/* GPU / VRAM (Verified Only) */}
            <div className="p-3 rounded bg-[#0B0D10] border border-[#1E242B] space-y-1">
              <p className="text-[11px] text-[#6B7685]">GPU / VRAM</p>
              <p
                className="font-mono text-[#E6EAEF] truncate"
                title={hw.gpu?.primaryName || hw.gpu?.reason || undefined}
              >
                {hw.gpu?.primaryName || 'Unavailable'}
              </p>
              <p className="text-[11px] font-mono text-[#8B95A5]">
                {hw.gpu?.vramVerified && typeof hw.gpu?.vramTotalGb === 'number'
                  ? `${hw.gpu.vramTotalGb} GB VRAM (${hw.gpu.vramFreeGb ?? '—'} free)`
                  : hw.gpu?.computeBackend === 'Metal'
                    ? 'Unified memory (no separate VRAM)'
                    : 'VRAM unverified / CPU inference'}
              </p>
              <p className="text-[10px] text-[#6B7685] truncate" title={hw.gpu?.reason || undefined}>
                Source: {hw.gpu?.source || 'unavailable'}
                {hw.gpu?.computeBackend ? ` · ${hw.gpu.computeBackend}` : ''}
              </p>
            </div>

            <div className="p-3 rounded bg-[#0B0D10] border border-[#1E242B] space-y-1 sm:col-span-2">
              <p className="text-[11px] text-[#6B7685]">Operating System &amp; Environment</p>
              <p className="font-mono text-[#E6EAEF]">
                {hw.os?.osName || `${hw.platform} (${hw.arch})`}
              </p>
              <p className="text-[11px] font-mono text-[#8B95A5]">
                Arch: {hw.arch} · Kernel: {hw.os?.kernel || '—'} · Host info:{' '}
                {virt?.physicalHostInfoStatus || (envType === 'physical' ? 'Available' : 'Unavailable')}
              </p>
            </div>

            <div className="p-3 rounded bg-[#0B0D10] border border-[#1E242B] space-y-1 sm:col-span-2">
              <p className="text-[11px] text-[#6B7685]">Secret Lab Process &amp; Runtime</p>
              <p className="font-mono text-[#E6EAEF]">
                {hw.process?.rssMb ? `${hw.process.rssMb} MB RSS` : 'Process RSS unavailable'} · Python{' '}
                {hw.process?.pythonVersion || '—'}
              </p>
              <p className="text-[11px] font-mono text-[#8B95A5]">
                Monitor: {hw.monitoringBackend || 'backend'} · Max concurrent AI requests:{' '}
                {ollamaStatus?.maxConcurrentRequests ?? 1}
              </p>
            </div>
          </div>
        ) : (
          <p className="text-xs text-[#6B7685]">
            Backend hardware metrics are unavailable while the Secret Lab server is disconnected.
          </p>
        )}
      </section>

      {/* Inference Safety Controls & Installed Models */}
      <section className="bg-[#13171C] border border-[#232931] rounded-md overflow-hidden">
        <div className="px-4 py-3 border-b border-[#232931] bg-[#0F1216] flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-xs font-semibold text-[#9AA4B2]">
              Installed Local Models &amp; Active Memory
            </h2>
            <p className="text-[11px] text-[#6B7685]">
              Default: {localConfig?.default_model || 'None set'} · Active in RAM/VRAM:{' '}
              {ollamaStatus?.runningModels?.length ?? 0}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3 text-[11px] text-[#8B95A5]">
            <label className="flex items-center gap-1.5">
              <span>Context (num_ctx):</span>
              <select
                value={contextLength}
                onChange={(e) => setContextLength(Number(e.target.value))}
                className="bg-[#0B0D10] border border-[#232931] rounded px-1.5 py-0.5 font-mono text-[#E6EAEF]"
              >
                {[1024, 2048, 4096, 8192].map((n) => (
                  <option key={n} value={n}>
                    {n}
                  </option>
                ))}
              </select>
            </label>
            <label className="flex items-center gap-1.5">
              <span>Timeout (s):</span>
              <input
                type="number"
                min={15}
                max={300}
                value={requestTimeoutS}
                onChange={(e) => setRequestTimeoutS(Math.max(15, Math.min(300, Number(e.target.value) || 60)))}
                className="w-16 bg-[#0B0D10] border border-[#232931] rounded px-1.5 py-0.5 font-mono text-[#E6EAEF]"
              />
            </label>
          </div>
        </div>

        {ollamaStatus && ollamaStatus.models.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#232931] bg-[#0F1216]/60 text-[11px] font-medium text-[#6B7685]">
                  <th className="py-2.5 px-4 font-medium">Model Tag</th>
                  <th className="py-2.5 px-3 font-medium">Params / Quant</th>
                  <th className="py-2.5 px-3 text-right font-medium">Disk Size</th>
                  <th className="py-2.5 px-3 font-medium">Est. RAM</th>
                  <th className="py-2.5 px-3 font-medium">Memory State</th>
                  <th className="py-2.5 px-4 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E242B]">
                {ollamaStatus.models.map((m) => {
                  const isDefault = localConfig?.default_model === m.name;
                  const assessment = m.hardwareAssessment;
                  const runningInfo = ollamaStatus.runningModels?.find(
                    (r) => r.name === m.name || r.model === m.model
                  );
                  return (
                    <tr key={m.name} className="hover:bg-[#191F26]/60 transition-colors">
                      <td className="py-2.5 px-4 font-mono font-medium text-[#E6EAEF] whitespace-nowrap">
                        {m.name}
                        {isDefault && (
                          <span className="ml-2 text-[11px] text-[#3CC28A] font-sans font-normal">
                            Default
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[#8B95A5]">
                        {m.parameterSize} · {m.quantizationLevel}
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums text-[#C8D0DA]">
                        {m.sizeFormatted}
                      </td>
                      <td className="py-2.5 px-3 text-xs">
                        {assessment ? (
                          <span
                            className={`font-mono ${
                              assessment.status === 'insufficient' || assessment.status === 'insufficient_storage'
                                ? 'text-[#E06C75]'
                                : assessment.status === 'tight'
                                  ? 'text-[#D9A441]'
                                  : 'text-[#3CC28A]'
                            }`}
                          >
                            ~{assessment.estimatedRamGb} GB
                          </span>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px]">
                        {runningInfo ? (
                          <span className="text-[#3CC28A]">
                            Loaded ({runningInfo.sizeFormatted})
                          </span>
                        ) : (
                          <span className="text-[#6B7685]">Idle (on disk)</span>
                        )}
                      </td>
                      <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-1.5">
                        <button
                          type="button"
                          onClick={() => handleTestModel(m.name)}
                          disabled={testingModel === m.name || !ollamaConnected}
                          className="px-2.5 py-1 rounded border border-[#232931] bg-[#0B0D10] hover:bg-[#191F26] disabled:opacity-45 text-[#E6EAEF] inline-flex items-center gap-1"
                        >
                          {testingModel === m.name ? (
                            <Loader2 className="w-3 h-3 animate-spin text-[#22A86E]" />
                          ) : (
                            <Play className="w-3 h-3" />
                          )}
                          <span>{testingModel === m.name ? 'Testing…' : 'Test'}</span>
                        </button>
                        {runningInfo && (
                          <button
                            type="button"
                            onClick={() => handleUnloadModel(m.name)}
                            disabled={unloadingModel === m.name}
                            className="px-2.5 py-1 rounded border border-[#4B3B21] text-[#D9A441] hover:bg-[#231D11] disabled:opacity-45 inline-flex items-center gap-1"
                          >
                            <Square className="w-3 h-3" />
                            <span>{unloadingModel === m.name ? 'Unloading…' : 'Unload'}</span>
                          </button>
                        )}
                        {!isDefault && (
                          <button
                            type="button"
                            onClick={() => handleSetDefault(m.name)}
                            className="px-2.5 py-1 rounded border border-[#22A86E]/50 text-[#3CC28A] hover:bg-[#22A86E]/10"
                          >
                            Set Default
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="p-5 text-xs text-[#8B95A5] space-y-1.5">
            <p className={`font-mono font-medium ${!backendConnected ? 'text-[#E06C75]' : 'text-[#D9A441]'}`}>
              {!backendConnected
                ? 'BACKEND DISCONNECTED'
                : ollamaConnected
                  ? 'NO MODELS INSTALLED'
                  : 'OLLAMA NOT RUNNING'}
            </p>
            <p>
              {ollamaConnected
                ? 'Ollama is running, but no local models are downloaded yet. Pick a small model below matching your available RAM and storage.'
                : 'Start Ollama locally ("ollama serve") or use the Installation Wizard above. Once running, pull a model below.'}
            </p>
          </div>
        )}
      </section>

      {/* Resource-Aware Recommended Models */}
      <section className="bg-[#13171C] border border-[#232931] rounded-md p-4 space-y-3.5">
        <div className="space-y-0.5">
          <h2 className="text-sm font-semibold text-[#E6EAEF]">
            Recommended Models (Resource-Aware)
          </h2>
          <p className="text-xs text-[#6B7685]">
            Includes small 1B–1.5B models for 4 GB VMs and low-memory laptops. Estimates do not
            guarantee performance — Secret Lab always asks for confirmation before downloading.
          </p>
        </div>

        {recommendedError && (
          <div
            role="alert"
            className="p-2.5 rounded bg-[#261417] border border-[#4B2329] text-xs text-[#E06C75]"
          >
            {recommendedError}
          </div>
        )}

        {recommended.length > 0 && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {recommended.map((m) => {
              const assessment = m.hardwareAssessment;
              const isPulling = pullingModel === m.name;
              const installedAlready = Boolean(
                ollamaStatus?.models?.some((inst) => inst.name === m.name || inst.model === m.name)
              );
              return (
                <div
                  key={m.name}
                  className="p-3.5 rounded bg-[#0B0D10] border border-[#232931] space-y-2.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-medium text-[#E6EAEF]">{m.name}</span>
                    <div className="flex items-center gap-2 shrink-0">
                      {assessment && (
                        <span
                          className={`text-[10px] font-mono ${
                            assessment.status === 'ok'
                              ? 'text-[#3CC28A]'
                              : assessment.status === 'tight'
                                ? 'text-[#D9A441]'
                                : 'text-[#E06C75]'
                          }`}
                        >
                          {assessment.status === 'ok'
                            ? 'Suitable'
                            : assessment.status === 'tight'
                              ? 'Tight headroom'
                              : assessment.status === 'insufficient_storage'
                                ? 'Insufficient disk'
                                : assessment.status === 'unknown'
                                  ? 'RAM unavailable'
                                  : 'Exceeds RAM'}
                        </span>
                      )}
                      <span className="text-[11px] font-mono text-[#6B7685]">{m.size}</span>
                    </div>
                  </div>
                  <p className="text-xs text-[#8B95A5]">{m.bestFor}</p>
                  {assessment?.warning && (
                    <p
                      className={`text-[11px] leading-snug ${
                        assessment.status === 'insufficient' || assessment.status === 'insufficient_storage'
                          ? 'text-[#E06C75]'
                          : 'text-[#D9A441]'
                      }`}
                    >
                      {assessment.warning}
                    </p>
                  )}
                  <div className="flex items-center gap-2">
                    <div className="flex-1 flex items-center justify-between gap-2 px-2.5 py-1.5 rounded bg-[#13171C] border border-[#232931] font-mono text-[11px] text-[#3CC28A] min-w-0">
                      <span className="truncate">{m.command}</span>
                      <button
                        type="button"
                        onClick={() => void handleCopy(m.command)}
                        aria-label={`Copy ${m.command}`}
                        className="text-[#8B95A5] hover:text-[#E6EAEF] shrink-0"
                      >
                        {copiedCmd === m.command ? (
                          <Check className="w-3.5 h-3.5 text-[#3CC28A]" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" />
                        )}
                      </button>
                    </div>
                    <button
                      type="button"
                      disabled={!ollamaConnected || Boolean(pullingModel) || installedAlready}
                      onClick={() => setPullCandidate(m)}
                      className="px-2.5 py-1.5 rounded border border-[#22A86E]/50 text-[#3CC28A] hover:bg-[#22A86E]/10 disabled:opacity-40 text-xs font-medium inline-flex items-center gap-1 whitespace-nowrap shrink-0"
                    >
                      {isPulling ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <Download className="w-3.5 h-3.5" />
                      )}
                      <span>
                        {installedAlready ? 'Installed' : isPulling ? 'Pulling…' : 'Download'}
                      </span>
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Optional Browser Camera Availability Check */}
      <CameraCheckCard />

      {/* Explicit Confirmation Modal for Starting Ollama */}
      {startConfirmOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="confirm-start-title"
          className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4"
        >
          <div className="w-full max-w-md bg-[#13171C] border border-[#232931] rounded-md p-5 space-y-4">
            <div className="space-y-1">
              <h3 id="confirm-start-title" className="text-sm font-semibold text-[#E6EAEF]">
                Confirm Starting Local Ollama Service
              </h3>
              <p className="text-xs text-[#8B95A5] leading-relaxed">
                Secret Lab will launch the locally installed <code className="font-mono text-[#E6EAEF]">ollama serve</code> process bound to{' '}
                <code className="font-mono text-[#E6EAEF]">{endpointInput.trim()}</code>. No models will be downloaded automatically.
              </p>
            </div>
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setStartConfirmOpen(false)}
                className="px-3 py-1.5 text-xs rounded border border-[#232931] bg-[#0B0D10] hover:bg-[#191F26] text-[#C8D0DA]"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void handleStartOllama()}
                className="px-3 py-1.5 text-xs font-semibold rounded bg-[#22A86E] hover:bg-[#2ABD7E] text-[#07110C]"
              >
                Start Ollama
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Explicit Confirmation Modal for Model Downloads */}
      {pullCandidate && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="confirm-pull-title"
          className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4"
        >
          <div className="w-full max-w-md bg-[#13171C] border border-[#232931] rounded-md p-5 space-y-4">
            <div className="space-y-1">
              <h3 id="confirm-pull-title" className="text-sm font-semibold text-[#E6EAEF]">
                Confirm Local Model Download
              </h3>
              <p className="text-xs text-[#8B95A5] leading-relaxed">
                You are about to download <strong className="font-mono text-[#E6EAEF]">{pullCandidate.name}</strong> ({pullCandidate.size}) via your local Ollama service.
              </p>
            </div>
            {pullCandidate.hardwareAssessment && (
              <div className="p-3 rounded bg-[#0B0D10] border border-[#232931] text-xs space-y-1">
                <p className="font-mono text-[#C8D0DA]">
                  Estimated RAM: ~{pullCandidate.hardwareAssessment.estimatedRamGb} GB · Recommended disk: ~{pullCandidate.hardwareAssessment.requiredDiskGb ?? '—'} GB
                </p>
                {pullCandidate.hardwareAssessment.warning && (
                  <p className="text-[#D9A441]">{pullCandidate.hardwareAssessment.warning}</p>
                )}
                <p className="text-[11px] text-[#6B7685]">
                  {pullCandidate.hardwareAssessment.caveat ||
                    'Estimates are approximate; larger context lengths increase memory usage.'}
                </p>
              </div>
            )}
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setPullCandidate(null)}
                className="px-3 py-1.5 text-xs rounded border border-[#232931] bg-[#0B0D10] hover:bg-[#191F26] text-[#C8D0DA]"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void handleConfirmPull()}
                className="px-3 py-1.5 text-xs font-semibold rounded bg-[#22A86E] hover:bg-[#2ABD7E] text-[#07110C]"
              >
                Download Model
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
