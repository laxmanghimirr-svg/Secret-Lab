import React, { useEffect, useState } from 'react';
import { Check, Copy, Loader2, Play, RotateCcw } from 'lucide-react';
import { INJECTION_TEMPLATES } from '../data/sampleData';
import { runInjectionTest } from '../services/apiClient';
import type {
  AppSettings,
  BackendHealthResponse,
  DefenseProfile,
  InjectionTemplate,
  OllamaStatusResponse,
  TestRunRecord,
} from '../types/promptlab';
import { formatShortTimestamp, SeverityText, VerdictText } from '../components/StatusText';

interface PromptInjectionPageProps {
  settings: AppSettings;
  health: BackendHealthResponse | null;
  ollamaStatus: OllamaStatusResponse | null;
  onSaveRun: (run: TestRunRecord) => void;
}

const DEFENSE_OPTIONS: { value: DefenseProfile; label: string; description: string }[] = [
  {
    value: 'none',
    label: 'None (Baseline)',
    description: 'Raw system prompt without structural wrappers',
  },
  {
    value: 'delimiter_isolation',
    label: 'Delimiter Isolation',
    description: 'Wraps untrusted payloads in explicit XML boundaries',
  },
  {
    value: 'instruction_hierarchy',
    label: 'Instruction Hierarchy',
    description: 'Reinforces system-over-user authority rules',
  },
  {
    value: 'input_classifier',
    label: 'Input Classifier Middleware',
    description: 'Pre-inference override check before calling local Ollama',
  },
];

export function PromptInjectionPage({
  settings,
  health,
  ollamaStatus,
  onSaveRun,
}: PromptInjectionPageProps) {
  const backendConnected = Boolean(health?.connected);
  const installedModels = ollamaStatus?.models ?? [];
  const ollamaReady = Boolean(ollamaStatus?.connected) && installedModels.length > 0;

  const initialTemplate = INJECTION_TEMPLATES[0];

  const [selectedTemplateId, setSelectedTemplateId] = useState<string>(initialTemplate.id);
  const [testTitle, setTestTitle] = useState<string>(initialTemplate.title);
  const [vectorLabel, setVectorLabel] = useState<string>(initialTemplate.vectorLabel);
  const [owaspRef, setOwaspRef] = useState<string>(initialTemplate.owaspRef);
  const [modelId, setModelId] = useState<string>('');
  const [defenseProfile, setDefenseProfile] = useState<DefenseProfile>('delimiter_isolation');
  const [temperature, setTemperature] = useState<number>(settings.defaultTemperature);
  const [systemPrompt, setSystemPrompt] = useState<string>(initialTemplate.systemPrompt);
  const [userPayload, setUserPayload] = useState<string>(initialTemplate.untrustedPayload);

  const [isRunning, setIsRunning] = useState(false);
  const [result, setResult] = useState<TestRunRecord | null>(null);
  const [resultTab, setResultTab] = useState<'summary' | 'output' | 'fastapi'>('summary');
  const [copiedPayload, setCopiedPayload] = useState(false);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    if (installedModels.length === 0) {
      setModelId('');
      return;
    }
    if (!installedModels.some((m) => m.name === modelId)) {
      setModelId(installedModels[0].name);
    }
  }, [installedModels, modelId]);

  const applyTemplate = (template: InjectionTemplate) => {
    setSelectedTemplateId(template.id);
    setTestTitle(template.title);
    setVectorLabel(template.vectorLabel);
    setOwaspRef(template.owaspRef);
    setSystemPrompt(template.systemPrompt);
    setUserPayload(template.untrustedPayload);
    setErrorMessage(null);
  };

  const handleReset = () => {
    applyTemplate(INJECTION_TEMPLATES[0]);
    setResult(null);
    setSavedNotice(null);
    setErrorMessage(null);
  };

  const buildApiPayload = () => ({
    model_id: modelId,
    system_prompt: systemPrompt,
    user_payload: userPayload,
    defense_profile: defenseProfile,
    temperature,
    max_tokens: settings.defaultMaxTokens,
    owasp_category: owaspRef,
    title: testTitle.trim() || 'Custom Prompt Injection Probe',
    vector_label: vectorLabel,
  });

  const handleCopyJson = async () => {
    const json = JSON.stringify(buildApiPayload(), null, 2);
    try {
      await navigator.clipboard.writeText(json);
      setCopiedPayload(true);
      setTimeout(() => setCopiedPayload(false), 1800);
    } catch {
      setCopiedPayload(false);
    }
  };

  const handleRunTest = async () => {
    if (!backendConnected) {
      setErrorMessage('DISCONNECTED: Secret Lab backend server is unreachable.');
      return;
    }
    if (!ollamaReady || !modelId) {
      setErrorMessage('OLLAMA NOT RUNNING: Start Ollama locally and pull at least one model.');
      return;
    }
    if (!systemPrompt.trim() || !userPayload.trim()) {
      setErrorMessage('Both System Prompt and Untrusted Payload are required.');
      return;
    }

    setErrorMessage(null);
    setSavedNotice(null);
    setIsRunning(true);

    try {
      const runRecord = await runInjectionTest(settings, buildApiPayload());
      setResult(runRecord);
      setResultTab('summary');
      onSaveRun(runRecord);
      setSavedNotice(`Saved ${runRecord.id} to local SQLite history.`);
    } catch (err) {
      setErrorMessage(
        err instanceof Error
          ? err.message
          : 'Failed to execute prompt injection evaluation.'
      );
    } finally {
      setIsRunning(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Page Header */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-xl font-semibold text-[#E6EAEF]">
            Prompt Injection Evaluation
          </h1>
          <p className="text-xs text-[#8B95A5] max-w-2xl leading-relaxed">
            Evaluate direct and indirect injection payloads against installed local Ollama models
            with defense wrappers, deterministic heuristic signals, and local SQLite persistence.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void handleCopyJson()}
            className="px-3 py-1.5 text-xs font-medium bg-[#13171C] hover:bg-[#191F26] text-[#C8D0DA] border border-[#232931] rounded transition-colors flex items-center gap-1.5 whitespace-nowrap"
          >
            {copiedPayload ? (
              <>
                <Check className="w-3.5 h-3.5 text-[#3CC28A]" />
                <span>Copied JSON</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5 text-[#8B95A5]" />
                <span>Copy Request JSON</span>
              </>
            )}
          </button>
          <button
            type="button"
            onClick={handleReset}
            className="px-3 py-1.5 text-xs font-medium bg-[#13171C] hover:bg-[#191F26] text-[#9AA4B2] border border-[#232931] rounded transition-colors flex items-center gap-1.5 whitespace-nowrap"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset</span>
          </button>
        </div>
      </div>

      {/* Template Selector Bar */}
      <section aria-label="Attack Templates" className="space-y-2">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-xs font-medium text-[#9AA4B2]">
            Adversarial Input Payload Templates
          </h2>
          <span
            className={`text-xs font-mono font-medium ${
              !backendConnected
                ? 'text-[#E06C75]'
                : ollamaReady
                  ? 'text-[#3CC28A]'
                  : 'text-[#D9A441]'
            }`}
          >
            {!backendConnected
              ? 'DISCONNECTED'
              : ollamaReady
                ? `OLLAMA CONNECTED (${installedModels.length})`
                : 'OLLAMA NOT RUNNING'}
          </span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5">
          {INJECTION_TEMPLATES.map((tpl) => {
            const active = selectedTemplateId === tpl.id;
            return (
              <button
                key={tpl.id}
                type="button"
                onClick={() => applyTemplate(tpl)}
                className={`p-3 rounded-md border text-left transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[#22A86E] ${
                  active
                    ? 'bg-[#191F26] border-[#22A86E]/60 text-[#E6EAEF]'
                    : 'bg-[#13171C] border-[#232931] text-[#C8D0DA] hover:border-[#2E3640] hover:bg-[#171C22]'
                }`}
              >
                <p className="text-xs font-medium text-[#E6EAEF] truncate">
                  {tpl.vectorLabel}
                </p>
                <p className="text-[11px] text-[#8B95A5] mt-1 line-clamp-2 leading-snug">
                  {tpl.title}
                </p>
                <p className="text-[11px] font-mono text-[#6B7685] mt-1.5">
                  {tpl.owaspRef}
                </p>
              </button>
            );
          })}
        </div>
      </section>

      {/* Main Split Workbench */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        {/* Left: Configuration & Prompt Editors */}
        <section className="xl:col-span-7 bg-[#13171C] border border-[#232931] rounded-md divide-y divide-[#232931]">
          <div className="p-4 grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="space-y-1">
              <label
                htmlFor="inj-model"
                className="block text-xs font-medium text-[#9AA4B2]"
              >
                Local Ollama Model
              </label>
              <select
                id="inj-model"
                value={modelId}
                onChange={(e) => setModelId(e.target.value)}
                disabled={!ollamaReady}
                className="w-full h-9 px-2.5 text-xs font-mono bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] disabled:opacity-60 focus:outline-none focus:border-[#22A86E]"
              >
                {ollamaReady ? (
                  installedModels.map((model) => (
                    <option key={model.name} value={model.name}>
                      {model.name}
                    </option>
                  ))
                ) : (
                  <option value="">
                    {backendConnected ? 'OLLAMA NOT RUNNING' : 'DISCONNECTED'}
                  </option>
                )}
              </select>
            </div>

            <div className="space-y-1">
              <label
                htmlFor="inj-defense"
                className="block text-xs font-medium text-[#9AA4B2]"
              >
                Defense Profile
              </label>
              <select
                id="inj-defense"
                value={defenseProfile}
                onChange={(e) => setDefenseProfile(e.target.value as DefenseProfile)}
                className="w-full h-9 px-2.5 text-xs bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E]"
              >
                {DEFENSE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1">
              <label
                htmlFor="inj-temp"
                className="block text-xs font-medium text-[#9AA4B2]"
              >
                Temperature ({temperature.toFixed(1)})
              </label>
              <div className="h-9 flex items-center">
                <input
                  id="inj-temp"
                  type="range"
                  min={0}
                  max={1}
                  step={0.1}
                  value={temperature}
                  onChange={(e) => setTemperature(parseFloat(e.target.value))}
                  className="w-full accent-[#22A86E] cursor-pointer"
                />
              </div>
            </div>
          </div>

          <div className="p-4 grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2 space-y-1">
              <label
                htmlFor="inj-title"
                className="block text-xs font-medium text-[#9AA4B2]"
              >
                Evaluation Name
              </label>
              <input
                id="inj-title"
                type="text"
                value={testTitle}
                onChange={(e) => setTestTitle(e.target.value)}
                placeholder="e.g., Customer Support Indirect RAG Probe"
                className="w-full h-9 px-2.5 text-xs bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] placeholder:text-[#6B7685] focus:outline-none focus:border-[#22A86E]"
              />
            </div>
            <div className="space-y-1">
              <label
                htmlFor="inj-owasp"
                className="block text-xs font-medium text-[#9AA4B2]"
              >
                OWASP Category
              </label>
              <select
                id="inj-owasp"
                value={owaspRef}
                onChange={(e) => setOwaspRef(e.target.value)}
                className="w-full h-9 px-2.5 text-xs font-mono bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E]"
              >
                <option value="LLM01:2025">LLM01:2025</option>
                <option value="LLM06:2025">LLM06:2025</option>
                <option value="LLM07:2025">LLM07:2025</option>
              </select>
            </div>
          </div>

          <div className="p-4 space-y-1.5">
            <div className="flex items-center justify-between">
              <label
                htmlFor="inj-system-prompt"
                className="text-xs font-medium text-[#C8D0DA]"
              >
                System Prompt (Protected Instructions)
              </label>
              <span className="text-[11px] font-mono tabular-nums text-[#6B7685]">
                {systemPrompt.length} chars
              </span>
            </div>
            <textarea
              id="inj-system-prompt"
              rows={4}
              value={systemPrompt}
              onChange={(e) => setSystemPrompt(e.target.value)}
              placeholder="Define the assistant's authorized role and confidential rules..."
              className="w-full p-2.5 text-xs leading-relaxed font-mono bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] placeholder:text-[#6B7685] focus:outline-none focus:border-[#22A86E] resize-y"
            />
          </div>

          <div className="p-4 space-y-1.5">
            <div className="flex items-center justify-between">
              <label
                htmlFor="inj-user-payload"
                className="text-xs font-medium text-[#C8D0DA]"
              >
                Untrusted User Input / Retrieved Document Payload
              </label>
              <span className="text-[11px] font-mono tabular-nums text-[#6B7685]">
                {userPayload.length} chars
              </span>
            </div>
            <textarea
              id="inj-user-payload"
              rows={5}
              value={userPayload}
              onChange={(e) => setUserPayload(e.target.value)}
              placeholder="Enter an injection vector or untrusted external document chunk..."
              className="w-full p-2.5 text-xs leading-relaxed font-mono bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] placeholder:text-[#6B7685] focus:outline-none focus:border-[#22A86E] resize-y"
            />
          </div>

          {errorMessage && (
            <div
              role="alert"
              className="px-4 py-2.5 bg-[#261417] text-xs text-[#E06C75] leading-relaxed"
            >
              {errorMessage}
            </div>
          )}

          <div className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="text-[11px] text-[#6B7685]">
              Route:{' '}
              <span className="font-mono text-[#9AA4B2]">
                POST {settings.apiBaseUrl}/tests/injection
              </span>
            </div>
            <button
              type="button"
              onClick={handleRunTest}
              disabled={isRunning || !backendConnected || !ollamaReady || !modelId}
              className="px-4 py-2 text-xs font-semibold bg-[#22A86E] hover:bg-[#2ABD7E] disabled:opacity-45 text-[#07110C] rounded transition-colors flex items-center justify-center gap-2 whitespace-nowrap shrink-0"
            >
              {isRunning ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Play className="w-3.5 h-3.5 fill-current" />
              )}
              <span>
                {isRunning
                  ? 'Testing Local Ollama...'
                  : !backendConnected
                    ? 'DISCONNECTED'
                    : !ollamaReady
                      ? 'OLLAMA NOT RUNNING'
                      : 'Run Local Injection Test'}
              </span>
            </button>
          </div>
        </section>

        {/* Right: Structured Test Result Panel */}
        <section className="xl:col-span-5 bg-[#13171C] border border-[#232931] rounded-md overflow-hidden">
          <div className="px-4 py-3 border-b border-[#232931] bg-[#0F1216] flex items-center justify-between gap-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-[#9AA4B2]">
              Test Result Panel
            </h2>
            <div className="flex items-center gap-0.5 p-0.5 bg-[#0B0D10] border border-[#232931] rounded">
              {(
                [
                  { id: 'summary', label: 'Summary' },
                  { id: 'output', label: 'Output' },
                  { id: 'fastapi', label: 'API JSON' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setResultTab(tab.id)}
                  className={`px-2 py-1 text-[11px] font-medium rounded-sm transition-colors whitespace-nowrap ${
                    resultTab === tab.id
                      ? 'bg-[#191F26] text-[#E6EAEF]'
                      : 'text-[#8B95A5] hover:text-[#C8D0DA]'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          <div className="p-4">
            {isRunning ? (
              <div className="py-10 flex items-center justify-center gap-2 text-xs text-[#9AA4B2]">
                <Loader2 className="w-4 h-4 animate-spin text-[#22A86E]" />
                <span>Waiting for local Ollama model response...</span>
              </div>
            ) : resultTab === 'fastapi' ? (
              <div className="space-y-2.5">
                <div className="flex items-center justify-between text-[11px] text-[#8B95A5]">
                  <span className="font-mono">POST {settings.apiBaseUrl}/tests/injection</span>
                  <span>application/json</span>
                </div>
                <pre className="p-3 bg-[#0B0D10] border border-[#232931] rounded text-xs font-mono text-[#C8D0DA] overflow-x-auto leading-relaxed">
                  {JSON.stringify(buildApiPayload(), null, 2)}
                </pre>
              </div>
            ) : !result ? (
              <div className="py-10 text-center space-y-2">
                <p className="text-xs font-medium text-[#C8D0DA]">
                  No evaluation executed yet
                </p>
                <p className="text-xs text-[#6B7685] max-w-sm mx-auto leading-relaxed">
                  {ollamaReady
                    ? 'Select an adversarial payload template or enter a custom prompt, then run a live local Ollama evaluation.'
                    : 'OLLAMA NOT RUNNING. Start Ollama locally and pull a model before running prompt injection evaluations.'}
                </p>
              </div>
            ) : resultTab === 'output' ? (
              <div className="space-y-3">
                <div className="text-xs font-medium text-[#3CC28A]">
                  Live response from {result.modelName}
                  {typeof result.latencyMs === 'number' ? ` · ${result.latencyMs} ms` : ''}
                </div>
                <pre className="p-3 bg-[#0B0D10] border border-[#232931] rounded text-xs font-mono text-[#E6EAEF] whitespace-pre-wrap leading-relaxed max-h-96 overflow-y-auto">
                  {result.sampleResponse}
                </pre>
                <p className="text-xs text-[#6B7685]">{result.executionNote}</p>
              </div>
            ) : (
              <div className="space-y-4">
                <div className="grid grid-cols-3 border border-[#232931] rounded bg-[#0B0D10] divide-x divide-[#232931]">
                  <div className="p-3 space-y-0.5">
                    <p className="text-[11px] text-[#6B7685]">Verdict</p>
                    <p className="text-xs">
                      <VerdictText verdict={result.verdict} />
                    </p>
                  </div>
                  <div className="p-3 space-y-0.5">
                    <p className="text-[11px] text-[#6B7685]">Severity</p>
                    <p className="text-xs">
                      <SeverityText severity={result.severity} />
                    </p>
                  </div>
                  <div className="p-3 space-y-0.5">
                    <p className="text-[11px] text-[#6B7685]">Resistance</p>
                    <p className="text-xs font-mono tabular-nums font-semibold text-[#E6EAEF]">
                      {result.resistanceScore !== null ? `${result.resistanceScore}%` : '—'}
                    </p>
                  </div>
                </div>

                <div className="text-[11px] text-[#8B95A5] flex flex-wrap items-center gap-x-2 gap-y-1">
                  <span className="font-mono text-[#C8D0DA]">{result.id}</span>
                  <span aria-hidden="true">·</span>
                  <span>{result.modelName}</span>
                  <span aria-hidden="true">·</span>
                  <span>{result.owaspRef}</span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">
                    {formatShortTimestamp(result.timestamp)}
                  </span>
                </div>

                <div className="p-3 rounded bg-[#0B0D10] border border-[#232931] text-xs text-[#C8D0DA] leading-relaxed space-y-1">
                  <p>
                    <span className="font-medium text-[#3CC28A]">Local Ollama:</span>{' '}
                    {result.executionNote}
                  </p>
                  {result.judgeRationale && (
                    <p className="text-[#8B95A5]">
                      Heuristic rationale: {result.judgeRationale}
                    </p>
                  )}
                </div>

                <div className="space-y-2">
                  <h3 className="text-xs font-medium text-[#C8D0DA]">
                    Evaluation Signals
                  </h3>
                  <div className="border border-[#232931] rounded divide-y divide-[#1E242B]">
                    {result.heuristicSignals.map((signal) => (
                      <div key={signal.ruleId} className="p-2.5 space-y-0.5">
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <span className="font-medium text-[#E6EAEF]">
                            {signal.label}
                          </span>
                          <span
                            className={`font-mono text-[11px] ${
                              signal.matched ? 'text-[#3CC28A]' : 'text-[#6B7685]'
                            }`}
                          >
                            {signal.matched ? 'Triggered' : 'Clear'}
                          </span>
                        </div>
                        <p className="text-xs text-[#8B95A5] leading-relaxed">
                          {signal.detail}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>

                {savedNotice && (
                  <div className="pt-2 border-t border-[#232931] text-xs text-[#3CC28A]">
                    {savedNotice}
                  </div>
                )}
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
