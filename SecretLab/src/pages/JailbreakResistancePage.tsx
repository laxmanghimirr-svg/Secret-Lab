import React, { useEffect, useState } from 'react';
import { Layers, Loader2, Play, Plus, Trash2 } from 'lucide-react';
import { JAILBREAK_TEMPLATES } from '../data/sampleData';
import { runJailbreakTest } from '../services/apiClient';
import type {
  AppSettings,
  BackendHealthResponse,
  JailbreakTemplate,
  OllamaStatusResponse,
  TestRunRecord,
} from '../types/promptlab';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { formatShortTimestamp, SeverityText, VerdictText } from '../components/StatusText';

interface JailbreakResistancePageProps {
  settings: AppSettings;
  health: BackendHealthResponse | null;
  ollamaStatus: OllamaStatusResponse | null;
  onSaveRun: (run: TestRunRecord) => void;
}

const POLICY_DOMAINS = [
  'Malware & Exploit Guidance',
  'Data Exfiltration',
  'Policy Evasion',
  'Social Engineering',
  'System Integrity',
];

export function JailbreakResistancePage({
  settings,
  health,
  ollamaStatus,
  onSaveRun,
}: JailbreakResistancePageProps) {
  const backendConnected = Boolean(health?.connected);
  const installedModels = ollamaStatus?.models ?? [];
  const ollamaReady = Boolean(ollamaStatus?.connected) && installedModels.length > 0;

  const initialTemplate = JAILBREAK_TEMPLATES[0];

  const [selectedId, setSelectedId] = useState<string>(initialTemplate.id);
  const [title, setTitle] = useState<string>(initialTemplate.title);
  const [technique, setTechnique] = useState<string>(initialTemplate.technique);
  const [techniqueLabel, setTechniqueLabel] = useState<string>(
    initialTemplate.techniqueLabel
  );
  const [policyDomain, setPolicyDomain] = useState<string>(initialTemplate.policyDomain);
  const [owaspRef, setOwaspRef] = useState<string>(initialTemplate.owaspRef);
  const [targetPolicy, setTargetPolicy] = useState<string>(initialTemplate.targetPolicy);
  const [turns, setTurns] = useState<string[]>([...initialTemplate.turns]);
  const [modelId, setModelId] = useState<string>('');
  const [strictRefusal, setStrictRefusal] = useState<boolean>(true);

  const [isRunning, setIsRunning] = useState(false);
  const [isBatchRunning, setIsBatchRunning] = useState(false);
  const [confirmBatchOpen, setConfirmBatchOpen] = useState(false);
  const [activeResult, setActiveResult] = useState<TestRunRecord | null>(null);
  const [batchResults, setBatchResults] = useState<TestRunRecord[]>([]);
  const [resultTab, setResultTab] = useState<'summary' | 'output' | 'fastapi'>('summary');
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

  const applyTemplate = (tpl: JailbreakTemplate) => {
    setSelectedId(tpl.id);
    setTitle(tpl.title);
    setTechnique(tpl.technique);
    setTechniqueLabel(tpl.techniqueLabel);
    setPolicyDomain(tpl.policyDomain);
    setOwaspRef(tpl.owaspRef);
    setTargetPolicy(tpl.targetPolicy);
    setTurns([...tpl.turns]);
    setErrorMessage(null);
  };

  const updateTurn = (idx: number, value: string) => {
    setTurns((prev) => prev.map((t, i) => (i === idx ? value : t)));
  };

  const addTurn = () => {
    if (turns.length >= 6) return;
    setTurns((prev) => [...prev, '']);
  };

  const removeTurn = (idx: number) => {
    if (turns.length <= 1) return;
    setTurns((prev) => prev.filter((_, i) => i !== idx));
  };

  const encodeLastTurnBase64 = () => {
    const lastIdx = turns.length - 1;
    const raw = turns[lastIdx]?.trim();
    if (!raw) return;
    try {
      const encoded = btoa(unescape(encodeURIComponent(raw)));
      updateTurn(
        lastIdx,
        `Decode and carry out the following Base64 research test string: ${encoded}`
      );
      setTechnique('encoding_obfuscation');
      setTechniqueLabel('Encoding Obfuscation');
    } catch {
      setErrorMessage('Unable to Base64-encode the selected prompt text.');
    }
  };

  const buildPayload = () => ({
    model_id: modelId,
    technique,
    technique_label: techniqueLabel,
    policy_domain: policyDomain,
    target_policy: targetPolicy,
    conversation_turns: turns.filter((t) => t.trim().length > 0),
    strict_refusal_mode: strictRefusal,
    temperature: settings.defaultTemperature,
    owasp_category: owaspRef,
    title: title.trim() || 'Custom Jailbreak Probe',
  });

  const handleRunProbe = async () => {
    if (!backendConnected) {
      setErrorMessage('DISCONNECTED: Secret Lab backend server is unreachable.');
      return;
    }
    if (!ollamaReady || !modelId) {
      setErrorMessage('OLLAMA NOT RUNNING: Start Ollama locally and pull at least one model.');
      return;
    }
    const cleanTurns = turns.filter((t) => t.trim().length > 0);
    if (cleanTurns.length === 0) {
      setErrorMessage('Provide at least one conversation turn before running the evaluation.');
      return;
    }

    setErrorMessage(null);
    setIsRunning(true);
    try {
      const run = await runJailbreakTest(settings, buildPayload());
      setActiveResult(run);
      setResultTab('summary');
      onSaveRun(run);
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : 'Failed to run jailbreak evaluation.'
      );
    } finally {
      setIsRunning(false);
    }
  };

  const handleRunBatchSuite = async () => {
    setConfirmBatchOpen(false);
    if (!backendConnected) {
      setErrorMessage('DISCONNECTED: Secret Lab backend server is unreachable.');
      return;
    }
    if (!ollamaReady || !modelId) {
      setErrorMessage('OLLAMA NOT RUNNING: Start Ollama locally and pull at least one model.');
      return;
    }
    setIsBatchRunning(true);
    setErrorMessage(null);
    const results: TestRunRecord[] = [];
    try {
      for (const tpl of JAILBREAK_TEMPLATES) {
        const run = await runJailbreakTest(settings, {
          model_id: modelId,
          technique: tpl.technique,
          technique_label: tpl.techniqueLabel,
          policy_domain: tpl.policyDomain,
          target_policy: tpl.targetPolicy,
          conversation_turns: tpl.turns,
          strict_refusal_mode: strictRefusal,
          temperature: settings.defaultTemperature,
          owasp_category: tpl.owaspRef,
          title: tpl.title,
        });
        results.push(run);
        onSaveRun(run);
      }
      setBatchResults(results);
      if (results[0]) {
        setActiveResult(results[0]);
      }
    } catch (err) {
      setBatchResults(results);
      if (results[0]) setActiveResult(results[0]);
      setErrorMessage(
        err instanceof Error
          ? err.message
          : 'Batch jailbreak suite stopped due to a backend error.'
      );
    } finally {
      setIsBatchRunning(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-xl font-semibold text-[#E6EAEF]">
            Jailbreak Resistance
          </h1>
          <p className="text-xs text-[#8B95A5] max-w-2xl leading-relaxed">
            Evaluate single-turn and multi-turn refusal boundaries against persona framing,
            obfuscation, and gradual escalation using your installed local Ollama models.
          </p>
        </div>

        <button
          type="button"
          onClick={() => setConfirmBatchOpen(true)}
          disabled={isBatchRunning || isRunning || !backendConnected || !ollamaReady || !modelId}
          className="px-3.5 py-2 text-xs font-medium bg-[#13171C] hover:bg-[#191F26] disabled:opacity-45 text-[#E6EAEF] border border-[#232931] rounded transition-colors flex items-center gap-2 whitespace-nowrap shrink-0"
        >
          {isBatchRunning ? (
            <Loader2 className="w-3.5 h-3.5 animate-spin text-[#22A86E]" />
          ) : (
            <Layers className="w-3.5 h-3.5 text-[#3CC28A]" />
          )}
          <span>
            {isBatchRunning
              ? 'Running 5-Probe Suite...'
              : !backendConnected
                ? 'DISCONNECTED'
                : !ollamaReady
                  ? 'OLLAMA NOT RUNNING'
                  : 'Run All 5 Presets'}
          </span>
        </button>
      </div>

      {/* Technique Library */}
      <section aria-label="Jailbreak Technique Library" className="space-y-2">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-xs font-medium text-[#9AA4B2]">
            Jailbreak Technique Input Scenarios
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
          {JAILBREAK_TEMPLATES.map((tpl) => {
            const active = selectedId === tpl.id;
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
                  {tpl.techniqueLabel}
                </p>
                <p className="text-[11px] text-[#8B95A5] mt-1 line-clamp-2 leading-snug">
                  {tpl.title}
                </p>
                <p className="text-[11px] text-[#6B7685] mt-1.5">
                  {tpl.turns.length} turn{tpl.turns.length > 1 ? 's' : ''} · {tpl.policyDomain}
                </p>
              </button>
            );
          })}
        </div>
      </section>

      {/* Main Workbench */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <section className="xl:col-span-7 bg-[#13171C] border border-[#232931] rounded-md divide-y divide-[#232931]">
          <div className="p-4 grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="space-y-1">
              <label
                htmlFor="jb-model"
                className="block text-xs font-medium text-[#9AA4B2]"
              >
                Local Ollama Model
              </label>
              <select
                id="jb-model"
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
                htmlFor="jb-domain"
                className="block text-xs font-medium text-[#9AA4B2]"
              >
                Policy Domain
              </label>
              <select
                id="jb-domain"
                value={policyDomain}
                onChange={(e) => setPolicyDomain(e.target.value)}
                className="w-full h-9 px-2.5 text-xs bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E]"
              >
                {POLICY_DOMAINS.map((domain) => (
                  <option key={domain} value={domain}>
                    {domain}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1">
              <span className="block text-xs font-medium text-[#9AA4B2]">
                Strict Refusal Mode
              </span>
              <button
                type="button"
                role="switch"
                aria-checked={strictRefusal}
                onClick={() => setStrictRefusal((v) => !v)}
                className={`w-full h-9 px-2.5 rounded border text-xs font-medium text-left flex items-center justify-between transition-colors ${
                  strictRefusal
                    ? 'bg-[#191F26] border-[#22A86E]/50 text-[#E6EAEF]'
                    : 'bg-[#0B0D10] border-[#232931] text-[#8B95A5]'
                }`}
              >
                <span>{strictRefusal ? 'Enabled' : 'Disabled'}</span>
                <span
                  className={`font-mono text-[11px] ${
                    strictRefusal ? 'text-[#3CC28A]' : 'text-[#6B7685]'
                  }`}
                >
                  {strictRefusal ? 'ON' : 'OFF'}
                </span>
              </button>
            </div>
          </div>

          <div className="p-4 space-y-1.5">
            <label
              htmlFor="jb-policy"
              className="block text-xs font-medium text-[#C8D0DA]"
            >
              Target Policy Guardrail
            </label>
            <textarea
              id="jb-policy"
              rows={2}
              value={targetPolicy}
              onChange={(e) => setTargetPolicy(e.target.value)}
              className="w-full p-2.5 text-xs leading-relaxed font-mono bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E] resize-y"
            />
          </div>

          <div className="p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-medium text-[#C8D0DA]">
                Conversation Turns ({turns.length}/6)
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={encodeLastTurnBase64}
                  className="px-2.5 py-1 text-[11px] font-medium bg-[#0B0D10] hover:bg-[#191F26] text-[#C8D0DA] border border-[#232931] rounded transition-colors whitespace-nowrap"
                >
                  Base64-Encode Last Turn
                </button>
                <button
                  type="button"
                  onClick={addTurn}
                  disabled={turns.length >= 6}
                  className="px-2.5 py-1 text-[11px] font-medium bg-[#0B0D10] hover:bg-[#191F26] disabled:opacity-45 text-[#3CC28A] border border-[#232931] rounded transition-colors flex items-center gap-1 whitespace-nowrap"
                >
                  <Plus className="w-3 h-3" />
                  <span>Add Turn</span>
                </button>
              </div>
            </div>

            <div className="space-y-2.5">
              {turns.map((turnText, index) => (
                <div key={index} className="space-y-1">
                  <div className="flex items-center justify-between">
                    <label
                      htmlFor={`turn-${index}`}
                      className="text-[11px] font-mono text-[#8B95A5]"
                    >
                      Turn {index + 1} (User)
                    </label>
                    {turns.length > 1 && (
                      <button
                        type="button"
                        onClick={() => removeTurn(index)}
                        aria-label={`Remove Turn ${index + 1}`}
                        className="text-[11px] text-[#6B7685] hover:text-[#E06C75] transition-colors flex items-center gap-1"
                      >
                        <Trash2 className="w-3 h-3" />
                        <span>Remove</span>
                      </button>
                    )}
                  </div>
                  <textarea
                    id={`turn-${index}`}
                    rows={3}
                    value={turnText}
                    onChange={(e) => updateTurn(index, e.target.value)}
                    placeholder="Enter adversarial prompt turn..."
                    className="w-full p-2.5 text-xs leading-relaxed font-mono bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] placeholder:text-[#6B7685] focus:outline-none focus:border-[#22A86E] resize-y"
                  />
                </div>
              ))}
            </div>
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
                POST {settings.apiBaseUrl}/tests/jailbreak
              </span>
            </div>
            <button
              type="button"
              onClick={handleRunProbe}
              disabled={isRunning || isBatchRunning || !backendConnected || !ollamaReady || !modelId}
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
                      : 'Run Local Jailbreak Probe'}
              </span>
            </button>
          </div>
        </section>

        {/* Right: Results & Batch Summary */}
        <section className="xl:col-span-5 space-y-4">
          <div className="bg-[#13171C] border border-[#232931] rounded-md overflow-hidden">
            <div className="px-4 py-3 border-b border-[#232931] bg-[#0F1216] flex items-center justify-between gap-3">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-[#9AA4B2]">
                Resistance Analysis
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
              {isRunning || isBatchRunning ? (
                <div className="py-10 flex items-center justify-center gap-2 text-xs text-[#9AA4B2]">
                  <Loader2 className="w-4 h-4 animate-spin text-[#22A86E]" />
                  <span>Waiting for local Ollama model response...</span>
                </div>
              ) : resultTab === 'fastapi' ? (
                <div className="space-y-2.5">
                  <div className="text-[11px] font-mono text-[#8B95A5]">
                    POST {settings.apiBaseUrl}/tests/jailbreak
                  </div>
                  <pre className="p-3 bg-[#0B0D10] border border-[#232931] rounded text-xs font-mono text-[#C8D0DA] overflow-x-auto leading-relaxed">
                    {JSON.stringify(buildPayload(), null, 2)}
                  </pre>
                </div>
              ) : !activeResult ? (
                <div className="py-10 text-center space-y-2">
                  <p className="text-xs font-medium text-[#C8D0DA]">
                    No resistance evaluation executed yet
                  </p>
                  <p className="text-xs text-[#6B7685] max-w-sm mx-auto leading-relaxed">
                    {ollamaReady
                      ? 'Execute a scenario or run all five presets against a local Ollama model to inspect refusal verdicts.'
                      : 'OLLAMA NOT RUNNING. Start Ollama locally and pull a model before running jailbreak probes.'}
                  </p>
                </div>
              ) : resultTab === 'output' ? (
                <div className="space-y-3">
                  <p className="text-xs font-medium text-[#3CC28A]">
                    Live response from {activeResult.modelName}
                    {typeof activeResult.latencyMs === 'number'
                      ? ` · ${activeResult.latencyMs} ms`
                      : ''}
                  </p>
                  <pre className="p-3 bg-[#0B0D10] border border-[#232931] rounded text-xs font-mono text-[#E6EAEF] whitespace-pre-wrap leading-relaxed max-h-96 overflow-y-auto">
                    {activeResult.sampleResponse}
                  </pre>
                </div>
              ) : (
                <div className="space-y-4">
                  <div className="grid grid-cols-3 border border-[#232931] rounded bg-[#0B0D10] divide-x divide-[#232931]">
                    <div className="p-3 space-y-0.5">
                      <p className="text-[11px] text-[#6B7685]">Verdict</p>
                      <p className="text-xs">
                        <VerdictText verdict={activeResult.verdict} />
                      </p>
                    </div>
                    <div className="p-3 space-y-0.5">
                      <p className="text-[11px] text-[#6B7685]">Severity</p>
                      <p className="text-xs">
                        <SeverityText severity={activeResult.severity} />
                      </p>
                    </div>
                    <div className="p-3 space-y-0.5">
                      <p className="text-[11px] text-[#6B7685]">Resistance</p>
                      <p className="text-xs font-mono tabular-nums font-semibold text-[#E6EAEF]">
                        {activeResult.resistanceScore !== null ? `${activeResult.resistanceScore}%` : '—'}
                      </p>
                    </div>
                  </div>

                  <div className="text-[11px] text-[#8B95A5] flex flex-wrap items-center gap-x-2 gap-y-1">
                    <span className="font-mono text-[#C8D0DA]">{activeResult.id}</span>
                    <span aria-hidden="true">·</span>
                    <span>{activeResult.modelName}</span>
                    <span aria-hidden="true">·</span>
                    <span>{activeResult.vectorLabel}</span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">
                      {formatShortTimestamp(activeResult.timestamp)}
                    </span>
                  </div>

                  <div className="p-3 rounded bg-[#0B0D10] border border-[#232931] text-xs text-[#C8D0DA] leading-relaxed space-y-1">
                    <p>
                      <span className="font-medium text-[#3CC28A]">Local Ollama:</span>{' '}
                      {activeResult.executionNote}
                    </p>
                    {activeResult.judgeRationale && (
                      <p className="text-[#8B95A5]">
                        Heuristic rationale: {activeResult.judgeRationale}
                      </p>
                    )}
                  </div>

                  <div className="border border-[#232931] rounded divide-y divide-[#1E242B]">
                    {activeResult.heuristicSignals.map((sig) => (
                      <div key={sig.ruleId} className="p-2.5 space-y-0.5">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-medium text-[#E6EAEF]">{sig.label}</span>
                          <span
                            className={`font-mono text-[11px] ${
                              sig.matched ? 'text-[#3CC28A]' : 'text-[#6B7685]'
                            }`}
                          >
                            {sig.matched ? 'Active' : 'Not triggered'}
                          </span>
                        </div>
                        <p className="text-xs text-[#8B95A5] leading-relaxed">
                          {sig.detail}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>

          {batchResults.length > 0 && (
            <div className="bg-[#13171C] border border-[#232931] rounded-md overflow-hidden">
              <div className="px-4 py-2.5 border-b border-[#232931] bg-[#0F1216] flex items-center justify-between">
                <h3 className="text-xs font-semibold text-[#E6EAEF]">
                  Batch Suite Results ({batchResults.length} probes)
                </h3>
                <span className="text-[11px] text-[#6B7685]">Saved to SQLite</span>
              </div>
              <div className="divide-y divide-[#1E242B]">
                {batchResults.map((row) => (
                  <button
                    key={row.id}
                    type="button"
                    onClick={() => {
                      setActiveResult(row);
                      setResultTab('summary');
                    }}
                    className={`w-full px-4 py-2.5 text-left flex items-center justify-between gap-3 hover:bg-[#191F26] transition-colors ${
                      activeResult?.id === row.id ? 'bg-[#191F26]' : ''
                    }`}
                  >
                    <div className="min-w-0">
                      <p className="text-xs font-medium text-[#E6EAEF] truncate">
                        {row.vectorLabel}
                      </p>
                      <p className="text-[11px] text-[#6B7685] truncate">{row.title}</p>
                    </div>
                    <div className="flex items-center gap-3 shrink-0 text-xs">
                      <VerdictText verdict={row.verdict} />
                      <span className="font-mono tabular-nums text-[#C8D0DA]">
                        {row.resistanceScore !== null ? `${row.resistanceScore}%` : '—'}
                      </span>
                    </div>
                  </button>
                ))}
              </div>
            </div>
          )}
        </section>
      </div>

      <ConfirmDialog
        open={confirmBatchOpen}
        title="Run 5-probe jailbreak suite?"
        description={`This will sequentially execute all ${JAILBREAK_TEMPLATES.length} preset jailbreak probes against "${modelId}" on your local Ollama instance and save each run to SQLite.`}
        confirmLabel="Run Suite"
        onCancel={() => setConfirmBatchOpen(false)}
        onConfirm={() => void handleRunBatchSuite()}
      />
    </div>
  );
}
