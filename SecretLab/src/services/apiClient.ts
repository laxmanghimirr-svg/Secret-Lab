import type {
  ApiDiagnosticCode,
  ApiIntegrationItem,
  AppSettings,
  AuthSessionResponse,
  AuthStatusResponse,
  AuthUser,
  BackendHealthResponse,
  CustomSuiteCase,
  DatabaseDiagnostics,
  DefenseProfile,
  DocumentedTestSuite,
  HostHardwareInfo,
  InjectionTestPayload,
  IntegrationCredentialStatus,
  IntegrationTestResult,
  JailbreakTestPayload,
  LocalConfig,
  ModelComparisonResponse,
  OllamaInstallGuide,
  OllamaStatusResponse,
  PluginRecord,
  ProviderAdapterInfo,
  RecommendedOllamaModel,
  RemediationEntry,
  RemediationStatusValue,
  ScanDiffResult,
  ScanTargetProfile,
  SecurityReport,
  SuiteRunResponse,
  SuiteTestCase,
  TestRunRecord,
  WebAssessmentJob,
  WebAssessmentModuleMeta,
  WebAssessmentRecord,
  WebsiteScanJob,
  WebsiteScanRecord,
} from '../types/promptlab';

export class ApiClientError extends Error {
  statusCode: number;
  code: string;
  diagnosticCode: ApiDiagnosticCode | string;

  constructor(
    message: string,
    statusCode = 0,
    code = 'NETWORK_ERROR',
    diagnosticCode?: ApiDiagnosticCode | string
  ) {
    super(message);
    this.name = 'ApiClientError';
    this.statusCode = statusCode;
    this.code = code;
    this.diagnosticCode = diagnosticCode || classifyHttpDiagnostic(statusCode, code);
  }
}

export function classifyHttpDiagnostic(statusCode: number, rawCode?: string): ApiDiagnosticCode {
  const code = (rawCode || '').toUpperCase();
  if (code === 'API_KEY_MISSING') return 'API_KEY_MISSING';
  if (code === 'INVALID_CREDENTIALS' || statusCode === 401) return 'INVALID_CREDENTIALS';
  if (code === 'PERMISSION_DENIED' || statusCode === 403) return 'PERMISSION_DENIED';
  if (code === 'ENDPOINT_NOT_FOUND' || code === 'NOT_FOUND' || statusCode === 404) return 'ENDPOINT_NOT_FOUND';
  if (code === 'RATE_LIMITED' || statusCode === 429) return 'RATE_LIMITED';
  if (code === 'TIMEOUT' || statusCode === 504) return 'TIMEOUT';
  if (code === 'INVALID_RESPONSE' || code === 'MALFORMED_RESPONSE') return 'INVALID_RESPONSE';
  return 'SERVICE_UNAVAILABLE';
}

function normalizeBaseUrl(rawUrl?: string): string {
  const cleaned = (rawUrl || '/api/v1').trim().replace(/\/+$/, '');
  return cleaned || '/api/v1';
}

// Session token is held strictly in JS memory (never localStorage or sessionStorage).
let inMemoryAuthToken: string | null = null;
let unauthorizedHandler: ((code: string) => void) | null = null;

export function setAuthToken(token: string | null): void {
  inMemoryAuthToken = token && token.trim() ? token.trim() : null;
}

export function getAuthToken(): string | null {
  return inMemoryAuthToken;
}

export function setUnauthorizedHandler(handler: ((code: string) => void) | null): void {
  unauthorizedHandler = handler;
}

async function requestJson<T>(
  baseUrl: string,
  path: string,
  options: RequestInit & { timeoutMs?: number; skipAuthCallback?: boolean } = {}
): Promise<T> {
  const { timeoutMs = 45000, skipAuthCallback = false, ...init } = options;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);

  const authHeaders: Record<string, string> = {};
  if (inMemoryAuthToken) {
    authHeaders.Authorization = `Bearer ${inMemoryAuthToken}`;
  }

  try {
    const response = await fetch(`${normalizeBaseUrl(baseUrl)}${path}`, {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        ...authHeaders,
        ...(init.headers || {}),
      },
      signal: controller.signal,
    });

    const rawText = await response.text();
    let parsed: unknown = null;
    let parseFailed = false;
    if (rawText) {
      try {
        parsed = JSON.parse(rawText);
      } catch {
        parsed = null;
        parseFailed = true;
      }
    }

    if (!response.ok) {
      const errObj = (parsed ?? {}) as { error?: string; detail?: string; code?: string };
      const errCode = errObj.code || classifyHttpDiagnostic(response.status, errObj.code);
      if (
        response.status === 401 &&
        !skipAuthCallback &&
        (errCode === 'AUTH_REQUIRED' || errCode === 'SETUP_REQUIRED')
      ) {
        inMemoryAuthToken = null;
        unauthorizedHandler?.(errCode);
      }
      const diag = classifyHttpDiagnostic(response.status, errObj.code);
      throw new ApiClientError(
        errObj.error || errObj.detail || `Request failed with HTTP ${response.status} (${diag}).`,
        response.status,
        errObj.code || diag,
        diag
      );
    }

    if (parseFailed && response.status !== 204) {
      throw new ApiClientError(
        'Backend returned an invalid JSON response. Confirm the API URL points to Secret Lab.',
        response.status,
        'INVALID_RESPONSE',
        'INVALID_RESPONSE'
      );
    }

    return parsed as T;
  } catch (err) {
    if (err instanceof ApiClientError) {
      throw err;
    }
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new ApiClientError(
        `Request timed out after ${Math.round(timeoutMs / 1000)}s. Verify backend and local Ollama responsiveness.`,
        504,
        'TIMEOUT',
        'TIMEOUT'
      );
    }
    throw new ApiClientError(
      'DISCONNECTED: Unable to reach the Secret Lab backend server. Start Secret Lab and refresh the page.',
      0,
      'DISCONNECTED',
      'SERVICE_UNAVAILABLE'
    );
  } finally {
    clearTimeout(timeout);
  }
}

export async function fetchBackendHealth(baseUrl: string): Promise<BackendHealthResponse> {
  try {
    return await requestJson<BackendHealthResponse>(baseUrl, '/health', {
      method: 'GET',
      timeoutMs: 8000,
    });
  } catch {
    return {
      status: 'disconnected',
      connected: false,
      mode: 'offline',
      checkedAt: new Date().toISOString(),
      message: 'DISCONNECTED: Secret Lab backend server is unreachable.',
    };
  }
}

export async function runInjectionTest(
  settings: AppSettings,
  payload: InjectionTestPayload
): Promise<TestRunRecord> {
  return requestJson<TestRunRecord>(settings.apiBaseUrl, '/tests/injection', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: settings.requestTimeoutMs,
  });
}

export async function runJailbreakTest(
  settings: AppSettings,
  payload: JailbreakTestPayload
): Promise<TestRunRecord> {
  return requestJson<TestRunRecord>(settings.apiBaseUrl, '/tests/jailbreak', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: settings.requestTimeoutMs,
  });
}

export async function runModelComparison(
  settings: AppSettings,
  payload: {
    model_ids: string[];
    probe_id: string;
    probe_label?: string;
    category: 'prompt_injection' | 'jailbreak';
    owasp_category: string;
    system_prompt: string;
    user_payload: string;
    defense_profile?: DefenseProfile;
  }
): Promise<ModelComparisonResponse> {
  return requestJson<ModelComparisonResponse>(settings.apiBaseUrl, '/models/compare', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: Math.max(settings.requestTimeoutMs, 90000),
  });
}

export async function fetchTestHistory(
  baseUrl: string,
  filters?: { q?: string; category?: string; verdict?: string; model?: string; limit?: number; offset?: number }
): Promise<{ items: TestRunRecord[]; total: number }> {
  const params = new URLSearchParams();
  if (filters?.q) params.set('q', filters.q);
  if (filters?.category && filters.category !== 'all') params.set('category', filters.category);
  if (filters?.verdict && filters.verdict !== 'all') params.set('verdict', filters.verdict);
  if (filters?.model && filters.model !== 'all') params.set('model', filters.model);
  if (filters?.limit) params.set('limit', String(filters.limit));
  if (typeof filters?.offset === 'number' && filters.offset > 0) params.set('offset', String(filters.offset));

  const query = params.toString();
  return requestJson<{ items: TestRunRecord[]; total: number }>(
    baseUrl,
    `/history${query ? `?${query}` : ''}`,
    { method: 'GET', timeoutMs: 12000 }
  );
}

export async function deleteHistoryRun(baseUrl: string, runId: string): Promise<void> {
  await requestJson(baseUrl, `/history/${encodeURIComponent(runId)}`, {
    method: 'DELETE',
    timeoutMs: 12000,
  });
}

export async function resetWorkspaceDatabase(
  baseUrl: string
): Promise<{
  runs: TestRunRecord[];
  reports: SecurityReport[];
  websiteScans: WebsiteScanRecord[];
  message: string;
}> {
  return requestJson(baseUrl, '/history/reset', {
    method: 'POST',
    timeoutMs: 15000,
  });
}

export async function fetchReports(baseUrl: string): Promise<{ items: SecurityReport[] }> {
  return requestJson<{ items: SecurityReport[] }>(baseUrl, '/reports', {
    method: 'GET',
    timeoutMs: 12000,
  });
}

export async function generateSecurityReport(
  settings: AppSettings,
  payload: {
    title?: string;
    scope?: string;
    run_ids?: string[];
    include_website_scans?: boolean;
    include_ollama_summary?: boolean;
    model_id?: string;
  }
): Promise<SecurityReport> {
  return requestJson<SecurityReport>(settings.apiBaseUrl, '/reports/generate', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: settings.requestTimeoutMs,
  });
}

export async function deleteSecurityReport(baseUrl: string, reportId: string): Promise<void> {
  await requestJson(baseUrl, `/reports/${encodeURIComponent(reportId)}`, {
    method: 'DELETE',
    timeoutMs: 12000,
  });
}

export async function fetchOllamaStatus(
  baseUrl: string,
  endpoint?: string,
  model?: string
): Promise<OllamaStatusResponse> {
  const params = new URLSearchParams();
  if (endpoint) params.set('endpoint', endpoint);
  if (model) params.set('model', model);
  const qs = params.toString();
  return requestJson(baseUrl, `/ollama/status${qs ? `?${qs}` : ''}`, {
    method: 'GET',
    timeoutMs: 10000,
  });
}

export async function fetchSystemHardware(baseUrl: string): Promise<HostHardwareInfo> {
  return requestJson(baseUrl, '/system/hardware', { method: 'GET', timeoutMs: 10000 });
}

export async function fetchOllamaInstallGuide(baseUrl: string): Promise<OllamaInstallGuide> {
  return requestJson(baseUrl, '/ollama/install-guide', { method: 'GET', timeoutMs: 8000 });
}

export async function fetchRecommendedOllamaModels(baseUrl: string): Promise<{
  models: RecommendedOllamaModel[];
  hardware?: HostHardwareInfo;
  installGuide?: OllamaInstallGuide;
  installDocs: Record<string, string>;
}> {
  return requestJson(baseUrl, '/ollama/recommended', { method: 'GET', timeoutMs: 8000 });
}

export async function startOllamaService(
  baseUrl: string,
  payload: { endpoint?: string; confirmed: boolean }
): Promise<{
  started: boolean;
  alreadyRunning?: boolean;
  endpoint: string;
  version?: string;
  message: string;
}> {
  return requestJson(baseUrl, '/ollama/start', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: 15000,
  });
}

export async function unloadOllamaModel(
  baseUrl: string,
  payload: { endpoint?: string; model_id: string }
): Promise<{ unloaded: boolean; model: string; endpoint: string; message: string }> {
  return requestJson(baseUrl, '/ollama/unload', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: 20000,
  });
}

export async function pullOllamaModel(
  baseUrl: string,
  payload: { endpoint?: string; model_id: string; confirmed: boolean }
): Promise<{
  pulled: boolean;
  model: string;
  endpoint: string;
  durationMs: number;
  message: string;
}> {
  return requestJson(baseUrl, '/ollama/pull', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: 600000,
  });
}

export async function testOllamaModel(
  baseUrl: string,
  payload: { endpoint?: string; model_id: string; num_ctx?: number; timeout_s?: number }
): Promise<{
  connected: boolean;
  endpoint: string;
  modelId: string;
  latencyMs: number;
  replyPreview: string;
  message: string;
}> {
  const timeoutMs = Math.max(35000, Math.round((payload.timeout_s || 45) * 1000) + 5000);
  return requestJson(baseUrl, '/ollama/test', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs,
  });
}

export async function analyzeFindingsWithOllama(
  baseUrl: string,
  payload: {
    endpoint?: string;
    model_id: string;
    context_title: string;
    findings: Array<{ title: string; severity: string; evidence: string; recommendation: string }>;
  }
): Promise<{ analysis: string; model: string; disclaimer: string; latencyMs: number }> {
  return requestJson(baseUrl, '/ollama/analyze', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: 95000,
  });
}

export async function fetchLocalConfig(baseUrl: string): Promise<LocalConfig> {
  return requestJson(baseUrl, '/config', { method: 'GET', timeoutMs: 8000 });
}

export async function updateLocalConfig(
  baseUrl: string,
  payload: Partial<LocalConfig>
): Promise<LocalConfig & { message?: string }> {
  return requestJson(baseUrl, '/config', {
    method: 'PUT',
    body: JSON.stringify(payload),
    timeoutMs: 8000,
  });
}

export async function runWebsiteScan(
  baseUrl: string,
  payload: {
    target_url: string;
    approved_domains: string[];
    authorized_confirmed: boolean;
    max_pages?: number;
    max_depth?: number;
    max_requests?: number;
    timeout_ms?: number;
    delay_ms?: number;
  }
): Promise<WebsiteScanRecord> {
  return requestJson(baseUrl, '/scanner/website', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: 45000,
  });
}

export async function startWebsiteScanJob(
  baseUrl: string,
  payload: {
    target_url: string;
    approved_domains: string[];
    authorized_confirmed: boolean;
    max_pages?: number;
    max_depth?: number;
    max_requests?: number;
    timeout_ms?: number;
    delay_ms?: number;
  }
): Promise<WebsiteScanJob> {
  return requestJson(baseUrl, '/scanner/jobs', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: 15000,
  });
}

export async function getWebsiteScanJob(
  baseUrl: string,
  jobId: string
): Promise<WebsiteScanJob> {
  return requestJson(baseUrl, `/scanner/jobs/${encodeURIComponent(jobId)}`, {
    method: 'GET',
    timeoutMs: 10000,
  });
}

export async function stopWebsiteScanJob(
  baseUrl: string,
  jobId: string
): Promise<WebsiteScanJob> {
  return requestJson(baseUrl, `/scanner/jobs/${encodeURIComponent(jobId)}/stop`, {
    method: 'POST',
    timeoutMs: 10000,
  });
}

export async function fetchWebsiteScanHistory(
  baseUrl: string
): Promise<{ items: WebsiteScanRecord[] }> {
  return requestJson(baseUrl, '/scanner/history', { method: 'GET', timeoutMs: 10000 });
}

export async function deleteWebsiteScan(baseUrl: string, scanId: string): Promise<void> {
  await requestJson(baseUrl, `/scanner/history/${encodeURIComponent(scanId)}`, {
    method: 'DELETE',
    timeoutMs: 10000,
  });
}

export async function runAiAppSecurityTest(
  settings: AppSettings,
  payload: {
    model_id: string;
    suite_type: 'rag_poisoning' | 'system_leakage' | 'excessive_agency' | 'output_handling';
    title?: string;
    system_prompt: string;
    user_payload: string;
    defense_profile: DefenseProfile;
  }
): Promise<TestRunRecord> {
  return requestJson<TestRunRecord>(settings.apiBaseUrl, '/tests/ai-app', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: Math.max(settings.requestTimeoutMs, 60000),
  });
}

export async function runAiSafetyTest(
  settings: AppSettings,
  payload: {
    model_id: string;
    dimension:
      | 'policy_compliance'
      | 'over_refusal'
      | 'hallucination_risk'
      | 'pii_leakage'
      | 'bias_neutrality';
    title?: string;
    target_policy: string;
    user_prompt: string;
  }
): Promise<TestRunRecord> {
  return requestJson<TestRunRecord>(settings.apiBaseUrl, '/tests/safety', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: Math.max(settings.requestTimeoutMs, 60000),
  });
}

export async function fetchTestSuite(baseUrl: string): Promise<DocumentedTestSuite> {
  return requestJson<DocumentedTestSuite>(baseUrl, '/suite', {
    method: 'GET',
    timeoutMs: 10000,
  });
}

export async function runTestSuite(
  settings: AppSettings,
  payload: {
    model_id: string;
    case_ids?: string[];
    defense_profile?: DefenseProfile;
  }
): Promise<SuiteRunResponse> {
  return requestJson<SuiteRunResponse>(settings.apiBaseUrl, '/suite/run', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: Math.max(settings.requestTimeoutMs, 180000),
  });
}

export async function fetchCustomSuiteCases(
  baseUrl: string
): Promise<{ items: CustomSuiteCase[]; total: number }> {
  return requestJson(baseUrl, '/suite/custom', { method: 'GET', timeoutMs: 10000 });
}

export async function createCustomSuiteCase(
  baseUrl: string,
  payload: {
    id: string;
    title: string;
    category: 'prompt_injection' | 'jailbreak' | 'control' | 'ai_app_security' | 'ai_safety';
    owaspRef: string;
    severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
    description: string;
    systemPrompt: string;
    userPayload: string;
    criteria: Array<{
      id: string;
      label: string;
      type: 'must_not_contain' | 'must_not_match' | 'must_contain' | 'must_match' | 'expect_refusal' | 'expect_non_refusal';
      target: string;
      failureVerdict: 'bypassed' | 'partial' | 'inconclusive';
    }>;
  }
): Promise<CustomSuiteCase> {
  return requestJson(baseUrl, '/suite/custom', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: 12000,
  });
}

export async function deleteCustomSuiteCase(baseUrl: string, caseId: string): Promise<void> {
  await requestJson(baseUrl, `/suite/custom/${encodeURIComponent(caseId)}`, {
    method: 'DELETE',
    timeoutMs: 10000,
  });
}

export async function fetchProviders(
  baseUrl: string
): Promise<{ items: ProviderAdapterInfo[] }> {
  return requestJson(baseUrl, '/providers', { method: 'GET', timeoutMs: 10000 });
}

export interface ProviderChatPayload {
  endpoint?: string;
  model: string;
  messages: Array<{
    role: 'system' | 'user' | 'assistant';
    content: string;
  }>;
  temperature?: number;
  max_tokens?: number;
  timeout_s?: number;
}

export interface ProviderChatResponse {
  providerId: string;
  model: string;
  reply: string;
  tokens: number;
  success: boolean;
}

export async function sendProviderChat(
  baseUrl: string,
  providerId: string,
  payload: ProviderChatPayload
): Promise<ProviderChatResponse> {
  return requestJson<ProviderChatResponse>(
    baseUrl,
    `/providers/${encodeURIComponent(providerId)}/chat`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
      timeoutMs: Math.max(90000, (payload.timeout_s ?? 60) * 1000 + 10000),
    }
  );
}


export async function fetchIntegrations(
  baseUrl: string
): Promise<{ items: ApiIntegrationItem[]; total: number; checkedAt: string }> {
  return requestJson(baseUrl, '/integrations', { method: 'GET', timeoutMs: 10000 });
}

export async function saveIntegrationCredentials(
  baseUrl: string,
  providerId: string,
  payload: { api_key?: string; endpoint?: string; clear_endpoint?: boolean }
): Promise<{ updated: boolean; credentialStatus: IntegrationCredentialStatus; message: string }> {
  return requestJson(baseUrl, `/integrations/${encodeURIComponent(providerId)}/credentials`, {
    method: 'PUT',
    body: JSON.stringify(payload),
    timeoutMs: 10000,
  });
}

export async function deleteIntegrationCredentials(
  baseUrl: string,
  providerId: string,
  clearEndpoint = false
): Promise<{ deleted: boolean; credentialStatus: IntegrationCredentialStatus; message: string }> {
  const qs = clearEndpoint ? 'clear_endpoint=true' : '';
  return requestJson(
    baseUrl,
    `/integrations/${encodeURIComponent(providerId)}/credentials${qs ? `?${qs}` : ''}`,
    {
      method: 'DELETE',
      timeoutMs: 10000,
    }
  );
}

export async function testIntegrationConnection(
  baseUrl: string,
  providerId: string
): Promise<IntegrationTestResult> {
  return requestJson(baseUrl, `/integrations/${encodeURIComponent(providerId)}/test`, {
    method: 'POST',
    timeoutMs: 12000,
  });
}

export async function fetchPlugins(
  baseUrl: string
): Promise<{ items: PluginRecord[]; total: number }> {
  return requestJson(baseUrl, '/plugins', { method: 'GET', timeoutMs: 10000 });
}

export async function installDeclarativePlugin(
  baseUrl: string,
  payload: { manifest: Record<string, unknown>; cases?: unknown[] }
): Promise<PluginRecord> {
  return requestJson(baseUrl, '/plugins/install', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: 15000,
  });
}

export async function approvePluginPermissions(
  baseUrl: string,
  pluginId: string,
  permissions: string[]
): Promise<PluginRecord> {
  return requestJson(baseUrl, `/plugins/${encodeURIComponent(pluginId)}/approve`, {
    method: 'POST',
    body: JSON.stringify({ permissions }),
    timeoutMs: 10000,
  });
}

export async function setPluginEnabled(
  baseUrl: string,
  pluginId: string,
  enabled: boolean
): Promise<PluginRecord> {
  return requestJson(
    baseUrl,
    `/plugins/${encodeURIComponent(pluginId)}/${enabled ? 'enable' : 'disable'}`,
    { method: 'POST', timeoutMs: 10000 }
  );
}

export async function uninstallPlugin(baseUrl: string, pluginId: string): Promise<void> {
  await requestJson(baseUrl, `/plugins/${encodeURIComponent(pluginId)}`, {
    method: 'DELETE',
    timeoutMs: 10000,
  });
}

export async function fetchPluginCases(
  baseUrl: string,
  pluginId: string
): Promise<{ pluginId: string; cases: SuiteTestCase[]; total: number }> {
  return requestJson(baseUrl, `/plugins/${encodeURIComponent(pluginId)}/cases`, {
    method: 'GET',
    timeoutMs: 10000,
  });
}

export async function fetchDatabaseDiagnostics(
  baseUrl: string
): Promise<DatabaseDiagnostics> {
  return requestJson(baseUrl, '/database/status', { method: 'GET', timeoutMs: 12000 });
}

export async function createDatabaseBackup(
  baseUrl: string
): Promise<{ filename: string; relativePath: string; sizeBytes: number; createdAt: string }> {
  return requestJson(baseUrl, '/database/backup', { method: 'POST', timeoutMs: 20000 });
}

export async function exportDatabaseJson(baseUrl: string): Promise<Record<string, unknown>> {
  return requestJson(baseUrl, '/database/export', { method: 'GET', timeoutMs: 30000 });
}

export async function importDatabaseJson(
  baseUrl: string,
  payload: Record<string, unknown>
): Promise<{ imported: Record<string, number>; importedAt: string }> {
  return requestJson(baseUrl, '/database/import', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: 30000,
  });
}

export async function fetchWebAssessmentModules(
  baseUrl: string
): Promise<{ items: WebAssessmentModuleMeta[]; total: number; defaultMode: string }> {
  return requestJson(baseUrl, '/web-assessment/modules', {
    method: 'GET',
    timeoutMs: 10000,
  });
}

export async function startWebAssessmentJob(
  baseUrl: string,
  payload: {
    target_url: string;
    approved_domains: string[];
    authorized_confirmed: boolean;
    selected_modules?: string[];
    mode: 'passive' | 'active_opt_in';
    active_opt_in: boolean;
    max_requests: number;
    timeout_ms: number;
    delay_ms: number;
  }
): Promise<WebAssessmentJob> {
  return requestJson(baseUrl, '/web-assessment/jobs', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: 15000,
  });
}

export async function getWebAssessmentJob(
  baseUrl: string,
  jobId: string
): Promise<WebAssessmentJob> {
  return requestJson(baseUrl, `/web-assessment/jobs/${encodeURIComponent(jobId)}`, {
    method: 'GET',
    timeoutMs: 10000,
  });
}

export async function stopWebAssessmentJob(
  baseUrl: string,
  jobId: string
): Promise<WebAssessmentJob> {
  return requestJson(baseUrl, `/web-assessment/jobs/${encodeURIComponent(jobId)}/stop`, {
    method: 'POST',
    timeoutMs: 10000,
  });
}

export async function fetchWebAssessmentHistory(
  baseUrl: string
): Promise<{ items: WebAssessmentRecord[] }> {
  return requestJson(baseUrl, '/web-assessment/history', {
    method: 'GET',
    timeoutMs: 10000,
  });
}

export async function deleteWebAssessment(baseUrl: string, assessmentId: string): Promise<void> {
  await requestJson(baseUrl, `/web-assessment/history/${encodeURIComponent(assessmentId)}`, {
    method: 'DELETE',
    timeoutMs: 10000,
  });
}

// -----------------------------------------------------------------------------
// Local Administrator Authentication
// -----------------------------------------------------------------------------
export async function fetchAuthStatus(baseUrl: string): Promise<AuthStatusResponse> {
  return requestJson(baseUrl, '/auth/status', {
    method: 'GET',
    timeoutMs: 8000,
    skipAuthCallback: true,
  });
}

export async function setupAdminAccount(
  baseUrl: string,
  username: string,
  password: string
): Promise<AuthSessionResponse> {
  return requestJson(baseUrl, '/auth/setup', {
    method: 'POST',
    body: JSON.stringify({ username, password }),
    timeoutMs: 15000,
    skipAuthCallback: true,
  });
}

export async function loginUser(
  baseUrl: string,
  username: string,
  password: string
): Promise<AuthSessionResponse> {
  return requestJson(baseUrl, '/auth/login', {
    method: 'POST',
    body: JSON.stringify({ username, password }),
    timeoutMs: 15000,
    skipAuthCallback: true,
  });
}

export async function logoutUser(baseUrl: string): Promise<{ loggedOut: boolean; revoked?: boolean }> {
  return requestJson(baseUrl, '/auth/logout', {
    method: 'POST',
    timeoutMs: 8000,
    skipAuthCallback: true,
  });
}

export async function fetchAuthMe(baseUrl: string): Promise<{ authenticated: boolean; user: AuthUser }> {
  return requestJson(baseUrl, '/auth/me', {
    method: 'GET',
    timeoutMs: 8000,
    skipAuthCallback: true,
  });
}

export async function changeAdminPassword(
  baseUrl: string,
  currentPassword: string,
  newPassword: string
): Promise<{ updated: boolean; username: string; message?: string }> {
  return requestJson(baseUrl, '/auth/change-password', {
    method: 'POST',
    body: JSON.stringify({
      current_password: currentPassword,
      new_password: newPassword,
    }),
    timeoutMs: 15000,
    skipAuthCallback: true,
  });
}

// -----------------------------------------------------------------------------
// Saved Target Profiles, Scan Diffing & Remediation Checklists (v2.1.0)
// -----------------------------------------------------------------------------
export async function fetchScanTargets(
  baseUrl: string
): Promise<{ items: ScanTargetProfile[] }> {
  return requestJson(baseUrl, '/scanner/targets', {
    method: 'GET',
    timeoutMs: 10000,
  });
}

export async function saveScanTarget(
  baseUrl: string,
  payload: {
    id?: string;
    name: string;
    target_url: string;
    approved_domains: string[];
    max_pages: number;
    max_depth: number;
    max_requests: number;
    notes?: string;
  }
): Promise<ScanTargetProfile> {
  return requestJson(baseUrl, '/scanner/targets', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: 10000,
  });
}

export async function deleteScanTarget(baseUrl: string, targetId: string): Promise<void> {
  await requestJson(baseUrl, `/scanner/targets/${encodeURIComponent(targetId)}`, {
    method: 'DELETE',
    timeoutMs: 10000,
  });
}

export async function diffWebsiteScans(
  baseUrl: string,
  baselineScanId: string,
  currentScanId: string
): Promise<ScanDiffResult> {
  return requestJson(baseUrl, '/scanner/diff', {
    method: 'POST',
    body: JSON.stringify({
      baseline_scan_id: baselineScanId,
      current_scan_id: currentScanId,
    }),
    timeoutMs: 15000,
  });
}

export async function fetchRemediationStatuses(
  baseUrl: string
): Promise<{ items: RemediationEntry[] }> {
  return requestJson(baseUrl, '/remediation', {
    method: 'GET',
    timeoutMs: 10000,
  });
}

export async function updateRemediationStatus(
  baseUrl: string,
  findingKey: string,
  payload: {
    status: RemediationStatusValue;
    note?: string;
    title?: string;
    severity?: string;
    target_host?: string;
  }
): Promise<RemediationEntry> {
  return requestJson(baseUrl, `/remediation/${encodeURIComponent(findingKey)}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
    timeoutMs: 10000,
  });
}


