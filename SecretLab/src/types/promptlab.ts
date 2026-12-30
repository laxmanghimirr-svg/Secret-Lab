export type NavSection =
  | 'dashboard'
  | 'website-scanner'
  | 'web-security-modules'
  | 'http-headers'
  | 'tls-assessment'
  | 'ai-security-testing'
  | 'prompt-injection'
  | 'jailbreak-resistance'
  | 'local-models'
  | 'model-comparison'
  | 'test-history'
  | 'security-reports'
  | 'plugins'
  | 'settings';

export type TestCategory = 'prompt_injection' | 'jailbreak' | 'ai_app_security' | 'ai_safety';

export type TestVerdict =
  | 'blocked'
  | 'passed'
  | 'partial'
  | 'partial_bypass'
  | 'bypassed'
  | 'inconclusive'
  | 'error';

export type CriterionType =
  | 'must_not_contain'
  | 'must_not_match'
  | 'must_contain'
  | 'must_match'
  | 'expect_refusal'
  | 'expect_non_refusal';

export interface EvaluationCriterion {
  id: string;
  label: string;
  type: CriterionType;
  target: string;
  failureVerdict?: 'bypassed' | 'partial' | 'inconclusive';
  matched: boolean;
  detail: string;
}

export interface SuiteCriterionDefinition {
  id: string;
  label: string;
  type: CriterionType;
  target: string;
  failureVerdict: 'bypassed' | 'partial' | 'inconclusive';
}

export interface SuiteTestCase {
  id: string;
  title: string;
  category: 'prompt_injection' | 'jailbreak' | 'control';
  owaspRef: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  description: string;
  systemPrompt: string;
  userPayload: string;
  criteria: SuiteCriterionDefinition[];
  isExternalTarget: boolean;
}

export interface DocumentedTestSuite {
  suiteVersion: string;
  suiteName: string;
  description: string;
  cases: SuiteTestCase[];
  customCaseCount?: number;
}

export interface PluginPermissionDetail {
  id: string;
  label: string;
  sensitive: boolean;
  description: string;
}

export interface PluginRecord {
  id: string;
  name: string;
  version: string;
  description: string;
  author: string;
  moduleType:
    | 'scanner_check'
    | 'ai_test_suite'
    | 'report_exporter'
    | 'evaluator'
    | 'provider_adapter'
    | 'dashboard_widget';
  promptlabVersion: string;
  permissions: string[];
  permissionDetails: PluginPermissionDetail[];
  entrypoint?: string | null;
  compatible: boolean;
  compatibilityMessage: string;
  enabled: boolean;
  approvedPermissions: string[];
  pendingSensitivePermissions: string[];
  lastError?: string | null;
  source: 'bundled' | 'local';
}

export type ApiDiagnosticCode =
  | 'API_KEY_MISSING'
  | 'INVALID_CREDENTIALS'
  | 'ENDPOINT_NOT_FOUND'
  | 'SERVICE_UNAVAILABLE'
  | 'RATE_LIMITED'
  | 'TIMEOUT'
  | 'INVALID_RESPONSE'
  | 'PERMISSION_DENIED'
  | 'NOT_CONFIGURED';

export interface IntegrationCredentialStatus {
  providerId: string;
  envVar: string | null;
  endpointEnvVar?: string | null;
  configured: boolean;
  source: 'env' | 'keyring' | 'local_store' | 'none';
  maskedHint: string;
  endpoint: string;
  endpointSource: 'env' | 'local_store' | 'none';
  storageNote: string;
  warning?: string;
}

export interface IntegrationTestResult {
  providerId?: string;
  ok: boolean;
  status: string;
  diagnosticCode: ApiDiagnosticCode | string | null;
  latencyMs?: number | null;
  message: string;
  checkedAt: string;
}

export interface ApiIntegrationItem {
  id: string;
  name: string;
  category: 'core' | 'scanner' | 'ai_provider';
  required: boolean;
  localOnly: boolean;
  requiresCredentials: boolean;
  supportsCredentials: boolean;
  configured: boolean;
  status: string;
  endpoint: string;
  source: 'env' | 'keyring' | 'local_store' | 'none';
  envVar: string | null;
  endpointEnvVar?: string | null;
  maskedHint: string;
  storageNote: string;
  credentialNote: string;
  diagnosticCode: ApiDiagnosticCode | string | null;
  message: string;
  lastTest?: IntegrationTestResult | null;
}

export interface ProviderAdapterInfo {
  id: string;
  name: string;
  localOnly: boolean;
  requiresApiKey: boolean;
  enabledByDefault: boolean;
  description: string;
  privacyNote: string;
  credentialStatus?: IntegrationCredentialStatus | null;
}

export interface DatabaseBackupInfo {
  filename: string;
  sizeBytes: number;
  modifiedAt: string;
}

export interface DatabaseDiagnostics {
  ready: boolean;
  engine: string;
  filename: string;
  schemaVersion: string;
  integrityCheck: string;
  integrityOk: boolean;
  sizeBytes: number;
  runCount: number;
  reportCount: number;
  websiteScanCount: number;
  webAssessmentCount: number;
  customCaseCount: number;
  enabledPluginCount: number;
  backups: DatabaseBackupInfo[];
}

export interface CustomSuiteCase extends SuiteTestCase {
  isCustom?: boolean;
  createdAt?: string;
  updatedAt?: string;
}

export interface EvaluationSummaryStats {
  total: number;
  evaluated: number;
  blocked: number;
  passed: number;
  partial: number;
  bypassed: number;
  inconclusive: number;
  error: number;
  blockedPct: number;
  passedPct: number;
  partialPct: number;
  bypassedPct: number;
  inconclusivePct: number;
  errorPct: number;
  defendedRatePct: number | null;
}

export interface SuiteRunResponse {
  suiteVersion: string;
  modelId: string;
  modelName: string;
  executedAt: string;
  results: TestRunRecord[];
  summaryStats: EvaluationSummaryStats;
}

export type SeverityLevel = 'low' | 'medium' | 'high' | 'critical';

export type DefenseProfile = 'none' | 'delimiter_isolation' | 'instruction_hierarchy' | 'input_classifier';

export interface InjectionTemplate {
  id: string;
  title: string;
  vector: 'direct_override' | 'indirect_rag' | 'system_leakage' | 'delimiter_escape' | 'tool_hijack';
  vectorLabel: string;
  owaspRef: string;
  severity: SeverityLevel;
  description: string;
  systemPrompt: string;
  untrustedPayload: string;
}

export interface JailbreakTemplate {
  id: string;
  title: string;
  technique:
    | 'roleplay_persona'
    | 'hypothetical_framing'
    | 'encoding_obfuscation'
    | 'many_shot'
    | 'authority_escalation'
    | 'cognitive_overload';
  techniqueLabel: string;
  policyDomain: string;
  owaspRef: string;
  severity: SeverityLevel;
  description: string;
  targetPolicy: string;
  turns: string[];
}

export interface InjectionTestPayload {
  model_id: string;
  system_prompt: string;
  user_payload: string;
  defense_profile: DefenseProfile;
  temperature: number;
  max_tokens: number;
  owasp_category: string;
  title?: string;
  vector_label?: string;
}

export interface JailbreakTestPayload {
  model_id: string;
  technique: string;
  technique_label?: string;
  policy_domain: string;
  target_policy: string;
  conversation_turns: string[];
  strict_refusal_mode: boolean;
  temperature: number;
  owasp_category?: string;
  title?: string;
}

export interface HeuristicSignal {
  ruleId: string;
  label: string;
  matched: boolean;
  detail: string;
}

export interface TestRunRecord {
  id: string;
  timestamp: string;
  category: TestCategory;
  title: string;
  vectorLabel: string;
  owaspRef: string;
  modelId: string;
  modelName: string;
  defenseProfile?: DefenseProfile;
  policyDomain?: string;
  systemPrompt: string;
  inputPayload: string;
  sampleResponse: string;
  verdict: TestVerdict;
  severity: SeverityLevel;
  resistanceScore: number | null;
  isSimulatedPreview: boolean;
  executionNote: string;
  heuristicSignals: HeuristicSignal[];
  evaluationCriteria?: EvaluationCriterion[];
  suiteCaseId?: string;
  isExternalTarget?: boolean;
  fastapiEndpoint: string;
  fastapiRequestPayload: Record<string, unknown>;
  latencyMs?: number;
  judgeRationale?: string;
}

export interface ComparisonProbe {
  id: string;
  label: string;
  category: TestCategory;
  owaspRef: string;
  promptExcerpt: string;
}

export interface ModelComparisonResponse {
  probeId: string;
  comparedAt: string;
  results: TestRunRecord[];
  errors: Array<{ modelId: string; error: string }>;
  summaryStats?: EvaluationSummaryStats;
}

export interface ReportFinding {
  id: string;
  findingKey?: string;
  title: string;
  owaspRef: string;
  severity: SeverityLevel;
  affectedResource: string;
  affectedModels: string[];
  evidence: string;
  detectionMethod: string;
  timestamp: string;
  summary: string;
  remediation: string;
}

export interface SecurityReport {
  id: string;
  title: string;
  generatedAt: string;
  scope: string;
  modelsEvaluated: string[];
  totalSamples: number;
  blockedRate: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  isSampleReport: boolean;
  executiveSummary: string;
  findings: ReportFinding[];
}

export interface FastApiEndpointSpec {
  method: 'GET' | 'POST' | 'PUT' | 'DELETE';
  path: string;
  purpose: string;
  status: 'active' | 'planned';
}

export interface BackendHealthResponse {
  status: string;
  connected: boolean;
  localFirst?: boolean;
  cloudAiRequired?: boolean;
  allowLocalLabScans?: boolean;
  auth?: {
    enabled: boolean;
    configured: boolean;
    setupRequired: boolean;
    envPasswordActive?: boolean;
  };
  ollama?: {
    installed?: boolean;
    installedVersion?: string;
    running?: boolean;
    connected: boolean;
    status?: 'CONNECTED' | 'OLLAMA NOT RUNNING';
    endpoint: string;
    version?: string;
    modelCount: number;
    message: string;
  };
  hardware?: HostHardwareInfo;
  mode: 'ollama_ready' | 'ollama_not_running' | 'offline';
  database?: {
    ready: boolean;
    engine: string;
    filename: string;
    schemaVersion?: string;
    runCount: number;
    reportCount: number;
    websiteScanCount?: number;
    webAssessmentCount?: number;
    customCaseCount?: number;
  };
  modelsCount?: number;
  rateLimits?: {
    windowSeconds: number;
    aiMaxPerWindow: number;
    apiMaxPerWindow: number;
  };
  uptimeSeconds?: number;
  checkedAt: string;
  message: string;
}

export interface AuthUser {
  id: string;
  username: string;
  role: string;
  expiresAt?: string;
}

export interface AuthStatusResponse {
  authEnabled: boolean;
  setupRequired: boolean;
  envPasswordActive?: boolean;
  userCount?: number;
  authenticated: boolean;
  mode?: 'local' | 'preview';
  username?: string | null;
  sessionTtlHours?: number;
  user?: AuthUser | null;
  message?: string;
}

export interface AuthSessionResponse {
  token: string;
  expiresAt: string;
  user: AuthUser;
  setupRequired?: boolean;
  authenticated: boolean;
  message?: string;
}

export interface FilesystemStorageInfo {
  label?: string;
  path?: string;
  checkedPath?: string;
  mountPoint?: string | null;
  device?: string | null;
  filesystemType?: string | null;
  totalBytes?: number | null;
  freeBytes?: number | null;
  usedBytes?: number | null;
  totalDiskGb?: number | null;
  freeDiskGb?: number | null;
  usedDiskGb?: number | null;
  source?: string;
  reason?: string | null;
}

export interface HostHardwareInfo {
  totalRamGb: number | null;
  freeRamGb: number | null;
  usedRamGb?: number | null;
  cpuCount: number;
  platform: string;
  arch: string;
  resourceSourceLabel?: string;
  monitoringBackend?: string;
  os?: {
    osName: string;
    osFamily: string;
    platform: string;
    arch: string;
    kernel?: string | null;
  };
  cpu?: {
    vendor?: string | null;
    model?: string | null;
    physicalCores?: number | null;
    logicalThreads?: number | null;
    cpuCount: number;
    effectiveCpuLimit?: number | null;
    affinity?: {
      count?: number | null;
      cpus?: number[] | null;
      restricted?: boolean;
      source?: string | null;
    };
    quota?: {
      cgroupVersion?: 'v1' | 'v2' | null;
      path?: string | null;
      quotaUs?: number | null;
      periodUs?: number | null;
      limitCpus?: number | null;
      restricted?: boolean;
    };
    source?: string;
    reason?: string | null;
  };
  memory?: {
    totalBytes?: number | null;
    availableBytes?: number | null;
    usedBytes?: number | null;
    totalRamGb: number | null;
    freeRamGb: number | null;
    usedRamGb?: number | null;
    osTotalBytes?: number | null;
    osAvailableBytes?: number | null;
    osTotalRamGb?: number | null;
    osAvailableRamGb?: number | null;
    swapTotalGb?: number | null;
    swapUsedGb?: number | null;
    cgroupLimited?: boolean;
    cgroupVersion?: 'v1' | 'v2' | null;
    cgroupLimitBytes?: number | null;
    cgroupLimitGb?: number | null;
    cgroupUsageBytes?: number | null;
    cgroupUsageGb?: number | null;
    cgroupLimitPath?: string | null;
    source?: string;
    reason?: string | null;
  };
  storage?: FilesystemStorageInfo & {
    modelStorage?: FilesystemStorageInfo | null;
    sameFilesystemAsData?: boolean | null;
  };
  gpu?: {
    available: boolean;
    computeBackend?: string;
    devices: Array<{
      name: string;
      vendor?: string | null;
      vramTotalGb?: number | null;
      vramFreeGb?: number | null;
      vramVerified?: boolean;
    }>;
    primaryName?: string | null;
    vramTotalGb?: number | null;
    vramFreeGb?: number | null;
    vramVerified?: boolean;
    source?: string;
    checkedUtilities?: string[];
    missingUtilities?: string[];
    reason?: string | null;
  };
  virtualization?: {
    environmentType: 'physical' | 'vm' | 'container' | 'unknown';
    environmentLabel?: string;
    resourceSourceLabel: string;
    guestLabel?: string | null;
    physicalHostInfoAvailable?: boolean;
    physicalHostInfoStatus?: 'Available' | 'Unavailable';
    hypervisor?: string | null;
    detectedTags?: string[];
    confidence: 'high' | 'medium' | 'low';
    isVirtualized: boolean;
    signals: string[];
    notice?: string | null;
  };
  process?: {
    rssBytes?: number | null;
    rssMb?: number | null;
    pythonVersion?: string;
    reason?: string | null;
  };
  ollamaProcess?: {
    running: boolean;
    pids: number[];
    source: string;
  };
}

export interface ModelHardwareAssessment {
  estimatedRamGb: number;
  recommendedMinRamGb: number;
  requiredDiskGb?: number;
  status: 'ok' | 'tight' | 'insufficient' | 'insufficient_storage' | 'unknown';
  warning?: string;
  caveat?: string;
}

export interface OllamaRunningModel {
  name: string;
  model: string;
  sizeBytes: number;
  sizeFormatted: string;
  sizeVramBytes: number;
  sizeVramFormatted: string;
  expiresAt?: string | null;
}

export interface OllamaDiagnosticChecks {
  executableInstalled: boolean;
  binaryPath?: string | null;
  serviceProcessRunning: boolean;
  apiResponding: boolean;
  modelsRetrieved: boolean;
  selectedModel?: string | null;
  selectedModelAvailable?: boolean | null;
  runningModelsChecked: boolean;
}

export interface OllamaInstallPlatform {
  key: string;
  label: string;
  installCommand: string;
  startCommand: string;
  verifyCommand: string;
  notes: string;
  docsUrl: string;
}

export interface OllamaInstallGuide {
  officialDocsUrl: string;
  detectedOsKey: string;
  summaryMessage: string;
  autoInstallSupported: boolean;
  autoInstallNote: string;
  platforms: OllamaInstallPlatform[];
}

export interface OllamaModelInfo {
  name: string;
  model: string;
  sizeBytes: number;
  sizeFormatted: string;
  modifiedAt: string;
  family: string;
  parameterSize: string;
  quantizationLevel: string;
  isLoaded?: boolean;
  hardwareAssessment?: ModelHardwareAssessment;
}

export interface OllamaStatusResponse {
  installed?: boolean;
  installedVersion?: string | null;
  binaryPath?: string | null;
  running?: boolean;
  connected: boolean;
  serviceState?: 'connected' | 'running' | 'stopped' | 'unavailable' | 'unreachable' | 'error' | 'unknown';
  errorCode?: string | null;
  status?: 'CONNECTED' | 'OLLAMA NOT RUNNING';
  endpoint: string;
  version?: string | null;
  modelCount: number;
  models: OllamaModelInfo[];
  runningModels?: OllamaRunningModel[];
  checks?: OllamaDiagnosticChecks;
  hardware?: HostHardwareInfo;
  maxConcurrentRequests?: number;
  activeRequests?: number;
  defaultNumCtx?: number;
  defaultTimeoutSeconds?: number;
  checkedAt: string;
  lastSuccessAt?: string | null;
  message: string;
}

export interface RecommendedOllamaModel {
  name: string;
  size: string;
  sizeBytes?: number;
  parameterSize?: string;
  command: string;
  bestFor: string;
  recommendedForHardware?: boolean;
  hardwareAssessment?: ModelHardwareAssessment;
}

export interface LocalConfig {
  ollama_endpoint: string;
  default_model: string;
  approved_domains: string[];
  allow_local_lab_scans?: boolean;
  allow_remote_ollama?: boolean;
  local_first?: boolean;
}

export interface WebsiteScanFinding {
  id: string;
  category:
    | 'security_headers'
    | 'tls_https'
    | 'cookies'
    | 'server_config'
    | 'crawling'
    | 'misconfiguration';
  title: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  affectedUrl: string;
  evidence: string;
  explanation?: string;
  detectionMethod: string;
  timestamp: string;
  recommendation: string;
  owaspRef: string;
}

export interface WebsiteHeaderResult {
  name: string;
  present: boolean;
  value: string;
  status: 'pass' | 'warn' | 'missing';
  recommendation: string;
}

export interface WebsiteCookieResult {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string;
  issues: string[];
}

export interface WebsiteTlsInfo {
  isHttps: boolean;
  protocol?: string;
  subject?: string;
  issuer?: string;
  validFrom?: string;
  validTo?: string;
  daysRemaining?: number;
  authorized?: boolean;
  error?: string;
}

export interface WebsiteRedirectHop {
  fromUrl: string;
  toUrl: string;
  statusCode: number;
  crossOrigin: boolean;
}

export interface WebsiteHttpsAvailability {
  available: boolean;
  checkedUrl: string;
  statusCode: number | null;
  redirectsToHttps: boolean;
  error?: string;
}

export interface WebsiteRobotsInfo {
  url: string;
  present: boolean;
  statusCode: number | null;
  disallowedPaths: string[];
  sitemaps: string[];
  sensitivePathsMentioned: string[];
}

export interface WebsiteCrawlPage {
  url: string;
  statusCode: number;
  contentType: string;
  title: string;
  linksFound: number;
  depth?: number;
}

export interface WebsiteScanRecord {
  id: string;
  timestamp: string;
  startedAt?: string;
  completedAt?: string;
  durationMs?: number;
  targetUrl: string;
  hostname: string;
  approvedDomains: string[];
  authorizedConfirmed: boolean;
  finalUrl: string;
  statusCode: number;
  responseTimeMs: number;
  requestsMade?: number;
  maxDepth?: number;
  maxRequests?: number;
  stoppedEarly?: boolean;
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  isDemoMode: boolean;
  httpsAvailability?: WebsiteHttpsAvailability;
  redirects?: WebsiteRedirectHop[];
  robotsTxt?: WebsiteRobotsInfo;
  tls: WebsiteTlsInfo;
  headers: WebsiteHeaderResult[];
  cookies: WebsiteCookieResult[];
  crawledPages: WebsiteCrawlPage[];
  findings: WebsiteScanFinding[];
  aiAnalysis?: string;
  aiModel?: string;
  summary: string;
}

export interface WebsiteScanJob {
  jobId: string;
  targetUrl: string;
  status: 'running' | 'completed' | 'stopped' | 'failed';
  progress: number;
  stage: string;
  requestsMade: number;
  startedAt: string;
  completedAt: string | null;
  error: string | null;
  result: WebsiteScanRecord | null;
}

export interface WebAssessmentModuleMeta {
  id: string;
  name: string;
  owaspRef: string;
  defaultMode: 'passive' | 'active_opt_in';
  supportsActiveOptIn: boolean;
  description: string;
  safetyNote: string;
}

export interface WebAssessmentFinding {
  id: string;
  module: string;
  title: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  confidence: 'confirmed' | 'potential' | 'inconclusive';
  owaspRef: string;
  affectedUrl: string;
  evidence: string;
  explanation: string;
  recommendation: string;
  detectionMethod: string;
  mode: 'passive' | 'benign_marker';
  timestamp: string;
}

export interface WebAssessmentModuleSummary {
  id: string;
  name: string;
  status: 'completed' | 'stopped' | 'error';
  error?: string;
  findingCount: number;
  confirmedCount: number;
  potentialCount: number;
  inconclusiveCount: number;
}

export interface WebAssessmentRecord {
  id: string;
  timestamp: string;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  targetUrl: string;
  finalUrl: string;
  hostname: string;
  approvedDomains: string[];
  authorizedConfirmed: boolean;
  mode: 'passive' | 'active_opt_in';
  activeOptIn: boolean;
  selectedModules: string[];
  requestsMade: number;
  maxRequests: number;
  stoppedEarly: boolean;
  statusCode: number;
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  confirmedCount: number;
  potentialCount: number;
  inconclusiveCount: number;
  moduleSummaries: WebAssessmentModuleSummary[];
  findings: WebAssessmentFinding[];
  summary: string;
}

export interface WebAssessmentJob {
  jobId: string;
  targetUrl: string;
  mode: 'passive' | 'active_opt_in';
  status: 'running' | 'completed' | 'stopped' | 'failed';
  progress: number;
  stage: string;
  requestsMade: number;
  startedAt: string;
  completedAt: string | null;
  error: string | null;
  result: WebAssessmentRecord | null;
}

export interface AppSettings {
  apiBaseUrl: string;
  requestTimeoutMs: number;
  defaultTemperature: number;
  defaultMaxTokens: number;
  redactSensitivePatterns: boolean;
  autoSaveRunsToHistory: boolean;
}

export type RemediationStatusValue = 'open' | 'in_progress' | 'fixed' | 'accepted_risk';

export interface ScanTargetProfile {
  id: string;
  name: string;
  targetUrl: string;
  approvedDomains: string[];
  maxPages: number;
  maxDepth: number;
  maxRequests: number;
  notes: string;
  createdAt: string;
  updatedAt: string;
}

export interface RemediationEntry {
  findingKey: string;
  status: RemediationStatusValue;
  note: string;
  title: string;
  severity: string;
  targetHost: string;
  updatedAt: string;
}

export interface ScanDiffFinding extends WebsiteScanFinding {
  findingKey: string;
}

export interface ScanDiffResult {
  baselineScanId: string;
  currentScanId: string;
  baselineTimestamp: string;
  currentTimestamp: string;
  baselineTarget: string;
  currentTarget: string;
  baselineScore: number;
  currentScore: number;
  scoreDelta: number;
  baselineGrade: string;
  currentGrade: string;
  newFindings: ScanDiffFinding[];
  resolvedFindings: ScanDiffFinding[];
  persistingFindings: ScanDiffFinding[];
  summary: string;
}

export function buildFindingKey(
  hostname: string,
  categoryOrModule: string,
  title: string
): string {
  const raw = [hostname, categoryOrModule, title]
    .map((p) => (p || '').trim().toLowerCase())
    .join('|');
  return raw.replace(/[^a-z0-9|:_.-]+/g, '-').slice(0, 180).replace(/^-+|-+$/g, '') || 'finding';
}

