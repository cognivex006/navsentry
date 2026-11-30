/** Shared NavSentry domain types. Wire shapes are versioned by REPORT_SCHEMA_VERSION. */

export const REPORT_SCHEMA_VERSION = "1";
export const TOOL_NAME = "navsentry";
export const TOOL_VERSION = "0.5.0";

/** Result of a single check execution. Only PASS/FAIL are conclusive. */
export type CheckStatus = "PASS" | "FAIL" | "INCONCLUSIVE" | "NOT_TESTED" | "ERROR";

/** Finding lifecycle. Observation-only evidence never reaches VALIDATED without a deterministic assertion. */
export type FindingLifecycle = "SUSPECTED" | "VALIDATED" | "NEEDS_REVIEW" | "DISMISSED";

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";

/** Remediation urgency used by the reports (Thai: ทันที / รอได้ / ระวังผลกระทบ). */
export type Priority = "IMMEDIATE" | "PLANNED" | "CAUTION";

export type SafetyMode = "observe" | "safe-validate" | "active-approved";

export type HttpMethod = "GET" | "HEAD" | "OPTIONS" | "POST" | "PUT" | "PATCH" | "DELETE" | "TRACE" | "CONNECT";

export const SAFE_METHODS: ReadonlySet<HttpMethod> = new Set(["GET", "HEAD", "OPTIONS"]);

export interface ObservedRequest {
  /** safe-validate mutations: sha256 of the request body (never the body itself). */
  requestBodySha256?: string;
  id: string;
  transport: string;
  actor: string;
  method: HttpMethod;
  /** Redacted URL (query values masked). */
  url: string;
  requestHeaders: Record<string, string>;
  startedAt: string;
  durationMs: number;
  status?: number;
  responseHeaders?: Record<string, string[]>;
  /** Redacted, size-bounded body excerpt; undefined when withheld. */
  bodyExcerpt?: string;
  bodyBytes?: number;
  /** Shape fingerprint of the response used by `compare` to detect contract regressions. */
  contract?: ResponseContract;
  error?: string;
  redaction: RedactionOutcome;
  /** Present when the request was made by a flow step. */
  flow?: { id: string; step: string; deniedProbe?: true };
  /** Streamed-capture completion metadata (0.1.3). */
  capture?: CaptureInfo;
}

/**
 * How completely a response body was read. `truncated`: NavSentry stopped at a budget.
 * `aborted`: the peer closed early or the request was cancelled. Only `complete` with
 * retainedBytes === decodedBytes supports a body-based PASS.
 */
export interface CaptureInfo {
  status: "complete" | "truncated" | "aborted";
  reason?: string;
  wireBytes: number;
  decodedBytes: number;
  /** Bytes kept in memory for checks (the prefix). */
  retainedBytes: number;
  /** sha256 of all bytes read, computed incrementally. */
  sha256: string;
  /** Non-identity content-encoding: bytes were not decoded and body checks are unsupported. */
  encoding?: string;
}

export type ScanMode = "page" | "spider" | "flow";
export type Engine = "http" | "playwright" | "computer-use";

export interface ResponseContract {
  status: number;
  contentType: string;
  /** Sorted, lower-cased header names excluding volatile ones. */
  headerNames: string[];
  /** For JSON: sha256 of the recursive key/type skeleton. For others: undefined. */
  jsonShapeHash?: string;
  bodyLengthBucket: string;
}

export interface RedactionOutcome {
  applied: boolean;
  count: number;
  kinds: string[];
  /** false => evidence withheld, report marks it incomplete. */
  safe: boolean;
}

export interface CheckResult {
  ruleId: string;
  status: CheckStatus;
  target: string;
  transport: string;
  summary: string;
  /** Short factual observation strings (already redacted). */
  observations: string[];
  requestIds: string[];
  reason?: string;
  /** "draft-flow": evidence rests on an unapproved flow expectation; findings stay SUSPECTED. */
  basis?: "draft-flow";
  /** Finding lifecycle decided by the check's evidence (0.1.3): an exact assertion VALIDATED, a pattern SUSPECTED. */
  lifecycle?: "VALIDATED" | "SUSPECTED";
}

export interface Finding {
  fingerprint: string;
  ruleId: string;
  title: string;
  category: string;
  severity: Severity;
  confidence: Confidence;
  lifecycle: FindingLifecycle;
  priority: Priority;
  target: string;
  expected: string;
  actual: string[];
  reproduction: string[];
  limitations: string[];
  recommendation: string;
  regressionGuard: string;
  mappings: RuleMappings;
  requestIds: string[];
}

export interface RuleMappings {
  owasp2021: string[];
  owasp2025: string[];
  cwe: string[];
  wstg: string[];
  asvs5Chapter: string[];
  /**
   * OWASP ASVS 5.0 requirement references in OWASP's form, e.g. `v5.0.0-3.4.1` (SPEC-0.4.0 §5; additive in
   * schema v1). Absent in runs written before 0.5.x. An empty list always comes with `asvs5NoRequirementReason`.
   */
  asvs5Requirements?: string[];
  /** Why no ASVS 5.0 requirement fits; present exactly when `asvs5Requirements` is empty. */
  asvs5NoRequirementReason?: string;
}

export interface CoverageRow {
  ruleId: string;
  status: CheckStatus;
  targets: number;
  reason?: string;
}

export interface TransportStatus {
  id: string;
  available: boolean;
  usable: boolean;
  reason: string;
  version?: string;
}

export interface RunResult {
  schemaVersion: string;
  tool: { name: string; version: string; node: string; platform: string };
  runId: string;
  startedAt: string;
  finishedAt: string;
  project: string;
  environment: string;
  mode: SafetyMode;
  scope: { origins: string[]; allowedPaths: string[]; deniedPaths: string[] };
  /** CLI execution status, independent of security outcome. */
  executionStatus: "COMPLETE" | "PARTIAL" | "FAILED";
  incompleteReasons: string[];
  transports: TransportStatus[];
  requests: ObservedRequest[];
  checks: CheckResult[];
  findings: Finding[];
  coverage: CoverageRow[];
  budget: { requestsUsed: number; requestsMax: number; deniedBeforeExecution: number };
  denials: { url: string; method: string; reason: string }[];
  flowSet?: { flows: number; steps: number; sha256: string; resultFile: "flows.json" };
  // 0.1.3 additive fields. `mode` stays the safety mode; `scanMode` is separate.
  scanMode?: ScanMode;
  profile?: "development" | "production";
  engine?: { requested: Engine | "analyzer"; used: Engine; analyze: boolean };
  /** Authorization reference, production profile only. */
  authorizationReference?: string;
  capture?: { wireBytes: number; decodedBytes: number; truncated: number; aborted: number; partialBodies: number };
  workspace?: WorkspaceResult;
  redirectChains?: RedirectChain[];
  spider?: SpiderResult;
  assets?: AssetScanResult;
  /** Runtime console capture (SPEC-0.1.3 §6.4-A); facts only, never message text. */
  console?: ConsoleResult;
  knowledge?: KnowledgeResult;
  analyzer?: AnalyzerResult;
  /** safe-validate (SPEC-0.2.0 §3.5, §7): per-run marker, fixture lifecycle and every non-observe request. */
  marker?: string;
  /** Facts that are not case results (SPEC-0.2.0 §5.5): where the run marker came back in a page. */
  observations?: MarkerObservation[];
  fixtures?: FixtureRunSummary;
  mutations?: MutationRecord[];
  /**
   * M4 resume (SPEC-0.4.0 D4): the earlier PARTIAL run this one continues. `budget.requestsMax` is then what that
   * run had left. This run's findings cover only what it sent; the earlier report covers the rest.
   */
  resumedFrom?: { runId: string; manifestSha256: string; seedsSkipped: number; flowsSkipped: number };
}

/** The run marker reflected in an HTML attribute or script context. A fact only; it never sets NSC-INJ-004. */
export interface MarkerObservation {
  kind: "marker-reflection";
  context: "attribute" | "script";
  url: string;
  requestId: string;
  count: number;
}

/** One fixture create intent in `fixtures.pending.json` (S14), written before the create is sent. */
export interface PendingFixture {
  seq: number;
  fixture: string;
  state: "intent" | "created" | "unknown" | "refused" | "cleaned";
  marker: string;
  at: string;
  id?: string;
}

export interface FixtureLeftover {
  fixture: string;
  id?: string;
  displayId: string;
  status: "unknown-outcome" | "cleanup-failed" | "still-present" | "not-attempted";
  reason: string;
  lastStatus?: number;
  marker?: string;
  /** The exact manual action for the owner; NavSentry never improvises a delete. */
  manualAction: string;
}

export interface FixtureRunSummary {
  marker: string;
  created: number;
  cleaned: number;
  verifiedGone: number;
  mutationsUsed: number;
  mutationsMax: number;
  leftovers: FixtureLeftover[];
  /** Pending intents found in stale work directories of interrupted runs; reported, never deleted. */
  pendingFromPreviousRuns?: (PendingFixture & { workDir: string })[];
}

/** A non-observe request: method, declared path template, entry, actor, status, body hash (never the body). */
export interface MutationRecord {
  method: string;
  path: string;
  entry: string;
  actor: string;
  status?: number;
  error?: string;
  bodySha256?: string;
  requestId?: string;
}

/** One logged visual-driver action (ADR-0009). Coordinates and display URLs only; never page content. */
export interface VisualAction {
  seq: number;
  at: string;
  action: "navigate" | "screenshot" | "click" | "scroll" | "snapshot" | "type" | "key";
  /** Absent for agent commands. `human`: a person's click or navigation in the headed window (role and name are page data). */
  actor?: "human";
  x?: number;
  y?: number;
  dx?: number;
  dy?: number;
  /** Element ref from the latest snapshot (0.3.0-d). */
  ref?: string;
  /** Role and accessible name of the element acted on, redacted (used for `--save-flow`). */
  target?: { role: string; name: string };
  /** `type`: environment variable name the value came from (never the value). */
  env?: string;
  /** `type`: length of the typed value; literal text is also recorded as a short sha256 prefix, never in clear. */
  length?: number;
  textSha256?: string;
  key?: string;
  url?: string;
  result?: "ok" | "error";
  error?: string;
  requestIds: string[];
}

/** Visual-driver session result (`session.json` beside VISUAL-SESSION.md). Screenshots are never kept. */
export interface VisualSessionResult {
  schemaVersion: 1;
  id: string;
  engine: "visual-driver/playwright-browser";
  actor: string;
  startUrl: string;
  startedAt: string;
  endedAt: string;
  endReason: string;
  viewport: { width: number; height: number };
  /** Screenshots taken; all were deleted with the work directory. */
  screenshots: number;
  actions: VisualAction[];
  requests: ObservedRequest[];
  denials: { url: string; method: string; reason: string }[];
  checks: CheckResult[];
  findings: Finding[];
  incompleteReasons: string[];
  executionStatus: "COMPLETE" | "PARTIAL";
  workspace?: WorkspaceResult;
  /** Draft flow written from this session (`browse end --save-flow`), relative to the project when possible. */
  flowDraft?: string;
}

/** Console capture summary (0.1.3-k). Previews are `[kind,len=n]`; templates hash a value-free shape. */
export interface ConsoleResult {
  engine: "playwright-browser";
  messages: number;
  bytes: number;
  dropped: number;
  facts: { caseId: string; detector: string; exact: boolean; level: string; source: string; preview: string; template: string; flow?: string; step?: string }[];
  /** Facts that are observations only in this profile (CON-DEBUG in development). */
  observations: number;
}

/** A redirect chain followed hop by hop; every hop passed ScopeGate (SPEC-0.1.3 §4.2). */
export interface RedirectChain {
  /** Display URL (query values masked). */
  start: string;
  actor: string;
  hops: { url: string; status: number; location?: string; decision: string; securityHeaders: string[]; requestId: string }[];
}

/** Template-aware crawl coverage (SPEC-0.1.3 §6.2). Sampled-out pages are NOT_TESTED, never PASS. */
export interface SpiderResult {
  groups: { origin: string; actor: string; pattern: string; queryKeys: string[]; representatives: string[]; shapeHashes: string[]; mixedShape: boolean; sampledOut: number; spread: number; notTested: string[] }[];
  /** First 500 skipped URLs with reasons; `skippedTotal` counts all. */
  skipped: { url: string; reason: string }[];
  skippedTotal: number;
  robots: { origin: string; status: "policy" | "no-policy" | "unreachable"; group?: string; rules?: number; reason?: string; enforced: boolean }[];
  frontierOverflow: boolean;
  pagesFetched: number;
}

/** Agent-facing summary entry (`client-findings.json`): masked, fixed schema, no values. */
export interface ClientFinding {
  caseId: string;
  /** Display URL (query values masked). */
  asset: string;
  /** "line:col" or "-". */
  position: string;
  /** `[<kind>,len=<n>]` or another value-free label. */
  preview: string;
  count: number;
  /** First 12 hex of the asset content hash (identifies the build, not a value). */
  contentHash: string;
}

/** Static asset scan coverage (SPEC-0.1.3 §6.4-B). */
export interface AssetScanResult {
  engine: "node-detector";
  detectorVersion: string;
  assets: { url: string; actor: string; kind: string; status: number; bytes: number; complete: boolean; cached: boolean; facts: number; reason?: string }[];
  maps: AssetScanResult["assets"];
  probes: { origin: string; path: string; result: "PASS" | "FAIL" | "ERROR" | "NOT_TESTED" | "INVENTORY"; detail: string }[];
  skipped: { url: string; reason: string }[];
  clientFindings: { entries: number; truncated: number };
  libraryAdvisories: string;
  /** Local work versus what is handed to an agent; NavSentry has no model API (§6.4-C, §6.5-E). */
  cost?: { bytesScannedLocally: number; agentVisibleBytes: number; cacheEligible: number; cacheHits: number; hitRatio: number | null };
}

/** Knowledge snapshot and applicability for one run (SPEC-0.1.3 §6.6-C). */
export interface KnowledgeResult {
  snapshot: { version: string; sha256: string; generatedAt: string; records: number; reviewed: number; stale: number; verifiedAt?: string; note: string };
  /** Known vulnerability applicability (applicability is separate from check and finding statuses). */
  applicability: { product: string; provenance: string; recordId?: string; identifiers?: string[]; applicability: "affected" | "not-affected" | "unknown" | "not-applicable"; caveats: string[]; case: string; fix?: string }[];
  /** Knowledge gaps; names of unrecognised products are withheld. */
  gaps: { kind: "unknown-product" | "stale-record" | "unresolved-alias" | "unmapped-evidence"; product?: string; detail: string }[];
  /** Local proposals written for this run's gaps (IDs only). */
  proposals: { id: string; status: "new" | "unchanged" | "revised" }[];
}

/** Development code inventory (SPEC-0.1.3 §4.1): relative paths, validated routes and package counts only. */
export interface CodeInventory {
  kind: "navsentry-code-inventory";
  schemaVersion: "1";
  routes: { method: string; path: string; source: string; file: string; line: number }[];
  openapi: string[];
  tests: string[];
  dependencies: { npm: number; composer: number };
  skipped: { links: number; large: number; unreadable: number; invalidRoutes: number };
  complete: boolean;
  incompleteReasons: string[];
  /** Lockfile packages that have records in the knowledge snapshot. */
  knowledge?: KnowledgeResult["applicability"];
  snapshot?: { version: string; sha256: string };
}

/** Page-model analyzer summary (SPEC-0.1.3 §5); models themselves are in `page-models/`. */
export interface AnalyzerResult {
  engine: "node-page-model";
  pages: number;
  /** Models withheld by the artifact leak scan. */
  withheld: number;
  incomplete: number;
  includeText: boolean;
  extractors: { id: string; sha256: string; source: "draft" | "promoted"; status: "deleted with the run" | "kept (owner-promoted)" }[];
  refused: { file: string; reason: string }[];
}

export interface WorkspaceResult {
  /** PASS: no unexpected change. FAIL: WORKSPACE_DIRTY (exit 4). NOT_TESTED: tree too large or unreadable. */
  status: "PASS" | "FAIL" | "NOT_TESTED";
  reason?: string;
  /** Redacted, project-relative display paths. */
  created: string[];
  modified: string[];
  deleted: string[];
  cleanup: "COMPLETE" | "FAILED";
  cleanupReason?: string;
  promoted: number;
  limitations: string[];
}

// ───────────────────────── Flows (0.1.2) ─────────────────────────
// Additive fields on the v1 run model:
//   ObservedRequest.flow, CheckResult.basis, RunResult.flowSet (all optional).

export const FLOW_FORMAT_VERSION = "1";
export const FLOW_RESULT_SCHEMA_VERSION = "1";

export type TestLevel = "integration" | "e2e";
export type FlowAction = "http" | "navigate" | "click" | "fill" | "select" | "submit" | "see" | "wait_for" | "fixture_create" | "fixture_verify_gone" | "logout";
export type FlowStatus = "PASS" | "FAIL" | "INCOMPLETE" | "ERROR" | "NOT_TESTED";
export type FunctionalResult = "PASS" | "FAIL" | "INCOMPLETE";

export interface AssertionResult {
  kind: "status" | "content_type" | "header_present" | "header_absent" | "json" | "shape" | "text_present" | "text_absent" | "redirect_to" | "access" | "ui" | "console_silent" | "fixture";
  status: CheckStatus;
  /** From the linted flow file. */
  expected: string;
  /** Value-free: code, media type, JSON type, present/absent/matched/differs. */
  observed: string;
}

export interface StepResult {
  id: string;
  /** "<flowId>/<stepId>" */
  key: string;
  title: string;
  action: FlowAction;
  actor: string;
  /** Template form, e.g. "GET /api/orders/{{orderA}}". */
  request?: string;
  contentSha256: string;
  status: CheckStatus;
  reason?: string;
  assertions: AssertionResult[];
  requestIds: string[];
  securityCase?: string;
  /** Browser engine only: PNG file name in the run's `shots/` folder, taken right after the step. */
  screenshot?: string;
}

export interface FlowResult {
  id: string;
  title: string;
  story: string;
  /** Relative to the --flows root; never absolute. */
  file: string;
  declaredLevel: "auto" | TestLevel;
  level: TestLevel;
  levelReasons: string[];
  executability: "full" | "partial" | "none";
  review: { status: "draft" | "approved"; approvedBy?: string; approvedAt?: string; hashValid: boolean };
  contentSha256: string;
  status: FlowStatus;
  reasons: string[];
  steps: StepResult[];
  findings: string[];
  manualReplay: string[];
}

export interface FlowRunResult {
  kind: "navsentry-flow-result";
  schemaVersion: typeof FLOW_RESULT_SCHEMA_VERSION;
  runId: string;
  tool: RunResult["tool"];
  startedAt: string;
  finishedAt: string;
  project: string;
  environment: string;
  mode: SafetyMode;
  flowSet: { flows: number; steps: number; sha256: string };
  functionalResult: FunctionalResult;
  summary: Record<TestLevel, Record<FlowStatus, number>>;
  flows: FlowResult[];
}
