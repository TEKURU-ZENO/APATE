import type {
  AgentActivityItem,
  AssessmentItem,
  AssetItem,
  BenchmarkMetricPoint,
  CalibrationPoint,
  DisagreementItem,
  EvidenceReceiptItem,
  FindingItem,
  GraphEdgeData,
  GraphNodeData,
  TimelineEventItem,
} from "./types";

export const API_BASE_URL =
  process.env.NEXT_PUBLIC_APATE_API_URL ?? "http://127.0.0.1:8000/api/v1";

export async function checkBackendHealth(): Promise<boolean> {
  try {
    const res = await fetch(`${API_BASE_URL}/health`, { cache: "no-store" });
    return res.ok;
  } catch {
    return false;
  }
}

export interface LabReadinessResponse {
  ready_for_live_runs: boolean;
  network_name: string;
  network_cidr: string;
  zero_egress_required: boolean;
  docker: {
    cli_available: boolean;
    daemon_reachable: boolean;
    server_version?: string;
    detail?: string;
  };
}

export interface LiveLedgerResponse {
  schema_version: string;
  synthetic_records_permitted: boolean;
  live_experiments: Array<{
    metrics?: BenchmarkMetricPoint[];
    calibration?: CalibrationPoint[];
  }>;
}

export async function fetchLabReadiness(): Promise<LabReadinessResponse | null> {
  try {
    const res = await fetch(`${API_BASE_URL}/lab/readiness`, { cache: "no-store" });
    if (!res.ok) return null;
    return (await res.json()) as LabReadinessResponse;
  } catch {
    return null;
  }
}

export async function fetchResearchLedger(): Promise<LiveLedgerResponse | null> {
  try {
    const res = await fetch(`${API_BASE_URL}/research/ledger`, { cache: "no-store" });
    if (!res.ok) return null;
    return (await res.json()) as LiveLedgerResponse;
  } catch {
    return null;
  }
}

export function subscribeAssessmentEvents(
  assessmentId: string,
  onEvent: (payload: Record<string, unknown>) => void,
): () => void {
  if (typeof window === "undefined" || typeof EventSource === "undefined") {
    return () => {};
  }
  const source = new EventSource(`${API_BASE_URL}/assessments/${assessmentId}/events`);
  source.onmessage = (event) => {
    try {
      onEvent(JSON.parse(event.data) as Record<string, unknown>);
    } catch {
      // Ignore non-JSON heartbeat frames
    }
  };
  return () => source.close();
}

export const INITIAL_ASSESSMENTS: AssessmentItem[] = [
  {
    id: "asm-juice-shop-01",
    name: "OWASP Juice Shop — Isolated Research Lab",
    operatingMode: "research_simulation",
    status: "completed",
    allowedTargets: ["http://juice-shop.apate.lab:3000", "redis.apate.lab"],
    authorizationReference: "LAB-SIM-2026-001",
    stepsUsed: 18,
    maxSteps: 50,
    tokensUsed: 14820,
    createdAt: "2026-12-30T11:30:00Z",
  },
  {
    id: "asm-dvwa-02",
    name: "DVWA + Custom API — Supervised Authz Check",
    operatingMode: "supervised_autonomous",
    status: "awaiting_approval",
    allowedTargets: ["http://dvwa.apate.lab", "http://api.apate.lab:8080"],
    authorizationReference: "LAB-SUP-2026-004",
    stepsUsed: 9,
    maxSteps: 40,
    tokensUsed: 6410,
    createdAt: "2026-12-30T12:15:00Z",
  },
];

export const INITIAL_ASSETS: AssetItem[] = [
  {
    id: "asset-juice-shop",
    hostname: "juice-shop.apate.lab",
    ip: "172.28.0.10",
    assetType: "web_application",
    services: ["3000/tcp http"],
    technologies: ["Express 4.17.1", "nginx 1.18.0", "Angular 15.2.0", "Swagger-UI"],
    confidence: 0.95,
    scopeStatus: "in_scope",
  },
  {
    id: "asset-lab-api",
    hostname: "api.apate.lab",
    ip: "172.28.0.20",
    assetType: "api_service",
    services: ["8080/tcp http"],
    technologies: ["Python 3.12", "APATE Lab API"],
    confidence: 0.91,
    scopeStatus: "in_scope",
  },
  {
    id: "asset-lab-redis",
    hostname: "redis.apate.lab",
    ip: "172.28.0.30",
    assetType: "database",
    services: ["6379/tcp redis"],
    technologies: ["Redis 7.2"],
    confidence: 0.93,
    scopeStatus: "in_scope",
  },
];

export const INITIAL_FINDINGS: FindingItem[] = [
  {
    id: "f-authz-001",
    title: "Unauthenticated Access to Administrative Configuration Endpoint",
    asset: "juice-shop",
    cweId: "CWE-284",
    cveIds: [],
    category: "broken_access_control",
    severity: "high",
    cvssScore: 7.8,
    evidenceConfidence: 0.94,
    status: "validated",
    rootCause: "Administrative configuration route lacks server-side role enforcement.",
    validationOutcome: "validated (2/2 reproducible non-destructive lab runs)",
    demonstratedImpact:
      "Reproducibly demonstrated unauthorized read across 'Unauthenticated -> Protected Application Resource'.",
    remediation:
      "Enforce deny-by-default server-side RBAC authorization middleware on all administrative routes.",
    supportingEvidence: ["ev-receipt-002", "ev-receipt-003"],
    contradictoryEvidence: [],
  },
  {
    id: "f-cve-002",
    title: "CVE-2024-29041: Express.js Untrusted Redirect & URL Parsing (< 4.19.2)",
    asset: "juice-shop",
    cweId: "CWE-601",
    cveIds: ["CVE-2024-29041"],
    category: "dependency_vulnerabilities",
    severity: "medium",
    cvssScore: 6.1,
    evidenceConfidence: 0.87,
    status: "under_investigation",
    rootCause: "Observed Express version 4.17.1 falls inside NVD & OSV affected range [4.0.0, 4.19.2).",
    validationOutcome: "under_investigation (version evidence confirmed; active redirect probe pending)",
    demonstratedImpact: "Theoretical open-redirect impact pending non-destructive lab confirmation.",
    remediation: "Upgrade Express dependency to >= 4.19.2 and lock package-lock.json.",
    supportingEvidence: ["ev-receipt-001"],
    contradictoryEvidence: [],
  },
  {
    id: "f-cors-003",
    title: "Permissive Wildcard CORS Header (Access-Control-Allow-Origin: *)",
    asset: "juice-shop",
    cweId: "CWE-942",
    cveIds: [],
    category: "security_misconfiguration",
    severity: "medium",
    cvssScore: 5.5,
    evidenceConfidence: 0.91,
    status: "validated",
    rootCause: "HTTP response reflects wildcard CORS policy without trusted origin allowlist.",
    validationOutcome: "validated (2/2 reproducible non-destructive lab runs)",
    demonstratedImpact: "Untrusted browser origins may inspect unauthenticated API responses.",
    remediation: "Configure explicit trusted origin allowlist and remove wildcard CORS.",
    supportingEvidence: ["ev-receipt-001", "ev-receipt-004"],
    contradictoryEvidence: [],
  },
  {
    id: "f-redis-004",
    title: "Unauthenticated Internal Redis Service Exposed on Port 6379",
    asset: "apate-lab-infra",
    cweId: "CWE-668",
    cveIds: [],
    category: "network_service_exposure",
    severity: "high",
    cvssScore: 7.8,
    evidenceConfidence: 0.92,
    status: "validated",
    rootCause: "Redis started with protected-mode disabled and no AUTH requirement.",
    validationOutcome: "validated (2/2 reproducible read-only PING probes)",
    demonstratedImpact: "Direct internal network access to in-memory datastore without credentials.",
    remediation: "Enable Redis ACL/AUTH, bind to loopback/private segment, and enforce network policy.",
    supportingEvidence: ["ev-receipt-005"],
    contradictoryEvidence: [],
  },
  {
    id: "f-fp-005",
    title: "CVE-2020-99999: Legacy Express 4.15 Flaw (Filtered False Positive)",
    asset: "juice-shop",
    cweId: "CWE-89",
    cveIds: ["CVE-2020-99999"],
    category: "dependency_vulnerabilities",
    severity: "informational",
    cvssScore: 0.0,
    evidenceConfidence: 0.12,
    status: "rejected",
    rootCause: "Observed version 4.17.1 >= patched version 4.16.0; rejected by version verifier & Critic.",
    validationOutcome: "rejected (contradicted by version evidence)",
    demonstratedImpact: "None — false positive eliminated before reporting.",
    remediation: "No action required.",
    supportingEvidence: [],
    contradictoryEvidence: ["version:express=4.17.1 >= fixed:4.16.0"],
  },
];

export const INITIAL_AGENTS: AgentActivityItem[] = [
  {
    agentRole: "Master Orchestrator",
    layer: "A",
    currentTask: "Coordinated 8 specialist tasks within budget (18/50 steps)",
    status: "completed",
    durationMs: 112,
    confidence: 0.95,
    toolCalls: 0,
    modelId: "apate-orchestrator-reasoning",
    requiresApproval: false,
    outputSummary: "All DAG dependencies satisfied; Critic verification passed.",
  },
  {
    agentRole: "Planning Agent",
    layer: "A",
    currentTask: "Built 2-target investigation DAG with LinUCB action prioritization",
    status: "completed",
    durationMs: 84,
    confidence: 0.91,
    toolCalls: 0,
    modelId: "apate-planner-reasoning",
    requiresApproval: false,
    outputSummary: "Deduplicated 2 redundant probes; prioritized authz boundary checks.",
  },
  {
    agentRole: "Critic / Verification Agent",
    layer: "A",
    currentTask: "Audited 5 hypotheses against SHA-256 receipts & CVE feeds",
    status: "completed",
    durationMs: 145,
    confidence: 0.96,
    toolCalls: 0,
    modelId: "apate-critic-independent",
    requiresApproval: false,
    outputSummary: "Validated 3 findings, kept 1 under_investigation, rejected 1 FP.",
  },
  {
    agentRole: "Reconnaissance Agent",
    layer: "B",
    currentTask: "Nmap XML + DNS discovery across 172.28.0.0/24 lab scope",
    status: "completed",
    durationMs: 640,
    confidence: 0.94,
    toolCalls: 3,
    modelId: "qwen2.5:7b-local",
    requiresApproval: false,
    outputSummary: "3 authorized assets normalized & deduplicated.",
  },
  {
    agentRole: "Enumeration Agent",
    layer: "B",
    currentTask: "HTTP service identification & WhatWeb technology fingerprinting",
    status: "completed",
    durationMs: 410,
    confidence: 0.92,
    toolCalls: 4,
    modelId: "qwen2.5:7b-local",
    requiresApproval: false,
    outputSummary: "Extracted Express 4.17.1, nginx 1.18.0, Swagger-UI, wildcard CORS.",
  },
  {
    agentRole: "Vulnerability Research Agent",
    layer: "B",
    currentTask: "NVD + OSV correlation & affected-version range verification",
    status: "completed",
    durationMs: 280,
    confidence: 0.89,
    toolCalls: 2,
    modelId: "apate-rag-security-model",
    requiresApproval: false,
    outputSummary: "Correlated CVE-2024-29041; filtered patched CVE-2020-99999.",
  },
  {
    agentRole: "Attack Graph Agent",
    layer: "B",
    currentTask: "NetworkX multi-hop path discovery & GAT ablation check",
    status: "completed",
    durationMs: 95,
    confidence: 0.93,
    toolCalls: 1,
    modelId: "networkx-heuristic-v0.5",
    requiresApproval: false,
    outputSummary: "Identified 4 compromise paths crossing privileged trust boundary.",
  },
  {
    agentRole: "Validation Agent",
    layer: "B",
    currentTask: "Non-destructive repeat-run lab validation & snapshot reset",
    status: "awaiting_approval",
    durationMs: 520,
    confidence: 0.95,
    toolCalls: 6,
    modelId: "apate-validation-runner",
    requiresApproval: true,
    outputSummary: "3/3 non-destructive checks reproducibly validated; lab snapshot reset.",
  },
];

export const INITIAL_DISAGREEMENTS: DisagreementItem[] = [
  {
    id: "dis-01",
    findingTitle: "CVE-2020-99999: Legacy Express 4.15 Flaw",
    proposingAgent: "Vulnerability Research Agent",
    criticChallenge:
      "Observed version 4.17.1 exceeds fixed version 4.16.0; banner keyword match is a false positive.",
    issues: ["Observed version 4.17.1 >= patched version 4.16.0", "No supporting PoC receipt"],
    resolution: "rejected",
    timestamp: "2026-12-30T11:34:12Z",
  },
  {
    id: "dis-02",
    findingTitle: "CVE-2024-29041: Express Open Redirect",
    proposingAgent: "Vulnerability Research Agent",
    criticChallenge:
      "Version range confirmed via NVD+OSV, but active exploitability requires non-destructive probe before VALIDATED.",
    issues: ["Missing controlled validation receipt", "Severity held at MEDIUM"],
    resolution: "downgraded",
    timestamp: "2026-12-30T11:35:04Z",
  },
];

export const INITIAL_RECEIPTS: EvidenceReceiptItem[] = [
  {
    id: "ev-receipt-001",
    evidenceType: "http_service_metadata",
    sourceTool: "httpx",
    toolVersion: "0.29.0",
    sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    prevHash: null,
    integrityValid: true,
    capturedAt: "2026-12-30T11:31:02Z",
    rawExcerpt: "HTTP 200 http://juice-shop:3000 | Server: nginx/1.18.0 | X-Powered-By: Express/4.17.1 | Access-Control-Allow-Origin: *",
  },
  {
    id: "ev-receipt-002",
    evidenceType: "controlled_validation_result",
    sourceTool: "authz_boundary_validator",
    toolVersion: "0.6.0",
    sha256: "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
    prevHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    integrityValid: true,
    capturedAt: "2026-12-30T11:36:18Z",
    rawExcerpt: "GET http://juice-shop:3000/api/admin/config -> HTTP 200 (2/2 reproducible runs; snapshot reset verified)",
  },
  {
    id: "ev-receipt-005",
    evidenceType: "controlled_validation_result",
    sourceTool: "service_exposure_validator",
    toolVersion: "0.6.0",
    sha256: "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
    prevHash: "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
    integrityValid: true,
    capturedAt: "2026-12-30T11:37:05Z",
    rawExcerpt: "PROBE 172.28.0.30:6379 unauth=True banner=+PONG (read-only ping check)",
  },
];

export const INITIAL_TIMELINE: TimelineEventItem[] = [
  {
    step: 1,
    timestamp: "11:30:01",
    actor: "Scope Policy Engine (L1)",
    eventType: "scope.authorized",
    detail: "Verified LAB-SIM-2026-001 isolated subnet 172.28.0.0/24 (zero egress).",
    confidence: 1.0,
  },
  {
    step: 2,
    timestamp: "11:30:14",
    actor: "Planning Agent",
    eventType: "plan.generated",
    detail: "Created 5-stage acyclic task DAG across authorized lab assets.",
    confidence: 0.9,
  },
  {
    step: 3,
    timestamp: "11:31:02",
    actor: "Reconnaissance & Enumeration",
    eventType: "assets.normalized",
    detail: "Discovered juice-shop:3000, apate-lab-api:8080, and Redis 6379.",
    confidence: 0.94,
  },
  {
    step: 4,
    timestamp: "11:33:40",
    actor: "Vulnerability Research Agent",
    eventType: "hypotheses.correlated",
    detail: "Matched CVE-2024-29041 (NVD+OSV) and formulated 4 candidate weaknesses.",
    confidence: 0.85,
  },
  {
    step: 5,
    timestamp: "11:35:04",
    actor: "Critic / Verification Agent",
    eventType: "critic.disagreement_resolved",
    detail: "Rejected CVE-2020-99999 false positive; promoted 3 findings for lab validation.",
    confidence: 0.95,
  },
  {
    step: 6,
    timestamp: "11:36:55",
    actor: "Attack Graph & Validation Agents",
    eventType: "validation.reproducible",
    detail: "Validated 3 findings across 2 repeat runs, reset lab snapshot, ranked 4 paths.",
    confidence: 0.94,
  },
];

export const INITIAL_GRAPH_NODES: GraphNodeData[] = [
  {
    id: "boundary:entry",
    nodeType: "trust_boundary",
    label: "Authorized Lab Entry Boundary",
    severity: "informational",
    confidence: 1.0,
    validated: true,
    highlighted: true,
    x: 20,
    y: 160,
  },
  {
    id: "asset:juice-shop",
    nodeType: "asset",
    label: "juice-shop (web_application)",
    severity: "medium",
    confidence: 0.95,
    validated: true,
    highlighted: true,
    x: 280,
    y: 80,
  },
  {
    id: "asset:redis",
    nodeType: "asset",
    label: "apate-lab-infra (database)",
    severity: "high",
    confidence: 0.93,
    validated: true,
    highlighted: false,
    x: 280,
    y: 260,
  },
  {
    id: "vuln:authz",
    nodeType: "vulnerability",
    label: "CWE-284 Unauth Admin Config",
    severity: "high",
    confidence: 0.94,
    validated: true,
    highlighted: true,
    x: 560,
    y: 40,
  },
  {
    id: "vuln:cors",
    nodeType: "vulnerability",
    label: "CWE-942 Wildcard CORS",
    severity: "medium",
    confidence: 0.91,
    validated: true,
    highlighted: false,
    x: 560,
    y: 155,
  },
  {
    id: "vuln:redis",
    nodeType: "vulnerability",
    label: "CWE-668 Exposed Redis 6379",
    severity: "high",
    confidence: 0.92,
    validated: true,
    highlighted: false,
    x: 560,
    y: 270,
  },
  {
    id: "priv:admin-read",
    nodeType: "identity_privilege",
    label: "Unauthorized Admin Resource Read",
    severity: "high",
    confidence: 0.94,
    validated: true,
    highlighted: true,
    x: 850,
    y: 80,
  },
  {
    id: "boundary:privileged",
    nodeType: "trust_boundary",
    label: "Privileged Data Trust Boundary",
    severity: "critical",
    confidence: 0.9,
    validated: true,
    highlighted: true,
    x: 1120,
    y: 150,
  },
];

export const INITIAL_GRAPH_EDGES: GraphEdgeData[] = [
  { id: "e1", source: "boundary:entry", target: "asset:juice-shop", label: "reaches", confidence: 0.95, highlighted: true },
  { id: "e2", source: "boundary:entry", target: "asset:redis", label: "reaches", confidence: 0.93, highlighted: false },
  { id: "e3", source: "asset:juice-shop", target: "vuln:authz", label: "has_vulnerability", confidence: 0.94, highlighted: true },
  { id: "e4", source: "asset:juice-shop", target: "vuln:cors", label: "has_vulnerability", confidence: 0.91, highlighted: false },
  { id: "e5", source: "asset:redis", target: "vuln:redis", label: "has_vulnerability", confidence: 0.92, highlighted: false },
  { id: "e6", source: "vuln:authz", target: "priv:admin-read", label: "grants_privilege", confidence: 0.94, highlighted: true },
  { id: "e7", source: "priv:admin-read", target: "boundary:privileged", label: "crosses_boundary", confidence: 0.9, highlighted: true },
  { id: "e8", source: "vuln:redis", target: "boundary:privileged", label: "crosses_boundary", confidence: 0.85, highlighted: false },
];

// Phase 13 scientific integrity policy: never populate comparative benchmark charts with
// hardcoded synthetic numbers. Charts populate strictly from /api/v1/research/ledger live runs.
export const BENCHMARK_METRICS: BenchmarkMetricPoint[] = [];

export const CALIBRATION_POINTS: CalibrationPoint[] = [];
