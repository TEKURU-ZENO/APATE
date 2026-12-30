export type OperatingMode =
  | "research_simulation"
  | "supervised_autonomous"
  | "assisted";

export type FindingStatus =
  | "hypothesized"
  | "under_investigation"
  | "validated"
  | "rejected"
  | "inconclusive";

export type Severity = "critical" | "high" | "medium" | "low" | "informational";

export interface AssessmentItem {
  id: string;
  name: string;
  operatingMode: OperatingMode;
  status: "created" | "running" | "paused" | "awaiting_approval" | "completed" | "cancelled";
  allowedTargets: string[];
  authorizationReference: string;
  stepsUsed: number;
  maxSteps: number;
  tokensUsed: number;
  createdAt: string;
}

export interface AssetItem {
  id: string;
  hostname: string;
  ip: string;
  assetType: string;
  services: string[];
  technologies: string[];
  confidence: number;
  scopeStatus: "in_scope" | "excluded";
}

export interface FindingItem {
  id: string;
  title: string;
  asset: string;
  cweId: string;
  cveIds: string[];
  category: string;
  severity: Severity;
  cvssScore: number;
  evidenceConfidence: number;
  status: FindingStatus;
  rootCause: string;
  validationOutcome: string;
  demonstratedImpact: string;
  remediation: string;
  supportingEvidence: string[];
  contradictoryEvidence: string[];
}

export interface AgentActivityItem {
  agentRole: string;
  layer: "A" | "B";
  currentTask: string;
  status: "completed" | "running" | "awaiting_approval" | "idle";
  durationMs: number;
  confidence: number;
  toolCalls: number;
  modelId: string;
  requiresApproval: boolean;
  outputSummary: string;
}

export interface DisagreementItem {
  id: string;
  findingTitle: string;
  proposingAgent: string;
  criticChallenge: string;
  issues: string[];
  resolution: "rejected" | "reinvestigate" | "downgraded";
  timestamp: string;
}

export interface EvidenceReceiptItem {
  id: string;
  evidenceType: string;
  sourceTool: string;
  toolVersion: string;
  sha256: string;
  prevHash: string | null;
  integrityValid: boolean;
  capturedAt: string;
  rawExcerpt: string;
}

export interface TimelineEventItem {
  step: number;
  timestamp: string;
  actor: string;
  eventType: string;
  detail: string;
  confidence: number;
}

export interface GraphNodeData {
  id: string;
  nodeType: "trust_boundary" | "asset" | "vulnerability" | "identity_privilege" | "evidence";
  label: string;
  severity: Severity;
  confidence: number;
  validated: boolean;
  highlighted: boolean;
  x: number;
  y: number;
}

export interface GraphEdgeData {
  id: string;
  source: string;
  target: string;
  label: string;
  confidence: number;
  highlighted: boolean;
}

export interface BenchmarkMetricPoint {
  system: string;
  precision: number;
  recall: number;
  f1: number;
  falsePositiveRate: number;
}

export interface CalibrationPoint {
  binConfidence: number;
  observedAccuracy: number;
}
