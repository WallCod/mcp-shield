export type AgentRole = 'readonly-analyst' | 'dev-assistant' | 'admin-ops';
export type FirewallDecision = 'ALLOW' | 'REDACT' | 'REQUIRE_APPROVAL' | 'BLOCK';
export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface SecurityFinding {
  ruleId: string;
  owasp: string;
  category: string;
  severity: Severity;
  score: number;
  message: string;
  evidence?: string;
}

export interface InspectionResult {
  id: string;
  timestamp: number;
  agentId: string;
  agentRole: AgentRole;
  toolName: string;
  decision: FirewallDecision;
  riskScore: number;
  findings: SecurityFinding[];
  originalArguments: Record<string, unknown>;
  sanitizedArguments: Record<string, unknown>;
  redactedCount: number;
  latencyMs: number;
  approvalId?: string;
}

export interface ApprovalTicket {
  id: string;
  inspectionId: string;
  createdAt: number;
  resolvedAt: number | null;
  status: 'PENDING' | 'APPROVED' | 'REJECTED';
  agentId: string;
  agentRole: AgentRole;
  toolName: string;
  sanitizedArguments: Record<string, unknown>;
  reason: string;
}

export interface ShieldStatsSnapshot {
  uptimeSec: number;
  config: {
    strictMode: boolean;
    maxRiskScore: number;
    redactSecrets: boolean;
  };
  totals: {
    inspected: number;
    allowed: number;
    redacted: number;
    blocked: number;
    requireApproval: number;
    secretsRedacted: number;
  };
  categoryBreakdown: Record<string, number>;
  pendingApprovals: ApprovalTicket[];
  recentAudits: InspectionResult[];
}
