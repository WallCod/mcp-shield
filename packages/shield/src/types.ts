export type AgentRole = 'readonly-analyst' | 'dev-assistant' | 'admin-ops';

export type FirewallDecision = 'ALLOW' | 'REDACT' | 'REQUIRE_APPROVAL' | 'BLOCK';

export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type FindingCategory =
  | 'PROMPT_INJECTION'
  | 'SSRF'
  | 'COMMAND_INJECTION'
  | 'PATH_TRAVERSAL'
  | 'SECRET_LEAK'
  | 'RBAC_DENIED'
  | 'HITL_REQUIRED';

export interface SecurityFinding {
  ruleId: string;
  owasp: string;
  category: FindingCategory;
  severity: Severity;
  score: number;
  message: string;
  evidence?: string;
}

export interface ToolCallRequest {
  agentId: string;
  agentRole: AgentRole;
  toolName: string;
  arguments: Record<string, unknown>;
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

export interface RolePolicy {
  role: AgentRole;
  description: string;
  allowedTools: string[];
  deniedTools: string[];
  requireApprovalTools: string[];
}

export interface ShieldConfig {
  strictMode: boolean;
  maxRiskScore: number;
  redactSecrets: boolean;
}

export type ApprovalStatus = 'PENDING' | 'APPROVED' | 'REJECTED';

export interface ApprovalTicket {
  id: string;
  inspectionId: string;
  createdAt: number;
  resolvedAt: number | null;
  status: ApprovalStatus;
  agentId: string;
  agentRole: AgentRole;
  toolName: string;
  sanitizedArguments: Record<string, unknown>;
  reason: string;
  resolvedBy?: string;
}

export interface ShieldStatsSnapshot {
  uptimeSec: number;
  config: ShieldConfig;
  policies: RolePolicy[];
  totals: {
    inspected: number;
    allowed: number;
    redacted: number;
    blocked: number;
    requireApproval: number;
    secretsRedacted: number;
  };
  categoryBreakdown: Record<FindingCategory, number>;
  pendingApprovals: ApprovalTicket[];
  recentAudits: InspectionResult[];
}
