import crypto from 'node:crypto';
import { detectCommandAndPathAttacks } from '../detectors/command-guard.js';
import { detectPromptInjection } from '../detectors/prompt-injection.js';
import { redactSecretsAndPii } from '../detectors/secret-redactor.js';
import { detectSsrf } from '../detectors/ssrf-guard.js';
import type {
  AgentRole,
  FirewallDecision,
  InspectionResult,
  RolePolicy,
  SecurityFinding,
  ShieldConfig,
  ToolCallRequest,
} from '../types.js';

export const DEFAULT_POLICIES: Record<AgentRole, RolePolicy> = {
  'readonly-analyst': {
    role: 'readonly-analyst',
    description: 'Read-only data & docs access. Cannot execute commands, mutate state, or deploy.',
    allowedTools: ['search_docs', 'query_metrics', 'read_file', 'fetch_url', 'summarize_ticket'],
    deniedTools: ['run_command', 'delete_record', 'deploy_production', 'send_email'],
    requireApprovalTools: [],
  },
  'dev-assistant': {
    role: 'dev-assistant',
    description: 'Standard coding agent. Can read/write workspace & fetch public URLs; sensitive ops require HITL.',
    allowedTools: [
      'search_docs',
      'query_metrics',
      'read_file',
      'write_file',
      'fetch_url',
      'run_command',
      'send_email',
      'deploy_production',
      'delete_record',
    ],
    deniedTools: [],
    requireApprovalTools: ['deploy_production', 'delete_record', 'send_email'],
  },
  'admin-ops': {
    role: 'admin-ops',
    description: 'Privileged SRE agent. All tools permitted except critical security violations; production deploys still audited.',
    allowedTools: ['*'],
    deniedTools: [],
    requireApprovalTools: ['deploy_production'],
  },
};

export class PolicyEngine {
  private config: ShieldConfig;
  private readonly policies: Record<AgentRole, RolePolicy>;

  constructor(initialConfig?: Partial<ShieldConfig>) {
    this.config = {
      strictMode: initialConfig?.strictMode ?? true,
      maxRiskScore: initialConfig?.maxRiskScore ?? 45,
      redactSecrets: initialConfig?.redactSecrets ?? true,
    };
    this.policies = structuredClone(DEFAULT_POLICIES);
  }

  public getConfig(): ShieldConfig {
    return { ...this.config };
  }

  public updateConfig(partial: Partial<ShieldConfig>): ShieldConfig {
    this.config = { ...this.config, ...partial };
    return this.getConfig();
  }

  public getPolicies(): RolePolicy[] {
    return Object.values(this.policies);
  }

  public inspect(req: ToolCallRequest): InspectionResult {
    const started = performance.now();
    const findings: SecurityFinding[] = [];
    const policy = this.policies[req.agentRole];

    // Layer 1: RBAC allowlist / denylist
    const isDenied = policy.deniedTools.includes(req.toolName);
    const isAllowed =
      policy.allowedTools.includes('*') || policy.allowedTools.includes(req.toolName);

    if (isDenied || !isAllowed) {
      findings.push({
        ruleId: 'RBAC-001',
        owasp: 'OWASP-ASI03',
        category: 'RBAC_DENIED',
        severity: 'CRITICAL',
        score: 90,
        message: `Role "${req.agentRole}" is not authorized to invoke tool "${req.toolName}"`,
        evidence: req.toolName,
      });
    }

    // Layer 2: Prompt Injection (direct, delimiter spoofing, zero-width, base64)
    findings.push(...detectPromptInjection(req.arguments));

    // Layer 3: SSRF & Network Egress Guard
    findings.push(...detectSsrf(req.arguments));

    // Layer 4: Shell Injection, SQL Destruction & Path Traversal
    findings.push(...detectCommandAndPathAttacks(req.arguments));

    // Layer 5: Secret & PII Redaction
    const redaction = redactSecretsAndPii(req.arguments, this.config.redactSecrets);
    findings.push(...redaction.findings);

    // Layer 6: Human-in-the-Loop (HITL) sensitive tool gate
    const needsApproval = policy.requireApprovalTools.includes(req.toolName);
    if (needsApproval) {
      findings.push({
        ruleId: 'HITL-001',
        owasp: 'OWASP-ASI06',
        category: 'HITL_REQUIRED',
        severity: 'MEDIUM',
        score: 25,
        message: `Tool "${req.toolName}" requires explicit human operator approval before execution`,
        evidence: req.toolName,
      });
    }

    // Compute aggregate risk score (capped at 100)
    const rawScore = findings.reduce((sum, f) => sum + f.score, 0);
    const riskScore = Math.min(100, rawScore);

    // Determine final firewall decision
    const hasHardBlockFinding = findings.some(
      (f) =>
        f.category === 'RBAC_DENIED' ||
        f.category === 'PROMPT_INJECTION' ||
        f.category === 'SSRF' ||
        f.category === 'COMMAND_INJECTION' ||
        f.category === 'PATH_TRAVERSAL',
    );

    let decision: FirewallDecision = 'ALLOW';
    if (hasHardBlockFinding && (this.config.strictMode || riskScore >= this.config.maxRiskScore)) {
      decision = 'BLOCK';
    } else if (needsApproval) {
      decision = 'REQUIRE_APPROVAL';
    } else if (redaction.redactedCount > 0 && this.config.redactSecrets) {
      decision = 'REDACT';
    } else if (riskScore >= this.config.maxRiskScore) {
      decision = 'BLOCK';
    }

    const latencyMs = Number((performance.now() - started).toFixed(2));

    return {
      id: crypto.randomUUID(),
      timestamp: Date.now(),
      agentId: req.agentId,
      agentRole: req.agentRole,
      toolName: req.toolName,
      decision,
      riskScore,
      findings,
      originalArguments: req.arguments,
      sanitizedArguments: redaction.sanitized,
      redactedCount: redaction.redactedCount,
      latencyMs,
    };
  }
}
