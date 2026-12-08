import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import type {
  ApprovalTicket,
  FindingCategory,
  InspectionResult,
  RolePolicy,
  ShieldConfig,
  ShieldStatsSnapshot,
} from '../types.js';

export class AuditStore {
  private readonly startedAt = Date.now();
  private readonly emitter = new EventEmitter();
  private readonly recentAudits: InspectionResult[] = [];
  private readonly approvals = new Map<string, ApprovalTicket>();

  private inspected = 0;
  private allowed = 0;
  private redacted = 0;
  private blocked = 0;
  private requireApproval = 0;
  private secretsRedacted = 0;

  private readonly categoryCounts: Record<FindingCategory, number> = {
    PROMPT_INJECTION: 0,
    SSRF: 0,
    COMMAND_INJECTION: 0,
    PATH_TRAVERSAL: 0,
    SECRET_LEAK: 0,
    RBAC_DENIED: 0,
    HITL_REQUIRED: 0,
  };

  constructor() {
    this.emitter.setMaxListeners(100);
  }

  public record(result: InspectionResult): InspectionResult {
    this.inspected += 1;
    this.secretsRedacted += result.redactedCount;

    switch (result.decision) {
      case 'ALLOW':
        this.allowed += 1;
        break;
      case 'REDACT':
        this.redacted += 1;
        break;
      case 'BLOCK':
        this.blocked += 1;
        break;
      case 'REQUIRE_APPROVAL': {
        this.requireApproval += 1;
        const ticketId = `hitl-${crypto.randomUUID().slice(0, 8)}`;
        result.approvalId = ticketId;
        this.approvals.set(ticketId, {
          id: ticketId,
          inspectionId: result.id,
          createdAt: result.timestamp,
          resolvedAt: null,
          status: 'PENDING',
          agentId: result.agentId,
          agentRole: result.agentRole,
          toolName: result.toolName,
          sanitizedArguments: result.sanitizedArguments,
          reason:
            result.findings.find((f) => f.category === 'HITL_REQUIRED')?.message ??
            'Sensitive tool invocation requires human approval',
        });
        break;
      }
    }

    for (const f of result.findings) {
      this.categoryCounts[f.category] = (this.categoryCounts[f.category] ?? 0) + 1;
    }

    this.recentAudits.unshift(result);
    if (this.recentAudits.length > 60) {
      this.recentAudits.pop();
    }

    this.emitter.emit('update', result);
    return result;
  }

  public resolveApproval(
    ticketId: string,
    status: 'APPROVED' | 'REJECTED',
    resolvedBy = 'security-operator',
  ): ApprovalTicket | null {
    const ticket = this.approvals.get(ticketId);
    if (!ticket || ticket.status !== 'PENDING') {
      return null;
    }
    ticket.status = status;
    ticket.resolvedAt = Date.now();
    ticket.resolvedBy = resolvedBy;

    // Reflect resolution in the corresponding audit log entry
    const audit = this.recentAudits.find((a) => a.approvalId === ticketId);
    if (audit) {
      audit.decision = status === 'APPROVED' ? 'ALLOW' : 'BLOCK';
    }

    this.emitter.emit('update', ticket);
    return ticket;
  }

  public subscribe(listener: () => void): () => void {
    this.emitter.on('update', listener);
    return () => this.emitter.off('update', listener);
  }

  public reset(): void {
    this.inspected = 0;
    this.allowed = 0;
    this.redacted = 0;
    this.blocked = 0;
    this.requireApproval = 0;
    this.secretsRedacted = 0;
    this.recentAudits.length = 0;
    this.approvals.clear();
    for (const k of Object.keys(this.categoryCounts) as FindingCategory[]) {
      this.categoryCounts[k] = 0;
    }
    this.emitter.emit('update', null);
  }

  public getSnapshot(config: ShieldConfig, policies: RolePolicy[]): ShieldStatsSnapshot {
    const pendingApprovals = Array.from(this.approvals.values())
      .filter((t) => t.status === 'PENDING')
      .sort((a, b) => b.createdAt - a.createdAt);

    return {
      uptimeSec: Math.floor((Date.now() - this.startedAt) / 1000),
      config,
      policies,
      totals: {
        inspected: this.inspected,
        allowed: this.allowed,
        redacted: this.redacted,
        blocked: this.blocked,
        requireApproval: this.requireApproval,
        secretsRedacted: this.secretsRedacted,
      },
      categoryBreakdown: { ...this.categoryCounts },
      pendingApprovals,
      recentAudits: [...this.recentAudits],
    };
  }

  public toPrometheusText(): string {
    const lines: string[] = [
      '# HELP mcp_shield_inspections_total Total MCP tool calls inspected by decision.',
      '# TYPE mcp_shield_inspections_total counter',
      `mcp_shield_inspections_total{decision="ALLOW"} ${this.allowed}`,
      `mcp_shield_inspections_total{decision="REDACT"} ${this.redacted}`,
      `mcp_shield_inspections_total{decision="BLOCK"} ${this.blocked}`,
      `mcp_shield_inspections_total{decision="REQUIRE_APPROVAL"} ${this.requireApproval}`,
      '',
      '# HELP mcp_shield_findings_total Security findings grouped by threat category.',
      '# TYPE mcp_shield_findings_total counter',
    ];

    for (const [cat, count] of Object.entries(this.categoryCounts)) {
      lines.push(`mcp_shield_findings_total{category="${cat}"} ${count}`);
    }

    const pendingCount = Array.from(this.approvals.values()).filter((t) => t.status === 'PENDING').length;
    lines.push(
      '',
      '# HELP mcp_shield_secrets_redacted_total Total leaked secrets/PII automatically redacted.',
      '# TYPE mcp_shield_secrets_redacted_total counter',
      `mcp_shield_secrets_redacted_total ${this.secretsRedacted}`,
      '',
      '# HELP mcp_shield_pending_approvals Current pending HITL approval tickets.',
      '# TYPE mcp_shield_pending_approvals gauge',
      `mcp_shield_pending_approvals ${pendingCount}`,
      '',
    );

    return lines.join('\n');
  }
}
