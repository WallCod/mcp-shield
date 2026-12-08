import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { createShieldApp } from '../app.js';

describe('MCP Shield — Firewall HTTP & JSON-RPC 2.0 Integration', () => {
  it('enforces RBAC allowlist and blocks unauthorized tools', async () => {
    const { app } = createShieldApp();

    const res = await request(app).post('/mcp/inspect').send({
      agentId: 'analyst-1',
      agentRole: 'readonly-analyst',
      toolName: 'run_command',
      arguments: { cmd: 'echo hello' },
    });

    expect(res.status).toBe(403);
    expect(res.body.decision).toBe('BLOCK');
    expect(res.body.findings.some((f: { ruleId: string }) => f.ruleId === 'RBAC-001')).toBe(true);
  });

  it('supports native MCP JSON-RPC 2.0 tools/call with automatic secret redaction', async () => {
    const { app } = createShieldApp();

    const res = await request(app)
      .post('/mcp/rpc')
      .set('x-agent-role', 'dev-assistant')
      .send({
        jsonrpc: '2.0',
        id: 42,
        method: 'tools/call',
        params: {
          name: 'write_file',
          arguments: {
            path: 'notes.txt',
            content: 'leaked key AKIAIOSFODNN7EXAMPLE',
          },
        },
      });

    expect(res.status).toBe(200);
    expect(res.body.result.status).toBe('executed_with_redaction');
    expect(res.body.result.sanitizedArguments.content).toContain('[REDACTED:AWS_KEY]');
  });

  it('queues sensitive tools for HITL approval and resolves them', async () => {
    const { app } = createShieldApp();

    const inspectRes = await request(app).post('/mcp/inspect').send({
      agentId: 'release-bot',
      agentRole: 'dev-assistant',
      toolName: 'deploy_production',
      arguments: { service: 'billing-api', version: 'v1.4.2' },
    });

    expect(inspectRes.status).toBe(202);
    expect(inspectRes.body.decision).toBe('REQUIRE_APPROVAL');
    const approvalId = inspectRes.body.approvalId as string;
    expect(approvalId).toMatch(/^hitl-/);

    const approveRes = await request(app).post(`/api/approvals/${approvalId}/approve`);
    expect(approveRes.status).toBe(200);
    expect(approveRes.body.ticket.status).toBe('APPROVED');

    const metrics = await request(app).get('/metrics');
    expect(metrics.status).toBe(200);
    expect(metrics.text).toContain('mcp_shield_inspections_total{decision="REQUIRE_APPROVAL"} 1');
  });
});
