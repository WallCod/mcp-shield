import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import cors from 'cors';
import express, { type Express, type Request, type Response } from 'express';
import helmet from 'helmet';
import { z } from 'zod';
import { AuditStore } from './audit/audit-store.js';
import { PolicyEngine } from './policy/policy-engine.js';
import type { ShieldConfig } from './types.js';

const inspectRequestSchema = z.object({
  agentId: z.string().min(1).max(120).default('agent-demo-01'),
  agentRole: z.enum(['readonly-analyst', 'dev-assistant', 'admin-ops']).default('dev-assistant'),
  toolName: z.string().min(1).max(120),
  arguments: z.record(z.unknown()).default({}),
});

const mcpJsonRpcSchema = z.object({
  jsonrpc: z.literal('2.0'),
  id: z.union([z.string(), z.number()]),
  method: z.literal('tools/call'),
  params: z.object({
    name: z.string().min(1),
    arguments: z.record(z.unknown()).default({}),
  }),
});

const configUpdateSchema = z.object({
  strictMode: z.boolean().optional(),
  maxRiskScore: z.number().int().min(10).max(100).optional(),
  redactSecrets: z.boolean().optional(),
});

export interface ShieldRuntime {
  app: Express;
  engine: PolicyEngine;
  audit: AuditStore;
}

export function createShieldApp(initialConfig?: Partial<ShieldConfig>): ShieldRuntime {
  const app = express();
  app.disable('x-powered-by');
  app.use(helmet({ contentSecurityPolicy: false }));
  app.use(cors());
  app.use(express.json({ limit: '512kb' }));

  const engine = new PolicyEngine(initialConfig);
  const audit = new AuditStore();

  const buildSnapshot = () => audit.getSnapshot(engine.getConfig(), engine.getPolicies());

  // Health probe
  app.get('/health', (_req: Request, res: Response) => {
    res.json({
      status: 'ok',
      service: 'mcp-shield',
      strictMode: engine.getConfig().strictMode,
    });
  });

  // Prometheus text exposition metrics
  app.get('/metrics', (_req: Request, res: Response) => {
    res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    res.send(audit.toPrometheusText());
  });

  // Control-plane stats snapshot
  app.get('/api/stats', (_req: Request, res: Response) => {
    res.json(buildSnapshot());
  });

  // Real-time SSE stream for SOC dashboard
  app.get('/api/events', (req: Request, res: Response) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    const push = () => {
      if (res.writableEnded) return;
      res.write(`event: snapshot\ndata: ${JSON.stringify(buildSnapshot())}\n\n`);
    };

    push();
    const unsubscribe = audit.subscribe(push);
    const heartbeat = setInterval(push, 3000);

    req.on('close', () => {
      clearInterval(heartbeat);
      unsubscribe();
      res.end();
    });
  });

  // Direct tool-call inspection endpoint
  app.post('/mcp/inspect', (req: Request, res: Response) => {
    const parsed = inspectRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid tool inspection payload', details: parsed.error.flatten() });
      return;
    }

    const result = audit.record(engine.inspect(parsed.data));
    const status =
      result.decision === 'BLOCK' ? 403 : result.decision === 'REQUIRE_APPROVAL' ? 202 : 200;

    res.status(status).json(result);
  });

  // Native Model Context Protocol (JSON-RPC 2.0 tools/call) proxy endpoint
  app.post('/mcp/rpc', (req: Request, res: Response) => {
    const parsed = mcpJsonRpcSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Invalid MCP JSON-RPC 2.0 tools/call request' },
      });
      return;
    }

    const roleHeader = (req.headers['x-agent-role'] as string) || 'dev-assistant';
    const agentRole =
      roleHeader === 'readonly-analyst' || roleHeader === 'admin-ops'
        ? roleHeader
        : 'dev-assistant';
    const agentId = (req.headers['x-agent-id'] as string) || 'mcp-client';

    const inspection = audit.record(
      engine.inspect({
        agentId,
        agentRole,
        toolName: parsed.data.params.name,
        arguments: parsed.data.params.arguments,
      }),
    );

    if (inspection.decision === 'BLOCK') {
      res.status(403).json({
        jsonrpc: '2.0',
        id: parsed.data.id,
        error: {
          code: -32001,
          message: 'Blocked by MCP Shield security policy',
          data: {
            inspectionId: inspection.id,
            riskScore: inspection.riskScore,
            findings: inspection.findings,
          },
        },
      });
      return;
    }

    if (inspection.decision === 'REQUIRE_APPROVAL') {
      res.status(202).json({
        jsonrpc: '2.0',
        id: parsed.data.id,
        result: {
          status: 'pending_human_approval',
          approvalId: inspection.approvalId,
          inspectionId: inspection.id,
        },
      });
      return;
    }

    res.json({
      jsonrpc: '2.0',
      id: parsed.data.id,
      result: {
        status: inspection.decision === 'REDACT' ? 'executed_with_redaction' : 'executed',
        inspectionId: inspection.id,
        sanitizedArguments: inspection.sanitizedArguments,
        redactedCount: inspection.redactedCount,
      },
    });
  });

  // Update firewall policy config live
  app.put('/api/config', (req: Request, res: Response) => {
    const parsed = configUpdateSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid config', details: parsed.error.flatten() });
      return;
    }
    const config = engine.updateConfig(parsed.data);
    res.json({ config });
  });

  // HITL approval actions
  app.post('/api/approvals/:id/approve', (req: Request, res: Response) => {
    const ticket = audit.resolveApproval(String(req.params.id), 'APPROVED');
    if (!ticket) {
      res.status(404).json({ error: 'Pending approval ticket not found' });
      return;
    }
    res.json({ ticket });
  });

  app.post('/api/approvals/:id/reject', (req: Request, res: Response) => {
    const ticket = audit.resolveApproval(String(req.params.id), 'REJECTED');
    if (!ticket) {
      res.status(404).json({ error: 'Pending approval ticket not found' });
      return;
    }
    res.json({ ticket });
  });

  // Reset audit trail
  app.post('/api/reset', (_req: Request, res: Response) => {
    audit.reset();
    res.json(buildSnapshot());
  });

  // Serve built SOC dashboard in production / Docker mode
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const dashboardDist = path.resolve(__dirname, '../../dashboard/dist');
  if (fs.existsSync(dashboardDist)) {
    app.use(express.static(dashboardDist));
    app.get('/', (_req: Request, res: Response) => {
      res.sendFile(path.join(dashboardDist, 'index.html'));
    });
  }

  return { app, engine, audit };
}
