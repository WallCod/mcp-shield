import { createShieldApp } from './app.js';

const port = Number(process.env.PORT ?? 4010);
const host = process.env.HOST ?? '0.0.0.0';

const { app } = createShieldApp({
  strictMode: process.env.SHIELD_STRICT_MODE !== 'false',
  maxRiskScore: Number(process.env.SHIELD_MAX_RISK_SCORE ?? 45),
});

const server = app.listen(port, host, () => {
  console.log(`[mcp-shield] AI Agent & MCP Security Firewall listening on http://${host}:${port}`);
});

const shutdown = (signal: string) => {
  console.log(`[mcp-shield] Received ${signal}, shutting down gracefully...`);
  server.close(() => process.exit(0));
};

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
