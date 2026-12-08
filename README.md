<div align="center">

# 🛡️ MCP Shield

**AI Agent & Model Context Protocol (MCP) Security Firewall — Prompt Injection, SSRF, RCE, Secret Redaction & Human-in-the-Loop Governance**

[![CI](https://github.com/WallCod/mcp-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/WallCod/mcp-shield/actions/workflows/ci.yml)
![TypeScript](https://img.shields.io/badge/TypeScript-5.8-3178C6?logo=typescript&logoColor=white)
![Node.js](https://img.shields.io/badge/Node.js-22+-339933?logo=node.js&logoColor=white)
![OWASP](https://img.shields.io/badge/OWASP-LLM%20%26%20Agentic%20Top%2010-EF4444)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![Prometheus](https://img.shields.io/badge/Prometheus-Metrics-E6522C?logo=prometheus&logoColor=white)
![License: MIT](https://img.shields.io/badge/License-MIT-22C55E)

[🇺🇸 English](README.md) · [🇧🇷 Português (BR)](README.pt-BR.md) · [🔐 Threat Model & OWASP Mapping](docs/THREAT_MODEL.md)

</div>

---

## 📑 Table of Contents

- [About](#-about)
- [Security Layers](#-security-layers)
- [Architecture](#-architecture)
- [Tech Stack](#-tech-stack)
- [Project Structure](#-project-structure)
- [Running Locally](#-running-locally)
- [MCP JSON-RPC 2.0 Example](#-mcp-json-rpc-20-example)
- [Available Scripts](#-available-scripts)
- [Docker](#-docker)

---

## 🧠 About

**MCP Shield** is a deterministic, sub-millisecond **security firewall for AI Agents and MCP (Model Context Protocol) tool invocations**.

As autonomous agents gain access to filesystems, shells, databases, and HTTP clients, a single indirect prompt injection can escalate into **SSRF against cloud metadata**, **RCE**, or **credential exfiltration**. MCP Shield sits at the tool-invocation boundary (`POST /mcp/rpc` and `POST /mcp/inspect`), enforces least-privilege **RBAC**, blocks high-risk exploits, **redacts leaked secrets/PII**, pauses sensitive actions in a **Human-in-the-Loop (HITL) approval queue**, and streams every decision live to a **SOC Dashboard**.

---

## 🛡️ Security Layers

| Layer | Protection | OWASP Mapping |
| --- | --- | --- |
| 🔑 **RBAC Policy Engine** | Role-based tool allowlists & denylists (`readonly-analyst`, `dev-assistant`, `admin-ops`) | `OWASP-ASI03` |
| 🧠 **Prompt Injection Guard** | Detects instruction overrides, spoofed chat delimiters (`<\|im_start\|>`), zero-width Unicode smuggling, and Base64-obfuscated payloads | `OWASP-LLM01` |
| 🌐 **SSRF & Egress Guard** | Blocks AWS/GCP/Alibaba cloud metadata (`169.254.169.254`), RFC1918 private IPs, loopback, embedded credentials, and `file://`/`gopher://` schemes | `OWASP-ASI02` |
| 💻 **Command & Path Guard** | Blocks shell chaining (`&&`, `\| bash`, `rm -rf`), subshell substitution (`$(...)`), path traversal (`../`, `.env`, `/etc/passwd`), and destructive SQL (`DROP TABLE`) | `OWASP-ASI05` |
| 🕵️ **Secret & PII Redactor** | Automatically masks AWS keys (`AKIA...`), LLM API keys (`sk-...`), GitHub tokens, JWTs, DB URIs, PEM keys, CPFs, and SSNs before forwarding | `OWASP-LLM02` |
| ✋ **Human-in-the-Loop (HITL)** | Holds high-impact tool calls (`deploy_production`, `delete_record`, `send_email`) in a live operator approval queue | `OWASP-ASI06` |
| 📊 **SOC Control Plane & `/metrics`** | Real-time React dashboard via SSE (`/api/events`), 1-click Attack Playground, and native Prometheus `/metrics` | Observability |

---

## 🏗️ Architecture

```mermaid
flowchart LR
    A[AI Agent / MCP Client] --> FW[MCP Shield<br/>JSON-RPC 2.0 / REST]
    FW --> P1[RBAC + Injection + SSRF + RCE + Redactor]
    P1 -- Critical Threat --> BLK[403 BLOCK]
    P1 -- Sensitive Tool --> HITL[202 HITL Queue]
    P1 -- Secret Found --> RED[200 REDACT]
    P1 -- Clean --> OK[200 ALLOW]
    BLK & HITL & RED & OK --> SOC[Live SOC Dashboard + /metrics]
```

> See **[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)** for the complete OWASP LLM & Agentic AI Top 10 control matrix.

---

## 🛠️ Tech Stack

| Layer | Technologies |
| --- | --- |
| **Security Engine & Proxy** | Node.js 22, TypeScript 5.8, Express 5, Zod, Helmet |
| **Protocol & Observability** | MCP JSON-RPC 2.0 (`tools/call`), Server-Sent Events (SSE), native Prometheus `0.0.4` `/metrics` |
| **SOC Dashboard UI** | React 19, Vite 6, Tailwind CSS 4, Lucide Icons |
| **Testing & CI** | Vitest 3, Supertest, GitHub Actions, Multi-stage non-root Docker |

---

## 📁 Project Structure

```text
mcp-shield/
├── .github/workflows/
│   └── ci.yml                       # Automated typecheck, tests & build pipeline
├── docs/
│   └── THREAT_MODEL.md              # OWASP LLM & Agentic AI Top 10 mapping
├── packages/
│   ├── shield/
│   │   └── src/
│   │       ├── detectors/           # Prompt injection, SSRF, shell/path, secret redactor
│   │       ├── policy/              # RBAC roles & deterministic risk-scoring engine
│   │       ├── audit/               # Audit store, HITL approval queue, SSE & Prometheus
│   │       ├── __tests__/           # Detector unit tests & JSON-RPC integration suite
│   │       ├── app.ts               # Express API & MCP JSON-RPC 2.0 proxy
│   │       └── index.ts             # Server bootstrap & graceful shutdown
│   └── dashboard/
│       └── src/
│           ├── App.tsx              # SOC dashboard, 1-click attack playground & HITL queue
│           └── types.ts             # Shared inspection & audit contracts
├── Dockerfile                       # Multi-stage non-root production image
└── docker-compose.yml               # One-command containerized deployment
```

---

## 💻 Running Locally

1. **Clone and install**
   ```bash
   git clone https://github.com/WallCod/mcp-shield.git
   cd mcp-shield
   npm install
   ```

2. **Start Firewall (`:4010`) + SOC Dashboard (`:5174`)**
   ```bash
   npm run dev
   ```

3. **Open the SOC Playground** at `http://localhost:5174` (or `http://localhost:4010` after `npm run build && npm start`) and click any scenario in the **1-Click Attack & Governance Playground**.

---

## 🔌 MCP JSON-RPC 2.0 Example

```bash
curl -X POST http://localhost:4010/mcp/rpc \
  -H "Content-Type: application/json" \
  -H "x-agent-role: dev-assistant" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
      "name": "fetch_url",
      "arguments": { "url": "http://169.254.169.254/latest/meta-data/" }
    }
  }'
```

Response (`403 Forbidden`, JSON-RPC `-32001`): blocks the AWS metadata SSRF attempt with rule `SSRF-METADATA` (`OWASP-ASI02`).

---

## 📜 Available Scripts

| Command | Description |
| --- | --- |
| `npm run dev` | Runs firewall (`:4010`) and SOC dashboard (`:5174`) concurrently |
| `npm run build` | Compiles TypeScript firewall and builds production React dashboard |
| `npm test` | Runs Vitest security detector unit tests and Supertest integration tests |
| `npm run typecheck` | Strict TypeScript typechecking across both workspaces |
| `npm start` | Starts the production server (serving the built SOC dashboard at `/`) |

---

## 🐳 Docker

```bash
docker compose up --build
```

- **SOC Dashboard & API:** `http://localhost:4010`
- **Prometheus Metrics:** `http://localhost:4010/metrics`

---

<div align="center">

Built by **[Wallax Figueiredo](https://github.com/WallCod)** · **AlphaLabs**

</div>
