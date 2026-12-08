<div align="center">

# 🛡️ MCP Shield

**Firewall de Segurança para Agentes de IA e Model Context Protocol (MCP) — Prompt Injection, SSRF, RCE, Redação de Segredos e Aprovação Humana (HITL)**

[![CI](https://github.com/WallCod/mcp-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/WallCod/mcp-shield/actions/workflows/ci.yml)
![TypeScript](https://img.shields.io/badge/TypeScript-5.8-3178C6?logo=typescript&logoColor=white)
![Node.js](https://img.shields.io/badge/Node.js-22+-339933?logo=node.js&logoColor=white)
![OWASP](https://img.shields.io/badge/OWASP-LLM%20%26%20Agentic%20Top%2010-EF4444)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![Prometheus](https://img.shields.io/badge/Prometheus-Metrics-E6522C?logo=prometheus&logoColor=white)
![License: MIT](https://img.shields.io/badge/License-MIT-22C55E)

[🇺🇸 Read in English](README.md) · [🇧🇷 Português (BR)](README.pt-BR.md) · [🔐 Threat Model e Mapeamento OWASP](docs/THREAT_MODEL.md)

</div>

---

## 📑 Índice

- [Sobre](#-sobre)
- [Camadas de Segurança](#-camadas-de-segurança)
- [Arquitetura](#-arquitetura)
- [Stack Tecnológica](#-stack-tecnológica)
- [Estrutura do Projeto](#-estrutura-do-projeto)
- [Como Rodar Localmente](#-como-rodar-localmente)
- [Exemplo MCP JSON-RPC 2.0](#-exemplo-mcp-json-rpc-20)
- [Scripts Disponíveis](#-scripts-disponíveis)
- [Docker](#-docker)

---

## 🧠 Sobre

O **MCP Shield** é um **firewall determinístico de baixa latência para Agentes de IA e servidores MCP (Model Context Protocol)**.

Quando agentes autônomos ganham acesso a terminal, arquivos, banco de dados e requisições HTTP, uma única **Prompt Injection indireta** pode virar **SSRF em metadata de nuvem**, **RCE** ou **vazamento de chaves**. O MCP Shield intercepta chamadas `tools/call` (`POST /mcp/rpc` e `POST /mcp/inspect`), aplica **RBAC por papel**, bloqueia ataques críticos, **mascara segredos/PII automaticamente**, pausa ações sensíveis em uma **fila de aprovação humana (HITL)** e transmite toda a auditoria ao vivo para um **Dashboard SOC**.

---

## 🛡️ Camadas de Segurança

| Camada | Proteção | Referência OWASP |
| --- | --- | --- |
| 🔑 **Motor RBAC** | Allowlist/denylist de ferramentas por perfil (`readonly-analyst`, `dev-assistant`, `admin-ops`) | `OWASP-ASI03` |
| 🧠 **Detector de Prompt Injection** | Bloqueia override de instruções, delimitadores falsos (`<\|im_start\|>`), caracteres invisíveis Unicode e payloads ofuscados em Base64 | `OWASP-LLM01` |
| 🌐 **Guarda Anti-SSRF** | Bloqueia metadata de nuvem (`169.254.169.254`), IPs privados RFC1918, loopback, credenciais em URL e esquemas `file://`/`gopher://` | `OWASP-ASI02` |
| 💻 **Guarda de Shell e Path** | Bloqueia encadeamento de comandos (`&&`, `\| bash`, `rm -rf`), subshells (`$(...)`), path traversal (`../`, `.env`, `/etc/passwd`) e `DROP TABLE` | `OWASP-ASI05` |
| 🕵️ **Redator de Segredos e PII** | Mascara chaves AWS (`AKIA...`), chaves LLM (`sk-...`), tokens GitHub, JWTs, URIs de banco, chaves PEM, CPF e SSN antes de encaminhar | `OWASP-LLM02` |
| ✋ **Human-in-the-Loop (HITL)** | Segura ferramentas de alto impacto (`deploy_production`, `delete_record`, `send_email`) até aprovação manual no painel | `OWASP-ASI06` |
| 📊 **Painel SOC e `/metrics`** | Dashboard React via SSE (`/api/events`), Playground de Ataques em 1 clique e métricas nativas Prometheus `/metrics` | Observabilidade |

---

## 🏗️ Arquitetura

```mermaid
flowchart LR
    A[Agente IA / Cliente MCP] --> FW[MCP Shield<br/>JSON-RPC 2.0 / REST]
    FW --> P1[RBAC + Injection + SSRF + RCE + Redator]
    P1 -- Ameaça Crítica --> BLK[403 BLOCK]
    P1 -- Ação Sensível --> HITL[202 Fila HITL]
    P1 -- Segredo Vazado --> RED[200 REDACT]
    P1 -- Limpo --> OK[200 ALLOW]
    BLK & HITL & RED & OK --> SOC[Dashboard SOC ao Vivo + /metrics]
```

> Veja **[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)** para a matriz completa de controles OWASP LLM & Agentic AI Top 10.

---

## 🛠️ Stack Tecnológica

| Camada | Tecnologias |
| --- | --- |
| **Motor de Segurança & Proxy** | Node.js 22, TypeScript 5.8, Express 5, Zod, Helmet |
| **Protocolo & Observabilidade** | MCP JSON-RPC 2.0 (`tools/call`), Server-Sent Events (SSE), Prometheus `0.0.4` nativo (`/metrics`) |
| **Interface SOC** | React 19, Vite 6, Tailwind CSS 4, Lucide Icons |
| **Testes e CI** | Vitest 3, Supertest, GitHub Actions, Docker multi-stage não-root |

---

## 📁 Estrutura do Projeto

```text
mcp-shield/
├── .github/workflows/
│   └── ci.yml                       # Pipeline CI: typecheck, testes e build
├── docs/
│   └── THREAT_MODEL.md              # Mapeamento OWASP LLM & Agentic AI Top 10
├── packages/
│   ├── shield/
│   │   └── src/
│   │       ├── detectors/           # Prompt injection, SSRF, shell/path e redator de segredos
│   │       ├── policy/              # Perfis RBAC e motor determinístico de score de risco
│   │       ├── audit/               # Trilha de auditoria, fila HITL, SSE e Prometheus
│   │       ├── __tests__/           # Testes unitários dos detectores e integração JSON-RPC
│   │       ├── app.ts               # API Express e proxy MCP JSON-RPC 2.0
│   │       └── index.ts             # Bootstrap e graceful shutdown
│   └── dashboard/
│       └── src/
│           ├── App.tsx              # Painel SOC, playground de ataques em 1 clique e fila HITL
│           └── types.ts             # Contratos TypeScript de auditoria
├── Dockerfile                       # Imagem multi-stage segura (usuário node não-root)
└── docker-compose.yml               # Execução em container com 1 comando
```

---

## 💻 Como Rodar Localmente

1. **Clone e instale as dependências**
   ```bash
   git clone https://github.com/WallCod/mcp-shield.git
   cd mcp-shield
   npm install
   ```

2. **Inicie o Firewall (`:4010`) + Dashboard SOC (`:5174`)**
   ```bash
   npm run dev
   ```

3. **Abra o painel SOC** em `http://localhost:5174` (ou `http://localhost:4010` após `npm run build && npm start`) e clique nos cenários do **1-Click Attack & Governance Playground**.

---

## 🔌 Exemplo MCP JSON-RPC 2.0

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

Resposta (`403 Forbidden`, JSON-RPC `-32001`): bloqueia a tentativa de SSRF no metadata da AWS com a regra `SSRF-METADATA` (`OWASP-ASI02`).

---

## 📜 Scripts Disponíveis

| Comando | Descrição |
| --- | --- |
| `npm run dev` | Sobe o firewall (`:4010`) e o dashboard SOC (`:5174`) em paralelo |
| `npm run build` | Compila o firewall TypeScript e gera o bundle de produção do dashboard |
| `npm test` | Executa os testes unitários dos detectores e testes de integração HTTP/JSON-RPC |
| `npm run typecheck` | Checagem estrita de tipos TypeScript nos dois workspaces |
| `npm start` | Inicia o servidor compilado em produção (servindo o dashboard em `/`) |

---

## 🐳 Docker

```bash
docker compose up --build
```

- **Dashboard SOC e API:** `http://localhost:4010`
- **Métricas Prometheus:** `http://localhost:4010/metrics`

---

<div align="center">

Desenvolvido por **[Wallax Figueiredo](https://github.com/WallCod)** · **AlphaLabs**

</div>
