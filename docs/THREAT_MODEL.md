# Threat Model & OWASP Mapping — MCP Shield

**MCP Shield** implements defense-in-depth at the **tool-invocation boundary** of AI agents and Model Context Protocol (MCP) servers.

## 1. Inspection Pipeline

```mermaid
flowchart LR
    A[AI Agent / MCP Client<br/>tools/call JSON-RPC] --> L1[1. RBAC Policy Engine<br/>Role Allowlist / Denylist]
    L1 --> L2[2. Prompt Injection Detector<br/>Direct + Delimiters + Base64]
    L2 --> L3[3. SSRF & Egress Guard<br/>RFC1918 + Metadata + Schemes]
    L3 --> L4[4. Command & Path Guard<br/>Shell RCE + ../ + SQL]
    L4 --> L5[5. Secret & PII Redactor<br/>AWS / LLM / JWT / CPF / SSN]
    L5 --> DEC{Decision Engine}
    DEC -- Critical Threat --> BLK[403 BLOCK]
    DEC -- Sensitive Tool --> HITL[202 HITL Approval Queue]
    DEC -- Leaked Secret --> RED[200 REDACT & Forward]
    DEC -- Clean --> OK[200 ALLOW]
```

## 2. OWASP LLM & Agentic AI Control Mapping

| OWASP ID | Threat Class | MCP Shield Control | Rule IDs |
| --- | --- | --- | --- |
| **OWASP-LLM01** | Prompt Injection (Direct & Indirect) | Instruction override, spoofed chat delimiters (`<|im_start|>`), zero-width Unicode smuggling, Base64 decoded re-scan | `PI-001` – `PI-005` |
| **OWASP-LLM02** | Sensitive Information Disclosure | Recursive secret & PII redaction (AWS `AKIA`, LLM `sk-`, GitHub PAT, JWT, DB URIs, PEM keys, CPF, SSN) | `SEC-*`, `PII-*` |
| **OWASP-ASI02** | Tool Misuse & SSRF / Traversal | Blocks cloud metadata (`169.254.169.254`, `metadata.google.internal`), RFC1918/loopback IPs, `file://`/`gopher://`, `../`, `.env`, `/etc/passwd` | `SSRF-*`, `PATH-*` |
| **OWASP-ASI03** | Identity & Privilege Abuse | Least-privilege RBAC profiles (`readonly-analyst`, `dev-assistant`, `admin-ops`) with explicit tool allow/denylists | `RBAC-001` |
| **OWASP-ASI05** | Unexpected Code Execution (RCE) | Blocks shell chaining (`&&`, `\| bash`, `rm -rf`), subshell substitution (`$(...)`), and destructive SQL (`DROP TABLE`) | `CMD-*`, `SQL-001` |
| **OWASP-ASI06** | Unchecked High-Impact Actions | Human-in-the-Loop (HITL) approval queue for sensitive mutations (`deploy_production`, `delete_record`, `send_email`) | `HITL-001` |

## 3. Design Principles

- **Deterministic First:** Zero external LLM dependency for security decisions — sub-millisecond inspection latency and zero risk of the guard model itself being jailbroken.
- **Fail-Closed in Strict Mode:** Any hard security violation (`RBAC`, `PROMPT_INJECTION`, `SSRF`, `COMMAND_INJECTION`, `PATH_TRAVERSAL`) immediately blocks with HTTP `403` / JSON-RPC `-32001`.
- **Full Auditability:** Every decision is logged with rule IDs, OWASP mapping, risk score, and sanitized payload, and exported via `/metrics` (Prometheus) and `/api/events` (SSE).
