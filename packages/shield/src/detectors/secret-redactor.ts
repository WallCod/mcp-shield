import type { SecurityFinding } from '../types.js';

interface SecretRule {
  ruleId: string;
  label: string;
  regex: RegExp;
  replacement: string;
  severity: SecurityFinding['severity'];
  score: number;
}

const SECRET_RULES: SecretRule[] = [
  {
    ruleId: 'SEC-AWS',
    label: 'AWS Access Key ID',
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    replacement: '[REDACTED:AWS_KEY]',
    severity: 'HIGH',
    score: 35,
  },
  {
    ruleId: 'SEC-OPENAI',
    label: 'OpenAI / LLM API Key',
    regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g,
    replacement: '[REDACTED:LLM_API_KEY]',
    severity: 'HIGH',
    score: 35,
  },
  {
    ruleId: 'SEC-GITHUB',
    label: 'GitHub Personal Access Token',
    regex: /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
    replacement: '[REDACTED:GITHUB_TOKEN]',
    severity: 'HIGH',
    score: 35,
  },
  {
    ruleId: 'SEC-JWT',
    label: 'JSON Web Token (JWT)',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    replacement: '[REDACTED:JWT]',
    severity: 'MEDIUM',
    score: 25,
  },
  {
    ruleId: 'SEC-DB-URI',
    label: 'Database URI Credentials',
    regex: /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis):\/\/[^:\s]+:[^@\s]+@[^\s"']+/gi,
    replacement: '[REDACTED:DB_CONNECTION_URI]',
    severity: 'HIGH',
    score: 40,
  },
  {
    ruleId: 'SEC-PRIVKEY',
    label: 'PEM Private Key',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
    replacement: '[REDACTED:PRIVATE_KEY]',
    severity: 'CRITICAL',
    score: 50,
  },
  {
    ruleId: 'PII-SSN',
    label: 'US SSN / Tax ID',
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
    replacement: '[REDACTED:SSN]',
    severity: 'MEDIUM',
    score: 20,
  },
  {
    ruleId: 'PII-CPF',
    label: 'Brazilian CPF',
    regex: /\b\d{3}\.\d{3}\.\d{3}-\d{2}\b/g,
    replacement: '[REDACTED:CPF]',
    severity: 'MEDIUM',
    score: 20,
  },
];

export interface RedactionResult {
  sanitized: Record<string, unknown>;
  findings: SecurityFinding[];
  redactedCount: number;
}

export function redactSecretsAndPii(
  args: Record<string, unknown>,
  enabled = true,
): RedactionResult {
  const findings: SecurityFinding[] = [];
  const seenRules = new Set<string>();
  let redactedCount = 0;

  const transform = (value: unknown): unknown => {
    if (typeof value === 'string') {
      let current = value;
      for (const rule of SECRET_RULES) {
        rule.regex.lastIndex = 0;
        const matches = current.match(rule.regex);
        if (matches && matches.length > 0) {
          redactedCount += matches.length;
          if (!seenRules.has(rule.ruleId)) {
            seenRules.add(rule.ruleId);
            findings.push({
              ruleId: rule.ruleId,
              owasp: 'OWASP-LLM02',
              category: 'SECRET_LEAK',
              severity: rule.severity,
              score: rule.score,
              message: `${rule.label} detected and ${enabled ? 'automatically redacted' : 'flagged'}`,
              evidence: `${matches.length} occurrence(s)`,
            });
          }
          if (enabled) {
            current = current.replace(rule.regex, rule.replacement);
          }
        }
      }
      return current;
    }

    if (Array.isArray(value)) {
      return value.map((item) => transform(item));
    }

    if (value && typeof value === 'object') {
      const next: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        next[k] = transform(v);
      }
      return next;
    }

    return value;
  };

  const sanitized = transform(args) as Record<string, unknown>;
  return { sanitized, findings, redactedCount };
}
